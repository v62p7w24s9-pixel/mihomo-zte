// SPDX-License-Identifier: MIT
package hub

import (
	"crypto/cipher"
	"net"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"zte/zx279133sec"
)

func init() {
	zx279133sec.WrapVMessConnHook = WrapVMessConn
}

var mihomoAEADIfaceTyp = reflect.TypeOf((*cipher.AEAD)(nil)).Elem()

// WrapVMessConn lazily upgrades sing-vmess's internal reader/writer AES-128-GCM
// cipher.AEAD instances onto BTTL SEC hardware once initialized on first I/O.
func WrapVMessConn(conn net.Conn) net.Conn {
	if conn == nil || !zxsecAnyHardwareActive() {
		return conn
	}
	return &zxsecVMessConn{
		Conn:    conn,
		tracker: &zxsecConnAEADTracker{},
	}
}

type zxsecVMessConn struct {
	net.Conn
	tracker   *zxsecConnAEADTracker
	rxMu      sync.Mutex
	txMu      sync.Mutex
	rxChecked atomic.Bool
	txChecked atomic.Bool
	rxTries   uint8
	txTries   uint8
	closed    atomic.Bool
}

func (c *zxsecVMessConn) Upstream() any {
	return c.Conn
}

func (c *zxsecVMessConn) maybeUpgradeRX() {
	if c.closed.Load() || c.rxChecked.Load() {
		return
	}
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	if c.closed.Load() || c.rxChecked.Load() {
		return
	}
	c.rxTries++
	if upgradeVMessHalfMihomo(c.Conn, "reader", c.tracker) || c.rxTries >= 4 {
		c.rxChecked.Store(true)
	}
}

func (c *zxsecVMessConn) maybeUpgradeTX() {
	if c.closed.Load() || c.txChecked.Load() {
		return
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if c.closed.Load() || c.txChecked.Load() {
		return
	}
	c.txTries++
	if upgradeVMessHalfMihomo(c.Conn, "writer", c.tracker) || c.txTries >= 4 {
		c.txChecked.Store(true)
	}
}

func (c *zxsecVMessConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.maybeUpgradeRX()
	}
	return n, err
}

func (c *zxsecVMessConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err == nil && n > 0 {
		c.maybeUpgradeTX()
	}
	return n, err
}

func (c *zxsecVMessConn) Close() error {
	c.closed.Store(true)
	err := c.Conn.Close()
	c.tracker.closeAll()
	return err
}

func isBufioWrapperType(t reflect.Type) bool {
	if t == nil {
		return false
	}
	p := t.PkgPath()
	return strings.HasPrefix(p, "github.com/metacubex/sing/common/bufio") ||
		strings.HasPrefix(p, "github.com/sagernet/sing/common/bufio")
}

func upgradeVMessHalfMihomo(root any, fieldName string, tr *zxsecConnAEADTracker) bool {
	if root == nil || tr == nil {
		return false
	}
	cur := root
	for depth := 0; cur != nil && depth < 6; depth++ {
		rv := reflect.ValueOf(cur)
		for rv.Kind() == reflect.Interface || rv.Kind() == reflect.Ptr {
			if rv.IsNil() {
				rv = reflect.Value{}
				break
			}
			rv = rv.Elem()
		}
		if rv.IsValid() && rv.Kind() == reflect.Struct && rv.CanAddr() && !isBufioWrapperType(rv.Type()) {
			if f, ok := rv.Type().FieldByName(fieldName); ok {
				fieldPtr := unsafe.Add(rv.Addr().UnsafePointer(), f.Offset)
				fv := reflect.NewAt(f.Type, fieldPtr).Elem()
				if fv.IsValid() && ((fv.Kind() != reflect.Interface && fv.Kind() != reflect.Ptr) || !fv.IsNil()) {
					upgradeNestedAEADCiphersMihomo(fv.Interface(), tr, 0)
					return true
				}
				return false
			}
		}
		up, ok := cur.(interface{ Upstream() any })
		if !ok {
			return false
		}
		next := up.Upstream()
		if next == nil || next == cur {
			return false
		}
		cur = next
	}
	return false
}

func upgradeNestedAEADCiphersMihomo(cur any, tr *zxsecConnAEADTracker, depth int) {
	if cur == nil || depth > 6 {
		return
	}
	if _, isConn := cur.(net.Conn); isConn && depth > 0 {
		return
	}
	rv := reflect.ValueOf(cur)
	if rv.Kind() == reflect.Ptr && !rv.IsNil() && rv.Elem().Kind() == reflect.Struct {
		elemType := rv.Elem().Type()
		basePtr := rv.UnsafePointer()
		for i := 0; i < elemType.NumField(); i++ {
			cf := elemType.Field(i)
			if cf.Type == mihomoAEADIfaceTyp {
				aeadPtr := (*cipher.AEAD)(unsafe.Add(basePtr, cf.Offset))
				orig := *aeadPtr
				if orig != nil && orig.NonceSize() == 12 && orig.Overhead() == 16 {
					if _, already := orig.(*trackedZXSecAEAD); !already {
						if key := extractVerifiedAESKeyFromGCM(orig); len(key) > 0 {
							hwAEAD, err := tr.newAEAD(key)
							clear(key)
							if err == nil && hwAEAD != nil {
								*aeadPtr = hwAEAD
							}
						} else if zx279133sec.FPGAChaCha20Available() {
							if ckey := extractVerifiedChaCha20Key(orig); len(ckey) == 32 {
								hwAEAD, err := tr.newChaCha20AEAD(ckey)
								clear(ckey)
								if err == nil && hwAEAD != nil {
									*aeadPtr = hwAEAD
								}
							}
						}
					}
				}
			} else if cf.Type.Kind() == reflect.Ptr || cf.Type.Kind() == reflect.Interface {
				fv := reflect.NewAt(cf.Type, unsafe.Add(basePtr, cf.Offset)).Elem()
				if fv.IsValid() && !fv.IsNil() {
					if _, isConn := fv.Interface().(net.Conn); !isConn {
						upgradeNestedAEADCiphersMihomo(fv.Interface(), tr, depth+1)
					}
				}
			}
		}
	}
	if up, ok := cur.(interface{ Upstream() any }); ok {
		next := up.Upstream()
		if next != nil && next != cur {
			if _, isConn := next.(net.Conn); !isConn {
				upgradeNestedAEADCiphersMihomo(next, tr, depth+1)
			}
		}
	}
}
