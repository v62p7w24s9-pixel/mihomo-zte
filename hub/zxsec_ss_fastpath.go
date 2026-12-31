package hub

import (
	"crypto/cipher"
	"io"
	"net"
	"reflect"
	"sync"
	"syscall"
	"unsafe"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/sing/common/buf"
	singNet "github.com/metacubex/sing/common/network"

	"zte/zx279133sec"
)

// zxsecSSFastConn wraps a sing-shadowsocks2 AEAD / AEAD-2022 client connection.
// Initial handshake Read/Write delegates verbatim to sing-shadowsocks2 so salt,
// address, EIH, and padding stay 100% spec-compliant. Once post-handshake
// shadowio.{Writer,Reader} are initialized, data-plane chunks run directly over
// zx279133sec's Arena SUBMIT_BATCH(2k) + zero-intermediate-copy socket I/O.
type zxsecSSFastConn struct {
	*zxsecTrackedConn

	txMu     sync.Mutex
	txReady  bool
	txFailed bool
	txArena  *zx279133sec.SSArenaWriter
	txNonce  []byte
	txDst    io.Writer
	txDstRaw syscall.RawConn

	rxMu     sync.Mutex
	rxReady  bool
	rxFailed bool
	rxArena    *zx279133sec.SSArenaReader
	rxNonce    []byte
	rxSrc      io.Reader
	rxSrcRaw   syscall.RawConn
	rxWaitOpts singNet.ReadWaitOptions
	rxHoldErr  error
}

var _ singNet.ReadWaiter = (*zxsecSSFastConn)(nil)

func newZXSecSSFastConn(ssConn net.Conn, tr *zxsecConnAEADTracker) net.Conn {
	base := &zxsecTrackedConn{
		ExtendedConn: N.NewExtendedConn(ssConn),
		raw:          ssConn,
		tracker:      tr,
	}
	return &zxsecSSFastConn{zxsecTrackedConn: base}
}

func (c *zxsecSSFastConn) ReaderReplaceable() bool { return false }
func (c *zxsecSSFastConn) WriterReplaceable() bool { return false }

func (c *zxsecSSFastConn) FrontHeadroom() int {
	return singNet.CalculateFrontHeadroom(c.raw)
}

func (c *zxsecSSFastConn) RearHeadroom() int {
	return singNet.CalculateRearHeadroom(c.raw)
}

func readUnexportedField(structVal reflect.Value, name string) (reflect.Value, bool) {
	if structVal.Kind() != reflect.Struct || !structVal.CanAddr() {
		return reflect.Value{}, false
	}
	f := structVal.FieldByName(name)
	if !f.IsValid() {
		return reflect.Value{}, false
	}
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem(), true
}

func extractRawConn(v any) syscall.RawConn {
	for i := 0; i < 8 && v != nil; i++ {
		if sc, ok := v.(syscall.Conn); ok {
			if raw, err := sc.SyscallConn(); err == nil && raw != nil {
				return raw
			}
		}
		if up, ok := v.(interface{ Upstream() any }); ok {
			next := up.Upstream()
			if next == v {
				break
			}
			v = next
			continue
		}
		if nc, ok := v.(interface{ NetConn() net.Conn }); ok {
			next := nc.NetConn()
			if next == v {
				break
			}
			v = next
			continue
		}
		break
	}
	return nil
}

func (c *zxsecSSFastConn) tryBindTXLocked() bool {
	if c.txReady {
		return true
	}
	if c.txFailed || c.raw == nil {
		return false
	}
	rv := reflect.ValueOf(c.raw)
	if rv.Kind() != reflect.Ptr || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		c.txFailed = true
		return false
	}
	wPtr, ok := readUnexportedField(rv.Elem(), "writer")
	if !ok || wPtr.Kind() != reflect.Ptr {
		c.txFailed = true
		return false
	}
	if wPtr.IsNil() {
		return false
	}
	wStruct := wPtr.Elem()
	if wStruct.Kind() != reflect.Struct {
		c.txFailed = true
		return false
	}

	ciphVal, ok1 := readUnexportedField(wStruct, "cipher")
	nonceVal, ok2 := readUnexportedField(wStruct, "nonce")
	dstVal, ok3 := readUnexportedField(wStruct, "writer")
	mtuVal, ok4 := readUnexportedField(wStruct, "maxPacketSize")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		c.txFailed = true
		return false
	}

	aead, ok := ciphVal.Interface().(cipher.AEAD)
	if !ok || aead == nil {
		c.txFailed = true
		return false
	}
	nonce, ok := nonceVal.Interface().([]byte)
	if !ok || len(nonce) != 12 {
		c.txFailed = true
		return false
	}
	dst, ok := dstVal.Interface().(io.Writer)
	if !ok || dst == nil {
		c.txFailed = true
		return false
	}
	maxChunk := int(mtuVal.Int())
	if maxChunk <= 0 || maxChunk > 0xFFFF {
		maxChunk = 0x3FFF
	}

	if t, ok := aead.(*trackedZXSecAEAD); ok && t != nil && t.AEAD != nil {
		aead = t.AEAD
	}
	c.txArena = zx279133sec.NewSSArenaWriter(aead, maxChunk)
	c.txNonce = nonce
	c.txDst = dst
	c.txDstRaw = extractRawConn(dst)
	c.txReady = true
	return true
}

func (c *zxsecSSFastConn) tryBindRXLocked() bool {
	if c.rxReady {
		return true
	}
	if c.rxFailed || c.raw == nil {
		return false
	}
	rv := reflect.ValueOf(c.raw)
	if rv.Kind() != reflect.Ptr || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		c.rxFailed = true
		return false
	}
	rPtr, ok := readUnexportedField(rv.Elem(), "reader")
	if !ok || rPtr.Kind() != reflect.Ptr {
		c.rxFailed = true
		return false
	}
	if rPtr.IsNil() {
		return false
	}
	rStruct := rPtr.Elem()
	if rStruct.Kind() != reflect.Struct {
		c.rxFailed = true
		return false
	}

	if cacheVal, hasCache := readUnexportedField(rStruct, "cache"); hasCache && cacheVal.Kind() == reflect.Ptr && !cacheVal.IsNil() {
		if cb, ok := cacheVal.Interface().(*buf.Buffer); ok && cb != nil {
			if !cb.IsEmpty() {
				return false
			}
			cb.Release()
			cacheVal.Set(reflect.Zero(cacheVal.Type()))
		}
	}

	ciphVal, ok1 := readUnexportedField(rStruct, "cipher")
	nonceVal, ok2 := readUnexportedField(rStruct, "nonce")
	srcVal, ok3 := readUnexportedField(rStruct, "reader")
	if !ok1 || !ok2 || !ok3 {
		c.rxFailed = true
		return false
	}

	aead, ok := ciphVal.Interface().(cipher.AEAD)
	if !ok || aead == nil {
		c.rxFailed = true
		return false
	}
	nonce, ok := nonceVal.Interface().([]byte)
	if !ok || len(nonce) != 12 {
		c.rxFailed = true
		return false
	}
	src, ok := srcVal.Interface().(io.Reader)
	if !ok || src == nil {
		c.rxFailed = true
		return false
	}

	if t, ok := aead.(*trackedZXSecAEAD); ok && t != nil && t.AEAD != nil {
		aead = t.AEAD
	}
	c.rxArena = zx279133sec.NewSSArenaReader(aead, 0xFFFF)
	c.rxNonce = nonce
	c.rxSrc = src
	c.rxSrcRaw = extractRawConn(src)
	c.rxReady = true
	return true
}

func (c *zxsecSSFastConn) Write(p []byte) (int, error) {
	c.txMu.Lock()
	defer c.txMu.Unlock()

	if !c.txReady && !c.tryBindTXLocked() {
		n, err := c.raw.Write(p)
		if err == nil {
			c.tryBindTXLocked()
		}
		return n, err
	}
	return c.txArena.WriteChunks(c.txNonce, p, c.txDst, c.txDstRaw)
}

func (c *zxsecSSFastConn) WriteBuffer(buffer *buf.Buffer) error {
	c.txMu.Lock()
	defer c.txMu.Unlock()

	if !c.txReady && !c.tryBindTXLocked() {
		err := c.ExtendedConn.WriteBuffer(buffer)
		if err == nil {
			c.tryBindTXLocked()
		}
		return err
	}
	defer buffer.Release()
	if buffer.IsEmpty() {
		return nil
	}
	_, err := c.txArena.WriteChunks(c.txNonce, buffer.Bytes(), c.txDst, c.txDstRaw)
	return err
}

func (c *zxsecSSFastConn) Read(p []byte) (int, error) {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()

	if !c.rxReady && !c.tryBindRXLocked() {
		n, err := c.raw.Read(p)
		if err == nil {
			c.tryBindRXLocked()
		}
		return n, err
	}
	return c.rxArena.ReadInto(c.rxNonce, p, c.rxSrc, c.rxSrcRaw)
}

func (c *zxsecSSFastConn) ReadBuffer(buffer *buf.Buffer) error {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()

	if !c.rxReady && !c.tryBindRXLocked() {
		err := c.ExtendedConn.ReadBuffer(buffer)
		if err == nil {
			c.tryBindRXLocked()
		}
		return err
	}
	n, err := c.rxArena.ReadInto(c.rxNonce, buffer.FreeBytes(), c.rxSrc, c.rxSrcRaw)
	if n > 0 {
		buffer.Extend(n)
	}
	return err
}

func (c *zxsecSSFastConn) InitializeReadWaiter(options singNet.ReadWaitOptions) (needCopy bool) {
	c.rxMu.Lock()
	c.rxWaitOpts = options
	c.rxMu.Unlock()
	return false
}

func (c *zxsecSSFastConn) WaitReadBuffer() (*buf.Buffer, error) {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()

	if c.rxArena != nil {
		c.rxArena.ReleaseHeldOutSlot()
	}
	if c.rxHoldErr != nil {
		err := c.rxHoldErr
		c.rxHoldErr = nil
		return nil, err
	}
	if !c.rxReady && !c.tryBindRXLocked() {
		buffer := c.rxWaitOpts.NewBuffer()
		n, err := c.raw.Read(buffer.FreeBytes())
		if err == nil {
			c.tryBindRXLocked()
		}
		if n > 0 {
			buffer.Extend(n)
			c.rxWaitOpts.PostReturn(buffer)
			return buffer, nil
		}
		buffer.Release()
		return nil, err
	}

	if c.rxArena.IsFPGA() {
		plainSlice, zc, err := c.rxArena.ReadDirectSlice(c.rxNonce, c.rxSrc, c.rxSrcRaw)
		if len(plainSlice) == 0 {
			if zc {
				c.rxArena.ReleaseHeldOutSlot()
			}
			if err == nil {
				err = io.EOF
			}
			return nil, err
		}
		if err != nil {
			c.rxHoldErr = err
		}
		if zc && !c.rxWaitOpts.NeedHeadroom() {
			return buf.As(plainSlice), nil
		}
		b := buf.NewSize(c.rxWaitOpts.FrontHeadroom + len(plainSlice) + c.rxWaitOpts.RearHeadroom)
		if c.rxWaitOpts.FrontHeadroom > 0 {
			b.Resize(c.rxWaitOpts.FrontHeadroom, 0)
		}
		_, _ = b.Write(plainSlice)
		if zc {
			c.rxArena.ReleaseHeldOutSlot()
		}
		c.rxWaitOpts.PostReturn(b)
		return b, nil
	}

	const ssFastReadSize = 65536
	buffer := buf.NewSize(c.rxWaitOpts.FrontHeadroom + ssFastReadSize + c.rxWaitOpts.RearHeadroom)
	buffer.Resize(c.rxWaitOpts.FrontHeadroom, 0)
	dst := buffer.FreeBytes()
	if len(dst) > ssFastReadSize {
		dst = dst[:ssFastReadSize]
	}
	n, err := c.rxArena.ReadInto(c.rxNonce, dst, c.rxSrc, c.rxSrcRaw)
	if n > 0 {
		buffer.Extend(n)
		c.rxWaitOpts.PostReturn(buffer)
		return buffer, nil
	}
	buffer.Release()
	return nil, err
}

func (c *zxsecSSFastConn) Close() error {
	if c.raw != nil {
		_ = c.raw.Close()
	}
	c.txMu.Lock()
	c.txMu.Unlock()
	c.rxMu.Lock()
	if c.rxArena != nil {
		c.rxArena.Close()
	}
	c.rxMu.Unlock()
	return c.zxsecTrackedConn.Close()
}
