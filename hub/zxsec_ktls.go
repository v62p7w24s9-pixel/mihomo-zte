// SPDX-License-Identifier: MIT
package hub

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	gotls "crypto/tls"
	"errors"
	"hash"
	"io"
	"net"
	"os"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	tlsC "github.com/metacubex/mihomo/component/tls"

	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/hkdf"

	"zte/zx279133sec"
)

const (
	EnvMihomoNoKTLS = "MIHOMO_NO_KTLS"
	EnvPrismNoKTLS  = "PRISM_NO_KTLS"

	tlsRecordTypeAlert           uint8 = 21
	tlsRecordTypeHandshake       uint8 = 22
	tlsRecordTypeApplicationData uint8 = 23
	tlsHandshakeTypeKeyUpdate    uint8 = 24
)

// AutoKTLSTXEnabled reports whether bare-TCP TLS 1.3 connections should automatically
// offload TX encryption/framing to Linux SOL_TLS (BTTL SEC PD0 + zero-copy splice).
func AutoKTLSTXEnabled() bool {
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		return false
	}
	if isDisableFlag(os.Getenv(EnvMihomoNoKTLS)) || isDisableFlag(os.Getenv(EnvPrismNoKTLS)) {
		return false
	}
	if !zxsecHardwareAESPreferred() {
		return false
	}
	return zx279133sec.ProbeKTLSAvailable()
}

func deriveTLS13TrafficIV(suite uint16, secret []byte) []byte {
	var hashFn func() hash.Hash
	switch suite {
	case tlsSuiteAES128GCMSHA256:
		hashFn = sha256.New
	case tlsSuiteAES256GCMSHA384:
		hashFn = sha512.New384
	default:
		return nil
	}
	const ivLen = 12
	const label = "tls13 iv"
	hkdfLabel := make([]byte, 2+1+len(label)+1)
	hkdfLabel[0] = 0
	hkdfLabel[1] = ivLen
	hkdfLabel[2] = byte(len(label))
	copy(hkdfLabel[3:], label)
	hkdfLabel[3+len(label)] = 0

	out := make([]byte, ivLen)
	r := hkdf.Expand(hashFn, secret, hkdfLabel)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil
	}
	return out
}

func ktlsCipherForTLS13Suite(suite uint16) (uint16, bool) {
	switch suite {
	case tlsSuiteAES128GCMSHA256:
		return zx279133sec.TLSCipherAESGCM128, true
	case tlsSuiteAES256GCMSHA384:
		return zx279133sec.TLSCipherAESGCM256, true
	default:
		return 0, false
	}
}

func cloneUserspaceXORNonceAEAD(hcCipher any) (cipher.AEAD, bool) {
	rv := reflect.ValueOf(hcCipher)
	if !rv.IsValid() || rv.Kind() != reflect.Ptr || rv.IsNil() {
		return nil, false
	}
	elem := rv.Elem()
	if elem.Kind() != reflect.Struct {
		return nil, false
	}
	cloned := reflect.New(elem.Type())
	cloned.Elem().Set(elem)
	aead, ok := cloned.Interface().(cipher.AEAD)
	if !ok || aead.NonceSize() != 8 || aead.Overhead() != 16 {
		return nil, false
	}
	return aead, true
}

// verifyTLS13KTLSTuple cryptographically proves that (key, iv, seq) produces a
// byte-identical TLS 1.3 AES-GCM ciphertext+tag to Go's live c.out.cipher before
// attaching kernel SOL_TLS to the TCP socket (FG-PRISM3-41).
func verifyTLS13KTLSTuple(hcCipher any, key, iv []byte, seq [8]byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if len(iv) != 12 || (len(key) != 16 && len(key) != 32) {
		return false
	}
	clonedXOR, ok := cloneUserspaceXORNonceAEAD(hcCipher)
	if !ok {
		return false
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	refGCM, err := cipher.NewGCM(blk)
	if err != nil {
		return false
	}
	var nonce [12]byte
	copy(nonce[:], iv)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= seq[i]
	}
	probePT := [17]byte{'Z', 'T', 'E', '-', 'K', 'T', 'L', 'S', '-', 'P', 'R', 'O', 'B', 'E', '-', '1', tlsRecordTypeApplicationData}
	probeAAD := [5]byte{tlsRecordTypeApplicationData, 0x03, 0x03, 0x00, byte(len(probePT) + 16)}

	got := clonedXOR.Seal(nil, seq[:], probePT[:], probeAAD[:])
	want := refGCM.Seal(nil, nonce[:], probePT[:], probeAAD[:])
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func incTLSSeq(seq *[8]byte) {
	for i := 7; i >= 0; i-- {
		seq[i]++
		if seq[i] != 0 {
			return
		}
	}
}

var ktlsAttachFunc = platformEnableKTLSTX
var ktlsSendControlFunc = platformSendKTLSControlRecord

// ktlsExtractBareConnFunc strictly requires a bare *net.TCPConn in production
// (rejecting WebSocket, gRPC, HTTPUpgrade, ShadowTLS, Restls, JLS, Mux, or Pipe layers).
var ktlsExtractBareConnFunc = func(c net.Conn) (net.Conn, *net.TCPConn, syscall.RawConn, bool) {
	tcpConn, ok := c.(*net.TCPConn)
	if !ok || tcpConn == nil {
		return nil, nil, nil, false
	}
	raw, err := tcpConn.SyscallConn()
	if err != nil {
		return nil, nil, nil, false
	}
	return tcpConn, tcpConn, raw, true
}

type ktlsTXConn struct {
	net.Conn
	bareConn  net.Conn
	rawConn   syscall.RawConn
	outMu     *sync.Mutex
	outErrPtr *error
	release   *hwSessionReleaseConn
	closed    atomic.Bool
}

func (c *ktlsTXConn) NetConn() net.Conn {
	return c.bareConn
}

func (c *ktlsTXConn) ReaderReplaceable() bool {
	return false
}

func (c *ktlsTXConn) WriterReplaceable() bool {
	return !c.closed.Load()
}

func (c *ktlsTXConn) UpstreamWriter() any {
	return c.bareConn
}

func (c *ktlsTXConn) SyscallConnForRead() syscall.RawConn {
	return nil
}

func (c *ktlsTXConn) SyscallConnForWrite() syscall.RawConn {
	if c.closed.Load() {
		return nil
	}
	return c.rawConn
}

func (c *ktlsTXConn) KTLSOffloadState() (tx, rx bool) {
	return true, false
}

func (c *ktlsTXConn) ReleaseZXSecSession(dir zx279133sec.KTLSDir) bool {
	if c.release != nil {
		return c.release.releaseDir(dir)
	}
	return false
}

func (c *ktlsTXConn) ConnectionState() tls.ConnectionState {
	switch inner := c.Conn.(type) {
	case interface{ ConnectionState() tls.ConnectionState }:
		return inner.ConnectionState()
	case interface{ ConnectionState() utls.ConnectionState }:
		return tlsC.GetTLSConnectionState(c.Conn)
	case interface{ ConnectionState() gotls.ConnectionState }:
		st := inner.ConnectionState()
		return tls.ConnectionState{
			Version:            st.Version,
			HandshakeComplete:  st.HandshakeComplete,
			DidResume:          st.DidResume,
			CipherSuite:        st.CipherSuite,
			NegotiatedProtocol: st.NegotiatedProtocol,
			ServerName:         st.ServerName,
			PeerCertificates:   st.PeerCertificates,
			VerifiedChains:     st.VerifiedChains,
		}
	default:
		return tls.ConnectionState{}
	}
}

func (c *ktlsTXConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	c.outMu.Lock()
	defer c.outMu.Unlock()

	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.outErrPtr != nil && *c.outErrPtr != nil {
		return 0, *c.outErrPtr
	}
	if c.release != nil {
		c.release.maybeRekeyKTLSTXLocked()
	}
	return c.bareConn.Write(p)
}

func (c *ktlsTXConn) CloseWrite() error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	c.outMu.Lock()
	defer c.outMu.Unlock()
	if c.rawConn != nil {
		_ = ktlsSendControlFunc(c.rawConn, tlsRecordTypeAlert, []byte{1, 0})
	}
	if cw, ok := c.bareConn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *ktlsTXConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	if c.rawConn != nil && c.outMu != nil && c.outMu.TryLock() {
		_ = c.bareConn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
		_ = ktlsSendControlFunc(c.rawConn, tlsRecordTypeAlert, []byte{1, 0})
		c.outMu.Unlock()
	}
	if c.release != nil {
		return c.release.Close()
	}
	return c.bareConn.Close()
}

func (w *hwSessionReleaseConn) forwardInternalTLS13RecordToKTLS(rec []byte) (int, error) {
	totalLen := len(rec)
	buf := rec
	for len(buf) > 0 {
		if len(buf) < 5 || buf[0] != tlsRecordTypeApplicationData {
			return 0, errors.New("zxsec ktls: malformed internal TLS 1.3 record header")
		}
		recLen := int(buf[3])<<8 | int(buf[4])
		if 5+recLen > len(buf) || recLen < 17 {
			return 0, errors.New("zxsec ktls: truncated internal TLS 1.3 record")
		}
		hdr := buf[:5]
		ct := buf[5 : 5+recLen]
		buf = buf[5+recLen:]

		if w.ktlsShadowAEAD == nil {
			return 0, errors.New("zxsec ktls: missing shadow AEAD for control record")
		}
		plainWithType, err := w.ktlsShadowAEAD.Open(nil, w.ktlsShadowSeq[:], ct, hdr)
		if err != nil {
			return 0, err
		}
		incTLSSeq(&w.ktlsShadowSeq)

		idx := len(plainWithType) - 1
		for idx >= 0 && plainWithType[idx] == 0 {
			idx--
		}
		if idx < 0 {
			return 0, errors.New("zxsec ktls: missing TLS 1.3 inner content type")
		}
		innerType := plainWithType[idx]
		innerData := plainWithType[:idx]

		if err := ktlsSendControlFunc(w.ktlsRawConn, innerType, innerData); err != nil {
			return 0, err
		}
	}
	return totalLen, nil
}
