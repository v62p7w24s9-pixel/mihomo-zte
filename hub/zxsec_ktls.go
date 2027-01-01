// SPDX-License-Identifier: MIT
package hub

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	gotls "crypto/tls"
	"errors"
	"fmt"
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
	"github.com/metacubex/sing/common/buf"
	singNet "github.com/metacubex/sing/common/network"

	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/hkdf"

	"zte/zx279133sec"
)

const (
	EnvMihomoNoKTLS = "MIHOMO_NO_KTLS"
	EnvPrismNoKTLS  = "PRISM_NO_KTLS"

	tlsRecordTypeChangeCipherSpec uint8 = 20
	tlsRecordTypeAlert            uint8 = 21
	tlsRecordTypeHandshake        uint8 = 22
	tlsRecordTypeApplicationData  uint8 = 23

	tlsHandshakeTypeNewSessionTicket uint8 = 4
	tlsHandshakeTypeKeyUpdate        uint8 = 24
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

func deriveTLS13NextTrafficSecret(suite uint16, secret []byte) []byte {
	var hashFn func() hash.Hash
	var secretLen int
	switch suite {
	case tlsSuiteAES128GCMSHA256:
		hashFn = sha256.New
		secretLen = sha256.Size
	case tlsSuiteAES256GCMSHA384:
		hashFn = sha512.New384
		secretLen = sha512.Size384
	default:
		return nil
	}
	const label = "tls13 traffic upd"
	hkdfLabel := make([]byte, 2+1+len(label)+1)
	hkdfLabel[0] = byte(secretLen >> 8)
	hkdfLabel[1] = byte(secretLen)
	hkdfLabel[2] = byte(len(label))
	copy(hkdfLabel[3:], label)
	hkdfLabel[3+len(label)] = 0

	out := make([]byte, secretLen)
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
var ktlsAttachRXFunc = platformEnableKTLSRX
var ktlsSendControlFunc = platformSendKTLSControlRecord
var ktlsRecvRecordFunc = platformRecvKTLSRecord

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
	tcpConn   *net.TCPConn
	rawConn   syscall.RawConn
	inMu      *sync.Mutex
	outMu     *sync.Mutex
	outErrPtr *error
	release   *hwSessionReleaseConn
	closed    atomic.Bool

	ktlsRX          bool
	tlsSuite        uint16
	ktlsSuite       uint16
	rxSecret        []byte
	txSecret        []byte
	rxErr           error
	rxHandBuf       []byte
	rxAlertBuf      [2]byte
	rxAlertLen      int
	rxAppStash      []byte
	rxSmallBuf      []byte
	readWaitOptions singNet.ReadWaitOptions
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
	return true, c.ktlsRX
}

func (c *ktlsTXConn) InitializeReadWaiter(options singNet.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions = options
	return false
}

func (c *ktlsTXConn) WaitReadBuffer() (*buf.Buffer, error) {
	if !c.ktlsRX {
		buffer := c.readWaitOptions.NewBuffer()
		n, err := c.Conn.Read(buffer.FreeBytes())
		if n > 0 {
			buffer.Extend(n)
			c.readWaitOptions.PostReturn(buffer)
			return buffer, nil
		}
		buffer.Release()
		return nil, err
	}

	const ktlsRXReadSize = 65536
	buffer := buf.NewSize(c.readWaitOptions.FrontHeadroom + ktlsRXReadSize + c.readWaitOptions.RearHeadroom)
	buffer.Resize(c.readWaitOptions.FrontHeadroom, 0)
	dst := buffer.FreeBytes()
	if len(dst) > ktlsRXReadSize {
		dst = dst[:ktlsRXReadSize]
	}
	n, err := c.Read(dst)
	if n > 0 {
		buffer.Extend(n)
		c.readWaitOptions.PostReturn(buffer)
		return buffer, nil
	}
	buffer.Release()
	return nil, err
}

func (c *ktlsTXConn) Read(p []byte) (int, error) {
	if !c.ktlsRX {
		return c.Conn.Read(p)
	}
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if c.inMu != nil {
		c.inMu.Lock()
		defer c.inMu.Unlock()
	}
	return c.readKTLSAppDataLocked(p)
}

func (c *ktlsTXConn) readKTLSAppDataLocked(p []byte) (int, error) {
	const maxCtrlRecords = 32
	for iter := 0; iter < maxCtrlRecords; iter++ {
		if len(c.rxAppStash) > 0 {
			n := copy(p, c.rxAppStash)
			remaining := len(c.rxAppStash) - n
			if remaining > 0 {
				copy(c.rxAppStash, c.rxAppStash[n:])
			}
			c.rxAppStash = c.rxAppStash[:remaining]
			return n, nil
		}
		if c.rxErr != nil {
			return 0, c.rxErr
		}
		if c.closed.Load() {
			return 0, net.ErrClosed
		}

		target := p
		usingScratch := false
		if len(p) < 512 {
			if len(c.rxSmallBuf) == 0 {
				c.rxSmallBuf = make([]byte, 4096)
			}
			target = c.rxSmallBuf
			usingScratch = true
		}

		recType, n, err := ktlsRecvRecordFunc(c.rawConn, target)
		if err != nil {
			c.rxErr = err
			return 0, err
		}
		if n <= 0 {
			c.rxErr = io.EOF
			return 0, io.EOF
		}

		switch recType {
		case tlsRecordTypeApplicationData:
			if !usingScratch {
				return n, nil
			}
			copied := copy(p, target[:n])
			if copied < n {
				c.rxAppStash = append(c.rxAppStash[:0], target[copied:n]...)
			}
			return copied, nil

		case tlsRecordTypeChangeCipherSpec:
			continue

		case tlsRecordTypeAlert:
			for _, b := range target[:n] {
				if c.rxAlertLen < 2 {
					c.rxAlertBuf[c.rxAlertLen] = b
					c.rxAlertLen++
				}
			}
			if c.rxAlertLen < 2 {
				continue
			}
			level, desc := c.rxAlertBuf[0], c.rxAlertBuf[1]
			c.rxAlertLen = 0
			if desc == 0 {
				c.rxErr = io.EOF
				return 0, io.EOF
			}
			c.rxErr = fmt.Errorf("zxsec ktls rx: remote alert level=%d desc=%d", level, desc)
			return 0, c.rxErr

		case tlsRecordTypeHandshake:
			if err := c.handleKTLSHandshakeLocked(target[:n]); err != nil {
				c.rxErr = err
				return 0, err
			}
			continue

		default:
			c.rxErr = fmt.Errorf("zxsec ktls rx: unexpected record type %d", recType)
			return 0, c.rxErr
		}
	}
	c.rxErr = errors.New("zxsec ktls rx: too many consecutive control records")
	return 0, c.rxErr
}

func (c *ktlsTXConn) handleKTLSHandshakeLocked(data []byte) error {
	c.rxHandBuf = append(c.rxHandBuf, data...)
	if len(c.rxHandBuf) > 65536 {
		return errors.New("zxsec ktls rx: post-handshake buffer overflow")
	}
	for len(c.rxHandBuf) >= 4 {
		msgType := c.rxHandBuf[0]
		msgLen := int(c.rxHandBuf[1])<<16 | int(c.rxHandBuf[2])<<8 | int(c.rxHandBuf[3])
		if 4+msgLen > len(c.rxHandBuf) {
			break
		}
		body := c.rxHandBuf[4 : 4+msgLen]
		switch msgType {
		case tlsHandshakeTypeNewSessionTicket:
			// RFC 8446 Section 4.6.1: ignore post-handshake session tickets on proxy client sockets.
		case tlsHandshakeTypeKeyUpdate:
			if msgLen != 1 || (body[0] != 0 && body[0] != 1) {
				return errors.New("zxsec ktls rx: invalid KeyUpdate message")
			}
			if err := c.rekeyKTLSRXLocked(body[0] == 1); err != nil {
				return err
			}
		default:
			return fmt.Errorf("zxsec ktls rx: unsupported post-handshake message %d", msgType)
		}
		remaining := len(c.rxHandBuf) - (4 + msgLen)
		if remaining > 0 {
			copy(c.rxHandBuf, c.rxHandBuf[4+msgLen:])
		}
		c.rxHandBuf = c.rxHandBuf[:remaining]
	}
	return nil
}

func (c *ktlsTXConn) rekeyKTLSRXLocked(updateRequested bool) error {
	nextRX := deriveTLS13NextTrafficSecret(c.tlsSuite, c.rxSecret)
	if len(nextRX) == 0 {
		return errors.New("zxsec ktls rx: failed to derive next RX secret")
	}
	rxKey := deriveTLS13TrafficKey(c.tlsSuite, nextRX)
	rxIV := deriveTLS13TrafficIV(c.tlsSuite, nextRX)
	defer func() {
		clear(rxKey)
		clear(rxIV)
	}()
	var zeroSeq [8]byte
	if err := ktlsAttachRXFunc(c.tcpConn, c.rawConn, zx279133sec.TLSVersion13, c.ktlsSuite, rxKey, rxIV, zeroSeq[:]); err != nil {
		zxsecTLSKeyUpdateFailures.Add(1)
		return err
	}
	clear(c.rxSecret)
	c.rxSecret = nextRX
	zxsecTLSKeyUpdateReupgrades.Add(1)

	if updateRequested && len(c.txSecret) > 0 && c.outMu != nil {
		// Lock order matches crypto/tls (inMu already held -> outMu).
		c.outMu.Lock()
		defer c.outMu.Unlock()
		if !c.closed.Load() {
			keyUpdateResp := [5]byte{tlsHandshakeTypeKeyUpdate, 0, 0, 1, 0}
			if err := ktlsSendControlFunc(c.rawConn, tlsRecordTypeHandshake, keyUpdateResp[:]); err != nil {
				return err
			}
			nextTX := deriveTLS13NextTrafficSecret(c.tlsSuite, c.txSecret)
			txKey := deriveTLS13TrafficKey(c.tlsSuite, nextTX)
			txIV := deriveTLS13TrafficIV(c.tlsSuite, nextTX)
			defer func() {
				clear(txKey)
				clear(txIV)
			}()
			if err := ktlsAttachFunc(c.tcpConn, c.rawConn, zx279133sec.TLSVersion13, c.ktlsSuite, txKey, txIV, zeroSeq[:]); err != nil {
				zxsecTLSKeyUpdateFailures.Add(1)
				return err
			}
			clear(c.txSecret)
			c.txSecret = nextTX
			zxsecTLSKeyUpdateReupgrades.Add(1)
		}
	}
	return nil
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
	if c.outMu != nil && c.outMu.TryLock() {
		if c.rawConn != nil && c.bareConn != nil {
			_ = c.bareConn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
			_ = ktlsSendControlFunc(c.rawConn, tlsRecordTypeAlert, []byte{1, 0})
		}
		clear(c.txSecret)
		c.txSecret = nil
		c.outMu.Unlock()
	}
	if c.inMu != nil && c.inMu.TryLock() {
		clear(c.rxSecret)
		c.rxSecret = nil
		c.rxHandBuf = nil
		c.rxAppStash = nil
		c.rxSmallBuf = nil
		c.inMu.Unlock()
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
