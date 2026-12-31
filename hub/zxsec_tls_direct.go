package hub

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	gotls "crypto/tls"
	"encoding/binary"
	"hash"
	"io"
	"net"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	tlsC "github.com/metacubex/mihomo/component/tls"

	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"zte/zx279133sec"
)

const (
	tlsVersion13             uint16 = 0x0304
	tlsSuiteAES128GCMSHA256  uint16 = 0x1301
	tlsSuiteAES256GCMSHA384        uint16 = 0x1302
)

// tlsHalfOffsets caches verified struct field offsets for *tls.Conn, *utls.Conn, and *gotls.Conn.
type tlsHalfOffsets struct {
	valid            bool
	connOff          uintptr
	versOff          uintptr
	suiteOff         uintptr
	hsDoneOff        uintptr
	inOff            uintptr
	outOff           uintptr
	muOff            uintptr
	cipherOff        uintptr
	hasTrafficSecret bool
	secretOff        uintptr
	hasSeq           bool
	seqOff           uintptr
	hasErr           bool
	errOff           uintptr
	hasRXBuffers     bool
	rawInputOff      uintptr
	inputOff         uintptr
	handOff          uintptr
}

var (
	tlsOffsetsCache sync.Map // map[reflect.Type]tlsHalfOffsets
	netConnIfaceTyp = reflect.TypeOf((*net.Conn)(nil)).Elem()
	aeadIfaceTyp    = reflect.TypeOf((*cipher.AEAD)(nil)).Elem()
	errorIfaceTyp   = reflect.TypeOf((*error)(nil)).Elem()
	mutexTyp        = reflect.TypeOf(sync.Mutex{})
	atomicBoolTyp   = reflect.TypeOf(atomic.Bool{})
	byteSliceTyp    = reflect.TypeOf([]byte(nil))
	bytesBufferTyp  = reflect.TypeOf(bytes.Buffer{})
	bytesReaderTyp  = reflect.TypeOf(bytes.Reader{})
	ktlsTestForceOK atomic.Bool
)

// hwSessionReleaseConn sits in-place at internal c.conn inside tls.Conn / utls.Conn / gotls.Conn
// so outer TLS connection concrete types remain 100% unchanged while guaranteeing microsecond-level
// release of both TX and RX SEC hardware session slots on Close() or Vision raw splice, and
// transparent re-upgrade across TLS 1.3 KeyUpdate / TLS 1.2 renegotiation.
type hwSessionReleaseConn struct {
	net.Conn
	sessMu             sync.Mutex
	txHW               any
	rxHW               any
	txReleased         atomic.Bool
	rxReleased         atomic.Bool
	closed             atomic.Bool
	connPtr            unsafe.Pointer
	off                tlsHalfOffsets
	installedInCipher  any
	installedOutCipher any
	ktlsTX             bool
	ktlsTCPConn        *net.TCPConn
	ktlsRawConn        syscall.RawConn
	ktlsSuite          uint16
	ktlsShadowAEAD     cipher.AEAD
	ktlsShadowSeq      [8]byte
}

func sameInterface(a, b any) bool {
	return *(*[2]uintptr)(unsafe.Pointer(&a)) == *(*[2]uintptr)(unsafe.Pointer(&b))
}

func (w *hwSessionReleaseConn) Upstream() any {
	return w.Conn
}

func (w *hwSessionReleaseConn) NetConn() net.Conn {
	return w.Conn
}

func (w *hwSessionReleaseConn) ReaderReplaceable() bool {
	return true
}

func (w *hwSessionReleaseConn) WriterReplaceable() bool {
	return true
}

func (w *hwSessionReleaseConn) Read(b []byte) (int, error) {
	if !w.closed.Load() && !w.rxReleased.Load() && w.connPtr != nil {
		w.maybeReupgradeIn()
	}
	return w.Conn.Read(b)
}

func (w *hwSessionReleaseConn) Write(b []byte) (int, error) {
	if w.ktlsTX {
		return w.forwardInternalTLS13RecordToKTLS(b)
	}
	if !w.closed.Load() && !w.txReleased.Load() && w.connPtr != nil {
		w.maybeReupgradeOut()
	}
	return w.Conn.Write(b)
}

func (w *hwSessionReleaseConn) maybeRekeyKTLSTXLocked() {
	if !w.ktlsTX || w.closed.Load() || w.connPtr == nil || !w.off.hasTrafficSecret || !w.off.hasSeq {
		return
	}
	outPtr := unsafe.Add(w.connPtr, w.off.outOff)
	outCipherPtr := (*any)(unsafe.Add(outPtr, w.off.cipherOff))
	cur := *outCipherPtr
	if cur == nil || sameInterface(cur, w.installedOutCipher) {
		return
	}
	w.installedOutCipher = cur
	secret := *(*[]byte)(unsafe.Add(outPtr, w.off.secretOff))
	seq := *(*[8]byte)(unsafe.Add(outPtr, w.off.seqOff))
	suite := *(*uint16)(unsafe.Add(w.connPtr, w.off.suiteOff))
	if cloned, ok := cloneUserspaceXORNonceAEAD(cur); ok {
		w.ktlsShadowAEAD = cloned
		w.ktlsShadowSeq = seq
	}
	txKey := deriveTLS13TrafficKey(suite, secret)
	txIV := deriveTLS13TrafficIV(suite, secret)
	defer func() {
		clear(txKey)
		clear(txIV)
	}()
	if len(txKey) > 0 && len(txIV) == 12 && verifyTLS13KTLSTuple(cur, txKey, txIV, seq) {
		if err := ktlsAttachFunc(w.ktlsTCPConn, w.ktlsRawConn, zx279133sec.TLSVersion13, w.ktlsSuite, txKey, txIV, seq[:]); err == nil {
			zxsecTLSKeyUpdateReupgrades.Add(1)
		} else {
			zxsecTLSKeyUpdateFailures.Add(1)
		}
	}
}

func (w *hwSessionReleaseConn) maybeReupgradeIn() {
	inPtr := unsafe.Add(w.connPtr, w.off.inOff)
	inCipherPtr := (*any)(unsafe.Add(inPtr, w.off.cipherOff))
	cur := *inCipherPtr
	if cur == nil || sameInterface(cur, w.installedInCipher) {
		return
	}
	if !zxsecAnyHardwareActive() {
		w.installedInCipher = cur
		return
	}
	vers := *(*uint16)(unsafe.Add(w.connPtr, w.off.versOff))
	suite := *(*uint16)(unsafe.Add(w.connPtr, w.off.suiteOff))
	var secret []byte
	if w.off.hasTrafficSecret {
		secret = *(*[]byte)(unsafe.Add(inPtr, w.off.secretOff))
	}
	newCipher, newHW, _, status := buildUpgradedHalfCipher(cur, vers, suite, secret, true)
	if status != halfStatusOK || newHW == nil {
		if status != halfStatusAlreadyUpgraded {
			zxsecTLSKeyUpdateFailures.Add(1)
			w.sessMu.Lock()
			oldHW := w.rxHW
			w.rxHW = nil
			w.sessMu.Unlock()
			zx279133sec.CloseCloser(oldHW)
		}
		w.installedInCipher = cur
		return
	}
	w.sessMu.Lock()
	if w.closed.Load() || w.rxReleased.Load() {
		w.sessMu.Unlock()
		zx279133sec.CloseCloser(newHW)
		return
	}
	oldHW := w.rxHW
	w.rxHW = newHW
	w.sessMu.Unlock()

	*inCipherPtr = newCipher
	w.installedInCipher = newCipher
	zx279133sec.CloseCloser(oldHW)
	zxsecTLSKeyUpdateReupgrades.Add(1)
}

func (w *hwSessionReleaseConn) maybeReupgradeOut() {
	outPtr := unsafe.Add(w.connPtr, w.off.outOff)
	outCipherPtr := (*any)(unsafe.Add(outPtr, w.off.cipherOff))
	cur := *outCipherPtr
	if cur == nil || sameInterface(cur, w.installedOutCipher) {
		return
	}
	if !zxsecAnyHardwareActive() {
		w.installedOutCipher = cur
		return
	}
	vers := *(*uint16)(unsafe.Add(w.connPtr, w.off.versOff))
	suite := *(*uint16)(unsafe.Add(w.connPtr, w.off.suiteOff))
	var secret []byte
	if w.off.hasTrafficSecret {
		secret = *(*[]byte)(unsafe.Add(outPtr, w.off.secretOff))
	}
	newCipher, newHW, _, status := buildUpgradedHalfCipher(cur, vers, suite, secret, false)
	if status != halfStatusOK || newHW == nil {
		if status != halfStatusAlreadyUpgraded {
			zxsecTLSKeyUpdateFailures.Add(1)
			w.sessMu.Lock()
			oldHW := w.txHW
			w.txHW = nil
			w.sessMu.Unlock()
			zx279133sec.CloseCloser(oldHW)
		}
		w.installedOutCipher = cur
		return
	}
	w.sessMu.Lock()
	if w.closed.Load() || w.txReleased.Load() {
		w.sessMu.Unlock()
		zx279133sec.CloseCloser(newHW)
		return
	}
	oldHW := w.txHW
	w.txHW = newHW
	w.sessMu.Unlock()

	*outCipherPtr = newCipher
	w.installedOutCipher = newCipher
	zx279133sec.CloseCloser(oldHW)
	zxsecTLSKeyUpdateReupgrades.Add(1)
}

func (w *hwSessionReleaseConn) releaseDir(dir zx279133sec.KTLSDir) bool {
	switch dir {
	case 0:
		tx := w.releaseDir(zx279133sec.KTLSTX)
		rx := w.releaseDir(zx279133sec.KTLSRX)
		return tx || rx
	case zx279133sec.KTLSTX:
		if !w.txReleased.CompareAndSwap(false, true) {
			return false
		}
		w.sessMu.Lock()
		hw := w.txHW
		w.txHW = nil
		w.sessMu.Unlock()
		if hw != nil {
			zx279133sec.CloseCloser(hw)
			zxsecTLSVisionDirectTXReleases.Add(1)
			return true
		}
	case zx279133sec.KTLSRX:
		if !w.rxReleased.CompareAndSwap(false, true) {
			return false
		}
		w.sessMu.Lock()
		hw := w.rxHW
		w.rxHW = nil
		w.sessMu.Unlock()
		if hw != nil {
			zx279133sec.CloseCloser(hw)
			zxsecTLSVisionDirectRXReleases.Add(1)
			return true
		}
	}
	return false
}

func (w *hwSessionReleaseConn) Close() error {
	w.closed.Store(true)
	w.txReleased.Store(true)
	w.rxReleased.Store(true)
	var err error
	if w.Conn != nil {
		err = w.Conn.Close()
	}
	w.sessMu.Lock()
	tx, rx := w.txHW, w.rxHW
	w.txHW, w.rxHW = nil, nil
	w.sessMu.Unlock()
	zx279133sec.CloseCloser(tx)
	zx279133sec.CloseCloser(rx)
	return err
}

// releaseZXSecTLSSession releases the TX or RX hardware SEC session attached to a
// TLS connection (or its inner hwSessionReleaseConn) early, e.g. when VLESS Vision
// switches a direction into commandPaddingDirect raw TCP splice.
func releaseZXSecTLSSession(conn net.Conn, dir zx279133sec.KTLSDir) bool {
	cur := conn
	for depth := 0; cur != nil && depth < 8; depth++ {
		if kc, ok := cur.(interface{ ReleaseZXSecSession(zx279133sec.KTLSDir) bool }); ok {
			return kc.ReleaseZXSecSession(dir)
		}
		if w, ok := cur.(*hwSessionReleaseConn); ok {
			return w.releaseDir(dir)
		}
		if nc, ok := cur.(interface{ NetConn() net.Conn }); ok {
			if next := nc.NetConn(); next != nil && next != cur {
				cur = next
				continue
			}
		}
		if up, ok := cur.(interface{ Upstream() any }); ok {
			if next, ok := up.Upstream().(net.Conn); ok && next != nil && next != cur {
				cur = next
				continue
			}
		}
		if connType, connPtr, ok := resolveTLSConnTarget(cur); ok {
			if off := getTLSHalfOffsets(connType); off.valid {
				next := *(*net.Conn)(unsafe.Add(connPtr, off.connOff))
				runtime.KeepAlive(cur)
				if next != nil && next != cur {
					cur = next
					continue
				}
			}
		}
		break
	}
	return false
}

func getTLSHalfOffsets(t reflect.Type) tlsHalfOffsets {
	if cached, ok := tlsOffsetsCache.Load(t); ok {
		return cached.(tlsHalfOffsets)
	}
	off := probeTLSHalfOffsets(t)
	tlsOffsetsCache.Store(t, off)
	return off
}

func probeTLSHalfOffsets(t reflect.Type) (off tlsHalfOffsets) {
	if t == nil || t.Kind() != reflect.Struct {
		return off
	}
	connField, ok := t.FieldByName("conn")
	if !ok || connField.Type != netConnIfaceTyp {
		return off
	}
	versField, ok := t.FieldByName("vers")
	if !ok || versField.Type.Kind() != reflect.Uint16 {
		return off
	}
	suiteField, ok := t.FieldByName("cipherSuite")
	if !ok || suiteField.Type.Kind() != reflect.Uint16 {
		return off
	}
	hsField, ok := t.FieldByName("isHandshakeComplete")
	if !ok || hsField.Type != atomicBoolTyp {
		return off
	}
	inField, ok := t.FieldByName("in")
	if !ok || inField.Type.Kind() != reflect.Struct {
		return off
	}
	outField, ok := t.FieldByName("out")
	if !ok || outField.Type != inField.Type {
		return off
	}

	hcType := inField.Type
	muField, ok := hcType.FieldByName("Mutex")
	if !ok || muField.Type != mutexTyp {
		return off
	}
	cipherField, ok := hcType.FieldByName("cipher")
	if !ok || cipherField.Type.Kind() != reflect.Interface || cipherField.Type.NumMethod() != 0 {
		return off
	}

	off = tlsHalfOffsets{
		valid:     true,
		connOff:   connField.Offset,
		versOff:   versField.Offset,
		suiteOff:  suiteField.Offset,
		hsDoneOff: hsField.Offset,
		inOff:     inField.Offset,
		outOff:    outField.Offset,
		muOff:     muField.Offset,
		cipherOff: cipherField.Offset,
	}
	if secretField, ok := hcType.FieldByName("trafficSecret"); ok && secretField.Type == byteSliceTyp {
		off.hasTrafficSecret = true
		off.secretOff = secretField.Offset
	}
	if seqField, ok := hcType.FieldByName("seq"); ok &&
		seqField.Type.Kind() == reflect.Array &&
		seqField.Type.Len() == 8 &&
		seqField.Type.Elem().Kind() == reflect.Uint8 {
		off.hasSeq = true
		off.seqOff = seqField.Offset
	}
	if errField, ok := hcType.FieldByName("err"); ok && errField.Type == errorIfaceTyp {
		off.hasErr = true
		off.errOff = errField.Offset
	}
	rawInField, okRawIn := t.FieldByName("rawInput")
	inBufField, okInBuf := t.FieldByName("input")
	handField, okHand := t.FieldByName("hand")
	if okRawIn && rawInField.Type == bytesBufferTyp &&
		okInBuf && inBufField.Type == bytesReaderTyp &&
		okHand && handField.Type == bytesBufferTyp {
		off.hasRXBuffers = true
		off.rawInputOff = rawInField.Offset
		off.inputOff = inBufField.Offset
		off.handOff = handField.Offset
	}
	return off
}

func resolveTLSConnTarget(conn net.Conn) (reflect.Type, unsafe.Pointer, bool) {
	var cur any = conn
	for depth := 0; depth < 8 && cur != nil; depth++ {
		switch v := cur.(type) {
		case *tls.Conn:
			if v == nil {
				return nil, nil, false
			}
			return reflect.TypeOf(v).Elem(), unsafe.Pointer(v), true
		case *tlsC.UConn:
			if v == nil || v.Conn == nil {
				return nil, nil, false
			}
			return reflect.TypeOf(v.Conn).Elem(), unsafe.Pointer(v.Conn), true
		case *utls.Conn:
			if v == nil {
				return nil, nil, false
			}
			return reflect.TypeOf(v).Elem(), unsafe.Pointer(v), true
		case *gotls.Conn:
			if v == nil {
				return nil, nil, false
			}
			return reflect.TypeOf(v).Elem(), unsafe.Pointer(v), true
		}
		u, ok := cur.(interface{ Upstream() any })
		if !ok {
			break
		}
		next := u.Upstream()
		if next == nil || next == cur {
			break
		}
		cur = next
	}
	return nil, nil, false
}

// upgradeZXSecTLSConn upgrades a handshaked TLS/uTLS connection in-place to use
// hardware AES-GCM or TLS 1.2 AES-CBC on both halfConns and installs hwSessionReleaseConn
// at c.conn, returning the outer TLS connection unmodified.
func upgradeZXSecTLSConn(conn net.Conn) net.Conn {
	return upgradeZXSecTLSConnWithKTLS(conn, false)
}

func upgradeZXSecTLSConnWithKTLS(conn net.Conn, allowKTLSTX bool) net.Conn {
	if conn == nil {
		return conn
	}
	if _, alreadyKTLS := conn.(*ktlsTXConn); alreadyKTLS {
		zxsecTLSSkipAlreadyUpgraded.Add(1)
		return conn
	}
	zxsecTLSUpgradeAttempts.Add(1)
	if !zxsecAnyHardwareActive() {
		zxsecTLSSkipDisabled.Add(1)
		return conn
	}

	connType, connPtr, ok := resolveTLSConnTarget(conn)
	if !ok {
		zxsecTLSSkipUnsupportedType.Add(1)
		return conn
	}
	off := getTLSHalfOffsets(connType)
	if !off.valid {
		zxsecTLSSkipUnsupportedType.Add(1)
		return conn
	}

	hsDone := (*atomic.Bool)(unsafe.Add(connPtr, off.hsDoneOff))
	if !hsDone.Load() {
		zxsecTLSSkipHandshakeIncomplete.Add(1)
		return conn
	}

	inPtr := unsafe.Add(connPtr, off.inOff)
	outPtr := unsafe.Add(connPtr, off.outOff)
	inMu := (*sync.Mutex)(unsafe.Add(inPtr, off.muOff))
	outMu := (*sync.Mutex)(unsafe.Add(outPtr, off.muOff))

	// Lock order MUST match crypto/tls (c.in.Lock() before c.out.Lock()) to avoid AB-BA deadlocks.
	inMu.Lock()
	outMu.Lock()
	defer func() {
		outMu.Unlock()
		inMu.Unlock()
		runtime.KeepAlive(conn)
	}()

	innerConnPtr := (*net.Conn)(unsafe.Add(connPtr, off.connOff))
	origNetConn := *innerConnPtr
	if origNetConn == nil {
		zxsecTLSSkipUnsupportedType.Add(1)
		return conn
	}
	if _, already := origNetConn.(*hwSessionReleaseConn); already {
		zxsecTLSSkipAlreadyUpgraded.Add(1)
		return conn
	}

	inCipherPtr := (*any)(unsafe.Add(inPtr, off.cipherOff))
	outCipherPtr := (*any)(unsafe.Add(outPtr, off.cipherOff))
	if *inCipherPtr == nil || *outCipherPtr == nil {
		zxsecTLSSkipHandshakeIncomplete.Add(1)
		return conn
	}

	vers := *(*uint16)(unsafe.Add(connPtr, off.versOff))
	suite := *(*uint16)(unsafe.Add(connPtr, off.suiteOff))

	var inSecret, outSecret []byte
	if off.hasTrafficSecret {
		inSecret = *(*[]byte)(unsafe.Add(inPtr, off.secretOff))
		outSecret = *(*[]byte)(unsafe.Add(outPtr, off.secretOff))
	}

	// Attempt bare-TCP TLS 1.3 SOL_TLS TX offload (BTTL SEC PD0 + splice) when explicitly allowed.
	if allowKTLSTX && (AutoKTLSTXEnabled() || ktlsTestForceOK.Load()) {
		bareConn, tcpConn, rawSyscallConn, isBareTCP := ktlsExtractBareConnFunc(origNetConn)
		ktlsSuite, suiteOK := ktlsCipherForTLS13Suite(suite)
		if isBareTCP && bareConn != nil && vers == tlsVersion13 && suiteOK &&
			off.hasTrafficSecret && off.hasSeq && len(outSecret) > 0 {
			outSeq := *(*[8]byte)(unsafe.Add(outPtr, off.seqOff))
			txKey := deriveTLS13TrafficKey(suite, outSecret)
			txIV := deriveTLS13TrafficIV(suite, outSecret)
			tupleOK := verifyTLS13KTLSTuple(*outCipherPtr, txKey, txIV, outSeq)
			var attachErr error
			if tupleOK {
				attachErr = ktlsAttachFunc(tcpConn, rawSyscallConn, zx279133sec.TLSVersion13, ktlsSuite, txKey, txIV, outSeq[:])
			}
			clear(txKey)
			clear(txIV)
			if tupleOK && attachErr == nil {
				ktlsRX := false
				var rxSecretCopy, txSecretCopy []byte
				if off.hasRXBuffers && len(inSecret) > 0 {
					rawInputBuf := (*bytes.Buffer)(unsafe.Add(connPtr, off.rawInputOff))
					inputRdr := (*bytes.Reader)(unsafe.Add(connPtr, off.inputOff))
					handBuf := (*bytes.Buffer)(unsafe.Add(connPtr, off.handOff))
					if rawInputBuf.Len() == 0 && inputRdr.Len() == 0 && handBuf.Len() == 0 {
						inSeq := *(*[8]byte)(unsafe.Add(inPtr, off.seqOff))
						rxKey := deriveTLS13TrafficKey(suite, inSecret)
						rxIV := deriveTLS13TrafficIV(suite, inSecret)
						if verifyTLS13KTLSTuple(*inCipherPtr, rxKey, rxIV, inSeq) {
							if err := ktlsAttachRXFunc(tcpConn, rawSyscallConn, zx279133sec.TLSVersion13, ktlsSuite, rxKey, rxIV, inSeq[:]); err == nil {
								ktlsRX = true
								rxSecretCopy = append([]byte(nil), inSecret...)
								txSecretCopy = append([]byte(nil), outSecret...)
							}
						}
						clear(rxKey)
						clear(rxIV)
					}
				}

				var (
					newInCipher any
					rxHW        any
					statusIn    halfUpgradeStatus
				)
				if ktlsRX {
					newInCipher = *inCipherPtr
					statusIn = halfStatusOK
				} else {
					// TX is offloaded to kernel SOL_TLS (PD0); upgrade RX to PD1/PD2 userspace pool.
					newInCipher, rxHW, _, statusIn = buildUpgradedHalfCipher(*inCipherPtr, vers, suite, inSecret, true)
					if statusIn == halfStatusOK {
						*inCipherPtr = newInCipher
					} else {
						recordHalfUpgradeSkip(statusIn, suite)
						newInCipher = *inCipherPtr
					}
				}
				shadowAEAD, _ := cloneUserspaceXORNonceAEAD(*outCipherPtr)
				rel := &hwSessionReleaseConn{
					Conn:               origNetConn,
					rxHW:               rxHW,
					connPtr:            connPtr,
					off:                off,
					installedInCipher:  newInCipher,
					installedOutCipher: *outCipherPtr,
					ktlsTX:             true,
					ktlsTCPConn:        tcpConn,
					ktlsRawConn:        rawSyscallConn,
					ktlsSuite:          ktlsSuite,
					ktlsShadowAEAD:     shadowAEAD,
					ktlsShadowSeq:      outSeq,
				}
				rel.txReleased.Store(true)
				if ktlsRX {
					rel.rxReleased.Store(true)
				}
				*innerConnPtr = rel
				var outErrPtr *error
				if off.hasErr {
					outErrPtr = (*error)(unsafe.Add(outPtr, off.errOff))
				}
				zxsecTLSKTLSTXUpgraded.Add(1)
				if statusIn == halfStatusOK {
					zxsecTLSUpgradeOKGCM.Add(1)
				}
				return &ktlsTXConn{
					Conn:      conn,
					bareConn:  bareConn,
					tcpConn:   tcpConn,
					rawConn:   rawSyscallConn,
					inMu:      inMu,
					outMu:     outMu,
					outErrPtr: outErrPtr,
					release:   rel,
					ktlsRX:    ktlsRX,
					tlsSuite:  suite,
					ktlsSuite: ktlsSuite,
					rxSecret:  rxSecretCopy,
					txSecret:  txSecretCopy,
				}
			}
		}
		zxsecTLSKTLSFallbackPD1.Add(1)
	}

	newOutCipher, txHW, kindOut, statusOut := buildUpgradedHalfCipher(*outCipherPtr, vers, suite, outSecret, false)
	if statusOut != halfStatusOK {
		recordHalfUpgradeSkip(statusOut, suite)
		return conn
	}
	newInCipher, rxHW, kindIn, statusIn := buildUpgradedHalfCipher(*inCipherPtr, vers, suite, inSecret, true)
	if statusIn != halfStatusOK {
		zx279133sec.CloseCloser(txHW)
		recordHalfUpgradeSkip(statusIn, suite)
		return conn
	}

	*outCipherPtr = newOutCipher
	*inCipherPtr = newInCipher
	*innerConnPtr = &hwSessionReleaseConn{
		Conn:               origNetConn,
		txHW:               txHW,
		rxHW:               rxHW,
		connPtr:            connPtr,
		off:                off,
		installedInCipher:  newInCipher,
		installedOutCipher: newOutCipher,
	}
	if kindOut == halfUpgradeCBC || kindIn == halfUpgradeCBC {
		zxsecTLSUpgradeOKCBC.Add(1)
	} else if kindOut == halfUpgradeChaCha20 || kindIn == halfUpgradeChaCha20 {
		zxsecTLSUpgradeOKChaCha20.Add(1)
	} else {
		zxsecTLSUpgradeOKGCM.Add(1)
	}
	return conn
}

func recordHalfUpgradeSkip(status halfUpgradeStatus, suite uint16) {
	switch status {
	case halfStatusAlreadyUpgraded:
		zxsecTLSSkipAlreadyUpgraded.Add(1)
	case halfStatusUnsupportedCipher:
		zxsecTLSSkipNonHWSuite.Add(1)
		recordZXSecNonHWSuite(suite)
	case halfStatusKeyExtractFailed:
		zxsecTLSSkipKeyExtract.Add(1)
	case halfStatusENOSPC:
		zxsecTLSSkipENOSPC.Add(1)
	}
}

type halfUpgradeKind uint8

const (
	halfUpgradeNone halfUpgradeKind = iota
	halfUpgradeGCM
	halfUpgradeCBC
	halfUpgradeChaCha20
)

type halfUpgradeStatus uint8

const (
	halfStatusOK halfUpgradeStatus = iota
	halfStatusAlreadyUpgraded
	halfStatusUnsupportedCipher
	halfStatusKeyExtractFailed
	halfStatusENOSPC
)

func isChaCha20TLSSuite(suite uint16) bool {
	switch suite {
	case 0x1303, 0xcca8, 0xcca9:
		return true
	default:
		return false
	}
}

func isKnownNonHWTLSSuite(suite uint16) bool {
	if isChaCha20TLSSuite(suite) {
		return !zx279133sec.FPGAChaCha20Available()
	}
	switch suite {
	case 0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
		0xc012, // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
		0x0005, // TLS_RSA_WITH_RC4_128_SHA
		0xc007, // TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
		0xc011: // TLS_ECDHE_RSA_WITH_RC4_128_SHA
		return true
	}
	return false
}

// buildUpgradedHalfCipher upgrades a TLS halfConn cipher in-place:
//   - For AEAD suites (prefixNonceAEAD / xorNonceAEAD), clones the wrapper with a
//     tracked hardware AES-GCM session.
//   - For TLS 1.2 AES-CBC suites (cbcMode), replaces the software CBCEncrypter /
//     CBCDecrypter with a tracked hardware AES-CBC session preserving the live IV.
func buildUpgradedHalfCipher(hcCipher any, vers uint16, suite uint16, trafficSecret []byte, isRead bool) (any, any, halfUpgradeKind, halfUpgradeStatus) {
	if isKnownNonHWTLSSuite(suite) {
		return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
	}

	rv := reflect.ValueOf(hcCipher)
	if !rv.IsValid() || rv.Kind() != reflect.Ptr || rv.IsNil() {
		return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
	}
	elem := rv.Elem()
	if elem.Kind() != reflect.Struct {
		return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
	}
	elemType := elem.Type()

	// Path 1: AEAD wrapper (TLS 1.3 xorNonceAEAD or TLS 1.2 prefixNonceAEAD)
	if aeadField, ok := elemType.FieldByName("aead"); ok && aeadField.Type == aeadIfaceTyp {
		origAEAD := *(*cipher.AEAD)(unsafe.Add(rv.UnsafePointer(), aeadField.Offset))
		if origAEAD == nil || origAEAD.NonceSize() != 12 || origAEAD.Overhead() != 16 {
			return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
		}
		if _, already := origAEAD.(*trackedZXSecAEAD); already {
			return nil, nil, halfUpgradeNone, halfStatusAlreadyUpgraded
		}

		if isChaCha20TLSSuite(suite) {
			key := deriveOrExtractTLSChaCha20Key(origAEAD, vers, suite, trafficSecret)
			if len(key) == 0 {
				return nil, nil, halfUpgradeNone, halfStatusKeyExtractFailed
			}
			hwAEAD, isHW, err := allocTrackedZXSecChaCha20(key)
			clear(key)
			if err != nil || !isHW || hwAEAD == nil {
				if hwAEAD != nil {
					zx279133sec.CloseAEAD(hwAEAD)
				}
				return nil, nil, halfUpgradeNone, halfStatusENOSPC
			}
			cloned := reflect.New(elemType)
			cloned.Elem().Set(elem)
			*(*cipher.AEAD)(unsafe.Add(cloned.UnsafePointer(), aeadField.Offset)) = hwAEAD
			return cloned.Interface(), hwAEAD, halfUpgradeChaCha20, halfStatusOK
		}

		key := deriveOrExtractTLSGCMKey(origAEAD, vers, suite, trafficSecret)
		if len(key) == 0 {
			return nil, nil, halfUpgradeNone, halfStatusKeyExtractFailed
		}

		hwAEAD, isHW, err := allocTrackedZXSecAESGCM(key)
		clear(key)
		if err != nil || !isHW || hwAEAD == nil {
			if hwAEAD != nil {
				zx279133sec.CloseAEAD(hwAEAD)
			}
			return nil, nil, halfUpgradeNone, halfStatusENOSPC
		}

		cloned := reflect.New(elemType)
		cloned.Elem().Set(elem)
		*(*cipher.AEAD)(unsafe.Add(cloned.UnsafePointer(), aeadField.Offset)) = hwAEAD
		return cloned.Interface(), hwAEAD, halfUpgradeGCM, halfStatusOK
	}

	// Path 2: TLS 1.2 AES-CBC (cbcMode: BlockSize + CryptBlocks + SetIV)
	if origCBC, ok := hcCipher.(zx279133sec.CBCMode); ok {
		if _, already := origCBC.(*trackedZXSecCBC); already {
			return nil, nil, halfUpgradeNone, halfStatusAlreadyUpgraded
		}
		if origCBC.BlockSize() != aes.BlockSize {
			return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
		}
		key, iv := extractVerifiedAESKeyAndIVFromCBC(origCBC, isRead)
		if len(key) == 0 || len(iv) != aes.BlockSize {
			clear(key)
			return nil, nil, halfUpgradeNone, halfStatusKeyExtractFailed
		}
		hwCBC, isHW, err := allocTrackedZXSecAESCBC(key, iv, isRead)
		clear(key)
		if err != nil || !isHW || hwCBC == nil {
			if hwCBC != nil {
				zx279133sec.CloseCloser(hwCBC)
			}
			return nil, nil, halfUpgradeNone, halfStatusENOSPC
		}
		return hwCBC, hwCBC, halfUpgradeCBC, halfStatusOK
	}

	return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
}

func deriveOrExtractTLSGCMKey(origAEAD cipher.AEAD, vers uint16, suite uint16, trafficSecret []byte) []byte {
	if vers == tlsVersion13 && len(trafficSecret) > 0 {
		if key := deriveTLS13TrafficKey(suite, trafficSecret); len(key) > 0 {
			if verifyAESGCMKey(origAEAD, key) {
				return key
			}
			clear(key)
		}
	}
	return extractVerifiedAESKeyFromGCM(origAEAD)
}

func deriveTLS13TrafficKey(suite uint16, secret []byte) []byte {
	var hashFn func() hash.Hash
	var keyLen int
	switch suite {
	case tlsSuiteAES128GCMSHA256:
		hashFn = sha256.New
		keyLen = 16
	case tlsSuiteAES256GCMSHA384:
		hashFn = sha512.New384
		keyLen = 32
	case tlsSuiteChaCha20Poly1305SHA256:
		hashFn = sha256.New
		keyLen = 32
	default:
		return nil
	}
	const label = "tls13 key"
	hkdfLabel := make([]byte, 2+1+len(label)+1)
	hkdfLabel[0] = byte(keyLen >> 8)
	hkdfLabel[1] = byte(keyLen)
	hkdfLabel[2] = byte(len(label))
	copy(hkdfLabel[3:], label)
	hkdfLabel[3+len(label)] = 0

	out := make([]byte, keyLen)
	r := hkdf.Expand(hashFn, secret, hkdfLabel)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil
	}
	return out
}

// extractVerifiedAESKeyFromGCM extracts the Round-0 AES key from Go's internal GCM/AES
// key schedule (handling both Go 1.24+ fips140/aes and Go <=1.23 cipher.gcm on both
// AES-NI/ARMv8-CE little-endian and Cortex-A53 generic big-endian layouts) and
// cryptographically verifies the key via stateless origAEAD.Open().
func extractVerifiedAESKeyFromGCM(origAEAD cipher.AEAD) []byte {
	rv := reflect.ValueOf(origAEAD)
	if !rv.IsValid() {
		return nil
	}
	return findAESKeyInValue(rv, 0, func(cand []byte) bool {
		return verifyAESGCMKey(origAEAD, cand)
	})
}

// extractVerifiedAESKeyAndIVFromCBC extracts the raw AES key and live 16-byte IV from a
// software TLS 1.2 CBCEncrypter / CBCDecrypter without mutating origCBC's IV state.
func extractVerifiedAESKeyAndIVFromCBC(origCBC zx279133sec.CBCMode, isRead bool) ([]byte, []byte) {
	rv := reflect.ValueOf(origCBC)
	if !rv.IsValid() || rv.Kind() != reflect.Ptr || rv.IsNil() {
		return nil, nil
	}
	elem := rv.Elem()
	if elem.Kind() != reflect.Struct {
		return nil, nil
	}
	iv := extractCBCIV(elem, 0)
	if len(iv) != aes.BlockSize {
		return nil, nil
	}

	// Clone origCBC so verifyAESCBCKey can call SetIV/CryptBlocks without touching live IV.
	cloned := reflect.New(elem.Type())
	cloned.Elem().Set(elem)
	detachCBCSliceFields(cloned)
	clonedCBC, ok := cloned.Interface().(zx279133sec.CBCMode)
	if !ok {
		return nil, nil
	}

	key := findAESKeyInValue(rv, 0, func(cand []byte) bool {
		return verifyAESCBCKey(clonedCBC, cand, isRead)
	})
	if len(key) == 0 {
		return nil, nil
	}
	return key, iv
}

func extractCBCIV(v reflect.Value, depth int) []byte {
	if depth > 2 || !v.IsValid() {
		return nil
	}
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	t := v.Type()
	if f, ok := t.FieldByName("iv"); ok {
		fv := v.FieldByIndex(f.Index)
		if (fv.Kind() == reflect.Array || fv.Kind() == reflect.Slice) &&
			fv.Type().Elem().Kind() == reflect.Uint8 &&
			fv.Len() == aes.BlockSize {
			out := make([]byte, aes.BlockSize)
			for i := 0; i < aes.BlockSize; i++ {
				out[i] = byte(fv.Index(i).Uint())
			}
			return out
		}
	}
	for i := 0; i < v.NumField(); i++ {
		if iv := extractCBCIV(v.Field(i), depth+1); len(iv) == aes.BlockSize {
			return iv
		}
	}
	return nil
}

func detachCBCSliceFields(clonedPtr reflect.Value) {
	elemType := clonedPtr.Elem().Type()
	base := clonedPtr.UnsafePointer()
	for _, name := range []string{"iv", "tmp"} {
		if f, ok := elemType.FieldByName(name); ok && f.Type == byteSliceTyp {
			orig := *(*[]byte)(unsafe.Add(base, f.Offset))
			if len(orig) > 0 {
				cp := make([]byte, len(orig))
				copy(cp, orig)
				*(*[]byte)(unsafe.Add(base, f.Offset)) = cp
			}
		}
	}
}

func findAESKeyInValue(v reflect.Value, depth int, verify func([]byte) bool) []byte {
	if depth > 6 || !v.IsValid() {
		return nil
	}
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}

	if key := tryExtractKeyFromBlockStruct(v, verify); len(key) > 0 {
		return key
	}

	for i := 0; i < v.NumField(); i++ {
		if key := findAESKeyInValue(v.Field(i), depth+1, verify); len(key) > 0 {
			return key
		}
	}
	return nil
}

func tryExtractKeyFromBlockStruct(v reflect.Value, verify func([]byte) bool) []byte {
	t := v.Type()

	// Layout 1 (Go 1.24+ crypto/internal/fips140/aes): struct { rounds int; enc [60]uint32; ... }
	if roundsField, ok := t.FieldByName("rounds"); ok && roundsField.Type.Kind() == reflect.Int {
		if encField, ok := t.FieldByName("enc"); ok &&
			(encField.Type.Kind() == reflect.Array || encField.Type.Kind() == reflect.Slice) &&
			encField.Type.Elem().Kind() == reflect.Uint32 {
			rounds := int(v.FieldByIndex(roundsField.Index).Int())
			keyLen := roundsToKeyLen(rounds)
			if keyLen > 0 {
				if key := testRoundZeroWords(v.FieldByIndex(encField.Index), keyLen, verify); len(key) > 0 {
					return key
				}
			}
		}
	}

	// Layout 2 (Go <=1.23 crypto/aes & gcmAsm): enc []uint32 or ks []uint32 of length 44 / 52 / 60
	for _, fieldName := range []string{"enc", "ks"} {
		f, ok := t.FieldByName(fieldName)
		if !ok {
			continue
		}
		fv := v.FieldByIndex(f.Index)
		if (fv.Kind() == reflect.Slice || fv.Kind() == reflect.Array) && fv.Type().Elem().Kind() == reflect.Uint32 {
			keyLen := scheduleWordsToKeyLen(fv.Len())
			if keyLen > 0 {
				if key := testRoundZeroWords(fv, keyLen, verify); len(key) > 0 {
					return key
				}
			}
			// Fallback if fixed-size [68]uint32 / [60]uint32 without separate length: try 16, 32, 24.
			for _, candLen := range []int{16, 32, 24} {
				if fv.Len() >= candLen/4 {
					if key := testRoundZeroWords(fv, candLen, verify); len(key) > 0 {
						return key
					}
				}
			}
		}
	}
	return nil
}

func roundsToKeyLen(rounds int) int {
	switch rounds {
	case 10:
		return 16
	case 12:
		return 24
	case 14:
		return 32
	default:
		return 0
	}
}

func scheduleWordsToKeyLen(words int) int {
	switch words {
	case 44:
		return 16
	case 52:
		return 24
	case 60:
		return 32
	default:
		return 0
	}
}

func testRoundZeroWords(wordsVal reflect.Value, keyLen int, verify func([]byte) bool) []byte {
	nk := keyLen / 4
	if wordsVal.Len() < nk {
		return nil
	}

	// Candidate 1: Little-Endian uint32 words (ARMv8-CE / x86 AES-NI expandKeyAsm raw byte layout).
	candLE := make([]byte, keyLen)
	// Candidate 2: Big-Endian uint32 words (Cortex-A53 / purego expandKeyGeneric layout).
	candBE := make([]byte, keyLen)
	for i := 0; i < nk; i++ {
		w := uint32(wordsVal.Index(i).Uint())
		binary.LittleEndian.PutUint32(candLE[i*4:], w)
		binary.BigEndian.PutUint32(candBE[i*4:], w)
	}

	if verify(candLE) {
		clear(candBE)
		return candLE
	}
	clear(candLE)
	if verify(candBE) {
		return candBE
	}
	clear(candBE)
	return nil
}

// verifyAESGCMKey verifies a candidate raw AES key against origAEAD using ONLY
// origAEAD.Open() (never Seal(), so FIPS counter-nonce state is never mutated).
func verifyAESGCMKey(origAEAD cipher.AEAD, key []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	blk, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	refGCM, err := cipher.NewGCM(blk)
	if err != nil {
		return false
	}
	var zeroNonce [12]byte
	var aad = [5]byte{0x17, 0x03, 0x03, 0x00, 0x10}
	ct := refGCM.Seal(nil, zeroNonce[:], nil, aad[:])
	var plain [16]byte
	_, err = origAEAD.Open(plain[:0], zeroNonce[:], ct, aad[:])
	return err == nil
}

// verifyAESCBCKey verifies a candidate raw AES key against a cloned CBCMode without
// touching the live connection's IV.
func verifyAESCBCKey(clonedCBC zx279133sec.CBCMode, key []byte, isRead bool) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	blk, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	var zeroIV [aes.BlockSize]byte
	var in [aes.BlockSize]byte
	for i := range in {
		in[i] = byte(i + 1)
	}
	var refOut, candOut [aes.BlockSize]byte
	if isRead {
		cipher.NewCBCDecrypter(blk, zeroIV[:]).CryptBlocks(refOut[:], in[:])
	} else {
		cipher.NewCBCEncrypter(blk, zeroIV[:]).CryptBlocks(refOut[:], in[:])
	}
	clonedCBC.SetIV(zeroIV[:])
	clonedCBC.CryptBlocks(candOut[:], in[:])
	return refOut == candOut
}

func deriveOrExtractTLSChaCha20Key(origAEAD cipher.AEAD, vers uint16, suite uint16, trafficSecret []byte) []byte {
	if vers == tlsVersion13 && len(trafficSecret) > 0 {
		if key := deriveTLS13TrafficKey(suite, trafficSecret); len(key) == 32 {
			if verifyChaCha20Key(origAEAD, key) {
				return key
			}
			clear(key)
		}
	}
	return extractVerifiedChaCha20Key(origAEAD)
}

func extractVerifiedChaCha20Key(origAEAD cipher.AEAD) []byte {
	rv := reflect.ValueOf(origAEAD)
	if !rv.IsValid() {
		return nil
	}
	return findChaCha20KeyInValue(rv, 0, func(cand []byte) bool {
		return verifyChaCha20Key(origAEAD, cand)
	})
}

func findChaCha20KeyInValue(v reflect.Value, depth int, verify func([]byte) bool) []byte {
	if depth > 6 || !v.IsValid() {
		return nil
	}
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.Array:
		if v.Len() == 32 && v.Type().Elem().Kind() == reflect.Uint8 {
			cand := make([]byte, 32)
			for i := 0; i < 32; i++ {
				cand[i] = byte(v.Index(i).Uint())
			}
			if verify(cand) {
				return cand
			}
			clear(cand)
		} else if v.Len() == 8 && v.Type().Elem().Kind() == reflect.Uint32 {
			if key := testRoundZeroWords(v, 32, verify); len(key) == 32 {
				return key
			}
		}
	case reflect.Slice:
		if v.Len() == 32 && v.Type().Elem().Kind() == reflect.Uint8 {
			cand := make([]byte, 32)
			for i := 0; i < 32; i++ {
				cand[i] = byte(v.Index(i).Uint())
			}
			if verify(cand) {
				return cand
			}
			clear(cand)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if key := findChaCha20KeyInValue(v.Field(i), depth+1, verify); len(key) == 32 {
				return key
			}
		}
	}
	return nil
}

func verifyChaCha20Key(origAEAD cipher.AEAD, key []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	ref, err := chacha20poly1305.New(key)
	if err != nil {
		return false
	}
	var zeroNonce [12]byte
	var aad = [5]byte{0x17, 0x03, 0x03, 0x00, 0x10}
	ct := ref.Seal(nil, zeroNonce[:], nil, aad[:])
	var plain [16]byte
	_, err = origAEAD.Open(plain[:0], zeroNonce[:], ct, aad[:])
	return err == nil
}
