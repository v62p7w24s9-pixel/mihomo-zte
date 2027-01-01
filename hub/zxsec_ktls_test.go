package hub

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	gotls "crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"syscall"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/ca"

	"github.com/metacubex/tls"

	"zte/zx279133sec"
)

type dummyRawConn struct{}

func (dummyRawConn) Control(func(fd uintptr)) error      { return nil }
func (dummyRawConn) Read(func(fd uintptr) bool) error    { return nil }
func (dummyRawConn) Write(func(fd uintptr) bool) error   { return nil }

// mockBareSocketConn marks a pipe endpoint as a bare kernel TCP socket in offline
// sandbox tests without calling ListenTCP("127.0.0.1:0").
type mockBareSocketConn struct {
	net.Conn
}

func TestZXSecPreferredTLS12CipherSuitesAndAutoMemTune(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)

	suites := PreferredTLS12CipherSuites()
	if len(suites) < 6 {
		t.Fatalf("PreferredTLS12CipherSuites too short: %v", suites)
	}
	if suites[0] != gotls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 ||
		suites[1] != gotls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ||
		suites[2] != gotls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 ||
		suites[3] != gotls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 {
		t.Fatalf("AES-GCM suites must precede ChaCha20: got %#x", suites[:4])
	}

	autoCfg, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		t.Fatalf("GetTLSConfig auto: %v", err)
	}
	if len(autoCfg.CipherSuites) != len(suites) || autoCfg.CipherSuites[0] != suites[0] {
		t.Fatalf("ca.GetTLSConfig failed to apply PreferredTLS12CipherSuites")
	}

	custom := []uint16{tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}
	userCfg, err := ca.GetTLSConfig(ca.Option{
		TLSConfig: &tls.Config{CipherSuites: custom},
	})
	if err != nil {
		t.Fatalf("GetTLSConfig user: %v", err)
	}
	if len(userCfg.CipherSuites) != 1 || userCfg.CipherSuites[0] != custom[0] {
		t.Fatalf("ca.GetTLSConfig clobbered explicit user CipherSuites: %v", userCfg.CipherSuites)
	}

	d256 := ComputeAutoMemTune(256*1024, false, false, "", "", "")
	if !d256.SetGC || d256.GCPercent != 50 || !d256.SetMemLimit || d256.MemLimitBytes != 36*1024*1024 {
		t.Fatalf("unexpected 256MiB tune decision: %+v", d256)
	}
	d512 := ComputeAutoMemTune(512*1024, false, false, "", "", "")
	if !d512.SetMemLimit || d512.MemLimitBytes != 56*1024*1024 {
		t.Fatalf("unexpected 512MiB tune decision: %+v", d512)
	}
	dOverride := ComputeAutoMemTune(256*1024, false, false, "80", "48MiB", "")
	if dOverride.SetGC || dOverride.SetMemLimit {
		t.Fatalf("env GOGC/GOMEMLIMIT must not be overridden: %+v", dOverride)
	}
	dDis := ComputeAutoMemTune(256*1024, false, false, "", "", "1")
	if dDis.SetGC || dDis.SetMemLimit {
		t.Fatalf("disable env must skip auto mem tune: %+v", dDis)
	}
	d4G := ComputeAutoMemTune(4*1024*1024, false, false, "", "", "")
	if d4G.SetGC || d4G.SetMemLimit {
		t.Fatalf(">1.5GiB host must skip embedded auto mem tune: %+v", d4G)
	}
}

func TestZXSecBareTCPKTLSTXHybridPD0AndExclusions(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)

	// Verify default production extractor rejects non-*net.TCPConn pipes/wrappers.
	p1, p2 := net.Pipe()
	if _, _, _, ok := ktlsExtractBareConnFunc(p1); ok {
		t.Fatalf("production ktlsExtractBareConnFunc must reject non-*net.TCPConn")
	}
	_ = p1.Close()
	_ = p2.Close()

	var capturedKey, capturedIV, capturedSeq []byte
	var capturedSuite uint16
	var ctrlRecordTypes []uint8

	origAttach := ktlsAttachFunc
	origCtrl := ktlsSendControlFunc
	origExtract := ktlsExtractBareConnFunc
	ktlsTestForceOK.Store(true)
	t.Cleanup(func() {
		ktlsAttachFunc = origAttach
		ktlsSendControlFunc = origCtrl
		ktlsExtractBareConnFunc = origExtract
		ktlsTestForceOK.Store(false)
	})

	ktlsExtractBareConnFunc = func(c net.Conn) (net.Conn, *net.TCPConn, syscall.RawConn, bool) {
		if m, ok := c.(*mockBareSocketConn); ok {
			return m, nil, dummyRawConn{}, true
		}
		return origExtract(c)
	}
	ktlsAttachFunc = func(_ *net.TCPConn, _ syscall.RawConn, ver uint16, suite uint16, key, iv, seq []byte) error {
		if ver != zx279133sec.TLSVersion13 {
			return zx279133sec.ErrInvalidArg
		}
		capturedSuite = suite
		capturedKey = append([]byte(nil), key...)
		capturedIV = append([]byte(nil), iv...)
		capturedSeq = append([]byte(nil), seq...)
		return nil
	}
	ktlsSendControlFunc = func(_ syscall.RawConn, recType uint8, _ []byte) error {
		ctrlRecordTypes = append(ctrlRecordTypes, recType)
		return nil
	}

	srvCfg, cliCfg := newTestTLSConfigs(t, tls.VersionTLS13, tls.VersionTLS13)
	srvPlainReply := bytes.Repeat([]byte("RX-FROM-SERVER-PD1-"), 32)
	srvRawCh := make(chan []byte, 1)
	srvErrCh := make(chan error, 1)

	cPipeRaw, rawSrv := net.Pipe()
	rawCli := &mockBareSocketConn{Conn: cPipeRaw}

	go func() {
		defer rawSrv.Close()
		srvTLS := tls.Server(rawSrv, srvCfg)
		if hErr := srvTLS.Handshake(); hErr != nil {
			srvErrCh <- hErr
			return
		}
		if _, wErr := srvTLS.Write(srvPlainReply); wErr != nil {
			srvErrCh <- wErr
			return
		}
		rawBuf := make([]byte, 64)
		n, rErr := io.ReadFull(rawSrv, rawBuf)
		if rErr != nil {
			srvErrCh <- rErr
			return
		}
		srvRawCh <- rawBuf[:n]
		_, _ = io.Copy(io.Discard, rawSrv)
		srvErrCh <- nil
	}()

	cliTLS := tls.Client(rawCli, cliCfg)
	if err := cliTLS.Handshake(); err != nil {
		_ = rawCli.Close()
		t.Fatalf("client Handshake: %v", err)
	}

	upgraded := zx279133sec.UpgradeTLSConnWithKTLS(cliTLS, true)
	kConn, ok := upgraded.(*ktlsTXConn)
	if !ok {
		_ = upgraded.Close()
		t.Fatalf("expected *ktlsTXConn on bare-TCP TLS 1.3, got %T", upgraded)
	}
	if capturedSuite != zx279133sec.TLSCipherAESGCM128 && capturedSuite != zx279133sec.TLSCipherAESGCM256 {
		t.Fatalf("unexpected kTLS cipher suite %d", capturedSuite)
	}
	if len(capturedIV) != 12 || len(capturedSeq) != 8 || binary.BigEndian.Uint64(capturedSeq) != 0 {
		t.Fatalf("expected initial TLS 1.3 application recSeq == 0, got iv=%d seq=%x", len(capturedIV), capturedSeq)
	}

	// CRITICAL INVARIANT 1: Only 1 PD1 session allocated (RX only; TX is on PD0)!
	if table.activeCount() != 1 || currentZXSecStats().ActiveSessions != 1 {
		t.Fatalf("expected exactly 1 PD1 session (RX only), got table=%d stats=%d",
			table.activeCount(), currentZXSecStats().ActiveSessions)
	}
	if currentZXSecTLSStats().KTLSTXUpgraded != 1 {
		t.Fatalf("expected KTLSTXUpgraded == 1, got %d", currentZXSecTLSStats().KTLSTXUpgraded)
	}

	// CRITICAL INVARIANT 2: Directional splice safety (FG-PRISM3-42).
	if uw := N.UnwrapWriter(kConn); uw != rawCli {
		t.Fatalf("UnwrapWriter(ktlsTXConn) = %T, want *mockBareSocketConn for TX splice", uw)
	}
	if ur := N.UnwrapReader(kConn); ur != kConn {
		t.Fatalf("UnwrapReader(ktlsTXConn) = %T, MUST stay *ktlsTXConn (never raw TCP!)", ur)
	}
	if kConn.SyscallConnForRead() != nil || kConn.SyscallConnForWrite() == nil {
		t.Fatalf("directional SyscallConn invariant violated")
	}

	gotReply := make([]byte, len(srvPlainReply))
	if _, err := io.ReadFull(kConn, gotReply); err != nil {
		_ = kConn.Close()
		t.Fatalf("kConn.Read (PD1 RX): %v", err)
	}
	if !bytes.Equal(gotReply, srvPlainReply) {
		t.Fatalf("PD1 RX decrypted payload mismatch")
	}

	txProbe := bytes.Repeat([]byte("SOL-TLS-PD0-TX!!"), 4) // 64 bytes
	if _, err := kConn.Write(txProbe); err != nil {
		_ = kConn.Close()
		t.Fatalf("kConn.Write: %v", err)
	}
	gotRaw := <-srvRawCh
	if !bytes.Equal(gotRaw, txProbe) {
		t.Fatalf("raw socket TX mismatch: got %q want %q", gotRaw, txProbe)
	}

	blk, _ := aes.NewCipher(capturedKey)
	gcm, _ := cipher.NewGCM(blk)
	var nonce [12]byte
	copy(nonce[:], capturedIV)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= capturedSeq[i]
	}
	innerAlert := []byte{1, 0, tlsRecordTypeAlert}
	hdr := []byte{tlsRecordTypeApplicationData, 0x03, 0x03, 0x00, byte(len(innerAlert) + 16)}
	encCtrl := append(append([]byte(nil), hdr...), gcm.Seal(nil, nonce[:], innerAlert, hdr)...)
	ctrlRecordTypes = nil
	if _, err := kConn.release.Write(encCtrl); err != nil {
		t.Fatalf("forwardInternalTLS13RecordToKTLS failed: %v", err)
	}
	if len(ctrlRecordTypes) != 1 || ctrlRecordTypes[0] != tlsRecordTypeAlert {
		t.Fatalf("expected cmsg inner type 21 (Alert), got %v", ctrlRecordTypes)
	}

	if err := kConn.Close(); err != nil {
		t.Fatalf("kConn.Close: %v", err)
	}
	if srvErr := <-srvErrCh; srvErr != nil {
		t.Fatalf("server error: %v", srvErr)
	}
	if table.activeCount() != 0 || currentZXSecStats().ActiveSessions != 0 {
		t.Fatalf("PD1 RX slot leaked after kConn.Close: table=%d", table.activeCount())
	}

	// CRITICAL INVARIANT 3: Non-bare-TCP (e.g. WS/gRPC/Mux wrapper) and allowKTLSTX=false
	// (Vision / Reality) MUST NOT attach kTLS and MUST fall back cleanly to 2-slot PD1.
	cPipe2, sPipe2 := net.Pipe()
	defer sPipe2.Close()
	go func() {
		st := tls.Server(sPipe2, srvCfg)
		_ = st.Handshake()
		_, _ = io.Copy(io.Discard, st)
	}()
	ctPipe := tls.Client(cPipe2, cliCfg)
	if err := ctPipe.Handshake(); err != nil {
		t.Fatalf("pipe handshake: %v", err)
	}
	upPipe := zx279133sec.UpgradeTLSConnWithKTLS(ctPipe, true)
	if _, isK := upPipe.(*ktlsTXConn); isK {
		t.Fatalf("non-TCP net.Pipe must NEVER upgrade to ktlsTXConn")
	}
	if table.activeCount() != 2 {
		t.Fatalf("fallback connection must allocate 2 PD1 slots (TX+RX), got %d", table.activeCount())
	}
	_ = upPipe.Close()
	if table.activeCount() != 0 {
		t.Fatalf("fallback PD1 slots leaked")
	}

	// Also verify allowKTLSTX=false (Vision/Reality) on a bare socket NEVER attaches kTLS.
	cPipe3, sPipe3 := net.Pipe()
	defer sPipe3.Close()
	go func() {
		st := tls.Server(sPipe3, srvCfg)
		_ = st.Handshake()
		_, _ = io.Copy(io.Discard, st)
	}()
	ctVision := tls.Client(&mockBareSocketConn{Conn: cPipe3}, cliCfg)
	if err := ctVision.Handshake(); err != nil {
		t.Fatalf("vision handshake: %v", err)
	}
	upVision := zx279133sec.UpgradeTLSConnWithKTLS(ctVision, false)
	if _, isK := upVision.(*ktlsTXConn); isK {
		t.Fatalf("allowKTLSTX=false (Vision/Reality) must NEVER upgrade to ktlsTXConn")
	}
	if table.activeCount() != 2 {
		t.Fatalf("Vision/Reality connection must allocate 2 PD1 slots (releasable on direct splice), got %d", table.activeCount())
	}
	_ = upVision.Close()
	if table.activeCount() != 0 {
		t.Fatalf("Vision PD1 slots leaked")
	}
}

func TestZXSecKTLSRXControlAndReadWaiter(t *testing.T) {
	origRecv := ktlsRecvRecordFunc
	origAttachRX := ktlsAttachRXFunc
	origAttachTX := ktlsAttachFunc
	origCtrl := ktlsSendControlFunc
	t.Cleanup(func() {
		ktlsRecvRecordFunc = origRecv
		ktlsAttachRXFunc = origAttachRX
		ktlsAttachTXFunc := origAttachTX
		ktlsAttachFunc = ktlsAttachTXFunc
		ktlsSendControlFunc = origCtrl
	})

	type fakeRec struct {
		typ  uint8
		data []byte
	}
	// Handshake: NewSessionTicket(4, len=3) + KeyUpdate(24, len=1, req=1)
	nst := []byte{tlsHandshakeTypeNewSessionTicket, 0, 0, 3, 0xaa, 0xbb, 0xcc}
	ku := []byte{tlsHandshakeTypeKeyUpdate, 0, 0, 1, 1}
	payload1 := []byte("HELLO-KTLS-RX-SMALL")
	payload2 := bytes.Repeat([]byte("BULK64K-"), 6000) // 48000 B > 32 KiB
	queue := []fakeRec{
		{typ: tlsRecordTypeChangeCipherSpec, data: []byte{1}},
		{typ: tlsRecordTypeHandshake, data: nst},
		{typ: tlsRecordTypeApplicationData, data: payload1},
		{typ: tlsRecordTypeHandshake, data: ku},
		{typ: tlsRecordTypeApplicationData, data: payload2},
		{typ: tlsRecordTypeAlert, data: []byte{1, 0}}, // close_notify
	}
	idx := 0
	var rxRekeys, txRekeys, txCtrlSends int
	ktlsRecvRecordFunc = func(_ syscall.RawConn, dst []byte) (uint8, int, error) {
		if idx >= len(queue) {
			return 0, 0, io.EOF
		}
		rec := queue[idx]
		idx++
		n := copy(dst, rec.data)
		return rec.typ, n, nil
	}
	ktlsAttachRXFunc = func(_ *net.TCPConn, _ syscall.RawConn, _ uint16, _ uint16, _, _, _ []byte) error {
		rxRekeys++
		return nil
	}
	ktlsAttachFunc = func(_ *net.TCPConn, _ syscall.RawConn, _ uint16, _ uint16, _, _, _ []byte) error {
		txRekeys++
		return nil
	}
	ktlsSendControlFunc = func(_ syscall.RawConn, _ uint8, _ []byte) error {
		txCtrlSends++
		return nil
	}

	c := &ktlsTXConn{
		rawConn:   dummyRawConn{},
		inMu:      &sync.Mutex{},
		outMu:     &sync.Mutex{},
		ktlsRX:    true,
		tlsSuite:  tlsSuiteAES256GCMSHA384,
		ktlsSuite: zx279133sec.TLSCipherAESGCM256,
		rxSecret:  bytes.Repeat([]byte{0x11}, 48),
		txSecret:  bytes.Repeat([]byte{0x22}, 48),
	}
	if tx, rx := c.KTLSOffloadState(); !tx || !rx {
		t.Fatalf("expected KTLSOffloadState=(true,true), got (%v,%v)", tx, rx)
	}

	// 1. Tiny 1-byte reads must skip CCS + NST and preserve full payload1 via rxAppStash.
	var got1 []byte
	one := make([]byte, 1)
	for len(got1) < len(payload1) {
		n, err := c.Read(one)
		if err != nil {
			t.Fatalf("tiny Read failed at %d: %v", len(got1), err)
		}
		got1 = append(got1, one[:n]...)
	}
	if !bytes.Equal(got1, payload1) {
		t.Fatalf("payload1 mismatch: got %q want %q", got1, payload1)
	}

	// 2. 64 KiB WaitReadBuffer must process KeyUpdate(req=1) and return 48000 B in 1 buffer.
	c.InitializeReadWaiter(N.ReadWaitOptions{})
	b, err := c.WaitReadBuffer()
	if err != nil {
		t.Fatalf("WaitReadBuffer failed: %v", err)
	}
	if !bytes.Equal(b.Bytes(), payload2) {
		t.Fatalf("payload2 mismatch: len=%d want=%d", b.Len(), len(payload2))
	}
	b.Release()
	if rxRekeys != 1 || txRekeys != 1 || txCtrlSends != 1 {
		t.Fatalf("KeyUpdate(req=1) rekey counts unexpected: rx=%d tx=%d ctrl=%d", rxRekeys, txRekeys, txCtrlSends)
	}

	// 3. close_notify Alert must cleanly yield io.EOF.
	if b2, err := c.WaitReadBuffer(); err != io.EOF || b2 != nil {
		t.Fatalf("expected (nil, io.EOF) on close_notify, got (%v, %v)", b2, err)
	}
}
