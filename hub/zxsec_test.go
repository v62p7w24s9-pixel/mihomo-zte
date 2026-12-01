package hub

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/component/ca"
	tlsC "github.com/metacubex/mihomo/component/tls"

	"github.com/metacubex/tls"
	utls "github.com/metacubex/utls"

	"zte/zx279133sec"
)

// mockSecTable models the 256-slot hardware session table of /dev/zx279133-sec.
type mockSecTable struct {
	info        zx279133sec.Info
	mu          sync.Mutex
	maxSessions int
	inUse       map[uint32]uint32
	seenAlg     map[uint32]uint64
	nextID      uint32
	allocCount  atomic.Uint64
	freeCount   atomic.Uint64
	enospcCount atomic.Uint64
	hwSealCalls atomic.Uint64
	hwOpenCalls atomic.Uint64
}

func newMockSecTable(maxSessions int, queueID uint32) *mockSecTable {
	return &mockSecTable{
		info: zx279133sec.Info{
			ABIVersion:  zx279133sec.ABIVersion,
			MaxSessions: uint32(maxSessions),
			MaxBatch:    zx279133sec.MaxBatch,
			ArenaSize:   zx279133sec.LowMemArenaSize,
			SlotSize:    64 * 1024,
			QueueID:     queueID,
			AlgMask: (1 << zx279133sec.AlgAES128GCM) |
				(1 << zx279133sec.AlgAES192GCM) |
				(1 << zx279133sec.AlgAES256GCM) |
				(1 << zx279133sec.AlgAES128CCM) |
				(1 << zx279133sec.AlgAES128CTR) |
				(1 << zx279133sec.AlgAES192CTR) |
				(1 << zx279133sec.AlgAES256CTR) |
				(1 << zx279133sec.AlgAES128CBC) |
				(1 << zx279133sec.AlgAES192CBC) |
				(1 << zx279133sec.AlgAES256CBC) |
				(1 << zx279133sec.AlgHMACSHA256),
		},
		maxSessions: maxSessions,
		inUse:       make(map[uint32]uint32, maxSessions),
		seenAlg:     make(map[uint32]uint64, 4),
	}
}

func (m *mockSecTable) Info() zx279133sec.Info {
	return m.info
}

func (m *mockSecTable) activeCount() int {
	m.mu.Lock()
	n := len(m.inUse)
	m.mu.Unlock()
	return n
}

func (m *mockSecTable) algAllocations(alg uint32) uint64 {
	m.mu.Lock()
	c := m.seenAlg[alg]
	m.mu.Unlock()
	return c
}

func (m *mockSecTable) NewAESGCM(alg uint32, key []byte) (cipher.AEAD, bool, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, err
	}
	sw, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, false, err
	}
	if (m.info.AlgMask & (uint64(1) << alg)) == 0 {
		return sw, false, zx279133sec.ErrUnavailable
	}

	m.mu.Lock()
	if len(m.inUse) >= m.maxSessions {
		m.mu.Unlock()
		m.enospcCount.Add(1)
		return sw, false, syscall.ENOSPC
	}
	m.nextID++
	sid := m.nextID
	m.inUse[sid] = alg
	m.seenAlg[alg]++
	m.mu.Unlock()

	m.allocCount.Add(1)
	return &mockHWAEAD{
		AEAD:       sw,
		table:      m,
		sessID:     sid,
		minHWBytes: zx279133sec.RecommendedMinHWBytes(m.info.QueueID, 0),
	}, true, nil
}

type mockHWAEAD struct {
	cipher.AEAD
	table      *mockSecTable
	sessID     uint32
	minHWBytes int
	closed     atomic.Bool
}

func (a *mockHWAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(plaintext) >= a.minHWBytes && !a.closed.Load() {
		a.table.hwSealCalls.Add(1)
	}
	return a.AEAD.Seal(dst, nonce, plaintext, additionalData)
}

func (a *mockHWAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(ciphertext)-a.Overhead() >= a.minHWBytes && !a.closed.Load() {
		a.table.hwOpenCalls.Add(1)
	}
	return a.AEAD.Open(dst, nonce, ciphertext, additionalData)
}

func (a *mockHWAEAD) Close() error {
	if !a.closed.CompareAndSwap(false, true) {
		return nil
	}
	a.table.freeSession(a.sessID)
	return nil
}

func (m *mockSecTable) allocSession(alg uint32) (uint32, error) {
	if (m.info.AlgMask & (uint64(1) << alg)) == 0 {
		return 0, zx279133sec.ErrUnavailable
	}
	m.mu.Lock()
	if len(m.inUse) >= m.maxSessions {
		m.mu.Unlock()
		m.enospcCount.Add(1)
		return 0, syscall.ENOSPC
	}
	m.nextID++
	sid := m.nextID
	m.inUse[sid] = alg
	m.seenAlg[alg]++
	m.mu.Unlock()
	m.allocCount.Add(1)
	return sid, nil
}

func (m *mockSecTable) freeSession(sid uint32) {
	m.mu.Lock()
	if _, existed := m.inUse[sid]; existed {
		delete(m.inUse, sid)
		m.freeCount.Add(1)
	}
	m.mu.Unlock()
}

func (m *mockSecTable) NewAESCCM(key []byte, tagSize int) (cipher.AEAD, bool, error) {
	sw, err := zx279133sec.NewSoftwareAESCCM(key, tagSize)
	if err != nil {
		return nil, false, err
	}
	sid, err := m.allocSession(zx279133sec.AlgAES128CCM)
	if err != nil {
		return sw, false, err
	}
	return &mockHWAEAD{
		AEAD:       sw,
		table:      m,
		sessID:     sid,
		minHWBytes: zx279133sec.RecommendedMinHWBytes(m.info.QueueID, 0),
	}, true, nil
}

func (m *mockSecTable) NewAESCTR(alg uint32, key, iv []byte) (cipher.Stream, bool, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, err
	}
	sw := cipher.NewCTR(blk, iv)
	sid, err := m.allocSession(alg)
	if err != nil {
		return sw, false, err
	}
	return &mockHWStream{Stream: sw, table: m, sessID: sid}, true, nil
}

func (m *mockSecTable) NewAESCBC(alg uint32, key, iv []byte, decrypt bool) (zx279133sec.CBCMode, bool, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, err
	}
	var bm cipher.BlockMode
	if decrypt {
		bm = cipher.NewCBCDecrypter(blk, iv)
	} else {
		bm = cipher.NewCBCEncrypter(blk, iv)
	}
	sw := bm.(zx279133sec.CBCMode)
	sid, err := m.allocSession(alg)
	if err != nil {
		return sw, false, err
	}
	return &mockHWCBC{CBCMode: sw, blk: blk, decrypt: decrypt, table: m, sessID: sid}, true, nil
}

func (m *mockSecTable) NewHMACSHA256(key []byte) (hash.Hash, bool, error) {
	sw := hmac.New(sha256.New, key)
	sid, err := m.allocSession(zx279133sec.AlgHMACSHA256)
	if err != nil {
		return sw, false, err
	}
	return &mockHWHash{Hash: sw, table: m, sessID: sid}, true, nil
}

type mockHWStream struct {
	cipher.Stream
	table  *mockSecTable
	sessID uint32
	closed atomic.Bool
}

func (s *mockHWStream) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		s.table.freeSession(s.sessID)
	}
	return nil
}

type mockHWCBC struct {
	zx279133sec.CBCMode
	blk     cipher.Block
	decrypt bool
	table   *mockSecTable
	sessID  uint32
	closed  atomic.Bool
}

func (c *mockHWCBC) CryptWithIV(dst, src, iv []byte) {
	if c.decrypt {
		cipher.NewCBCDecrypter(c.blk, iv).CryptBlocks(dst, src)
	} else {
		cipher.NewCBCEncrypter(c.blk, iv).CryptBlocks(dst, src)
	}
}

func (c *mockHWCBC) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.table.freeSession(c.sessID)
	}
	return nil
}

type mockHWHash struct {
	hash.Hash
	table  *mockSecTable
	sessID uint32
	closed atomic.Bool
}

func (h *mockHWHash) Close() error {
	if h.closed.CompareAndSwap(false, true) {
		h.table.freeSession(h.sessID)
	}
	return nil
}

func installMockBackend(t *testing.T, table *mockSecTable) {
	t.Helper()
	t.Setenv(zx279133sec.EnvNoHWSEC, "0")
	resetZXSecStats()
	initZXSecWithOpener(func() (zxsecBackend, error) {
		return table, nil
	})
	t.Cleanup(func() {
		initZXSecWithOpener(nil)
		resetZXSecStats()
	})
}

func newTestTLSConfigs(t *testing.T, minVer, maxVer uint16) (*tls.Config, *tls.Config) {
	t.Helper()
	certPEM, keyPEM, fp, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	if err != nil {
		t.Fatalf("NewRandomTLSKeyPair: %v", err)
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	srvCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   minVer,
		MaxVersion:   maxVer,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_AES_128_GCM_SHA256,
			tls.TLS_AES_256_GCM_SHA384,
		},
	}
	cliCfg, err := ca.GetTLSConfig(ca.Option{
		TLSConfig: &tls.Config{
			MinVersion: minVer,
			MaxVersion: maxVer,
			CipherSuites: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
			},
		},
		Fingerprint: fp,
	})
	if err != nil {
		t.Fatalf("GetTLSConfig: %v", err)
	}
	return srvCfg, cliCfg
}

func runSingleTLSUpgradeCycle(t *testing.T, srvCfg, cliCfg *tls.Config, useUTLS bool, payload []byte) {
	t.Helper()
	cRaw, sRaw := net.Pipe()

	srvConn := tls.Server(sRaw, srvCfg.Clone())
	errCh := make(chan error, 1)
	go func() {
		if err := srvConn.Handshake(); err != nil {
			_ = sRaw.Close()
			errCh <- err
			return
		}
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(srvConn, buf); err != nil {
			_ = sRaw.Close()
			errCh <- err
			return
		}
		if !bytes.Equal(buf, payload) {
			_ = sRaw.Close()
			errCh <- io.ErrUnexpectedEOF
			return
		}
		if _, err := srvConn.Write(buf); err != nil {
			_ = sRaw.Close()
			errCh <- err
			return
		}
		// Drain client's hardware-encrypted close_notify alert cleanly on synchronous net.Pipe().
		_, copyErr := io.Copy(io.Discard, srvConn)
		_ = sRaw.Close()
		errCh <- copyErr
	}()

	var cliConn net.Conn
	localCliCfg := cliCfg.Clone()
	if useUTLS {
		uCfg := tlsC.UConfig(localCliCfg)
		uConn := tlsC.UClient(cRaw, uCfg, utls.HelloGolang)
		if err := uConn.Handshake(); err != nil {
			_ = cRaw.Close()
			t.Fatalf("uTLS Handshake: %v", err)
		}
		cliConn = uConn
	} else {
		tc := tls.Client(cRaw, localCliCfg)
		if err := tc.Handshake(); err != nil {
			_ = cRaw.Close()
			t.Fatalf("TLS Handshake: %v", err)
		}
		cliConn = tc
	}

	upgraded := zx279133sec.UpgradeTLSConn(cliConn)
	if upgraded != cliConn {
		t.Fatalf("UpgradeTLSConn replaced outer TLS conn: got %T want %T", upgraded, cliConn)
	}

	if _, err := cliConn.Write(payload); err != nil {
		_ = cliConn.Close()
		t.Fatalf("client Write: %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(cliConn, echo); err != nil {
		_ = cliConn.Close()
		t.Fatalf("client ReadFull: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		_ = cliConn.Close()
		t.Fatalf("echo payload mismatch")
	}

	if err := cliConn.Close(); err != nil {
		t.Fatalf("client Close: %v", err)
	}
	// Duplicate Close() must be strictly idempotent.
	_ = cliConn.Close()

	if srvErr := <-errCh; srvErr != nil {
		t.Fatalf("server goroutine error: %v", srvErr)
	}
}

func TestZXSecTLS500SequentialUpgradeAndClose(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)

	srv13, cli13 := newTestTLSConfigs(t, tls.VersionTLS13, tls.VersionTLS13)
	srv12, cli12 := newTestTLSConfigs(t, tls.VersionTLS12, tls.VersionTLS12)

	payload := bytes.Repeat([]byte("zx279133-sec-seq-"), 64) // 1088B >= 256B threshold

	for i := 0; i < 500; i++ {
		switch {
		case i < 250:
			runSingleTLSUpgradeCycle(t, srv13, cli13, false, payload)
		case i < 400:
			runSingleTLSUpgradeCycle(t, srv12, cli12, false, payload)
		default:
			runSingleTLSUpgradeCycle(t, srv13, cli13, true, payload)
		}
		if act := table.activeCount(); act != 0 {
			t.Fatalf("iter %d leaked hardware sessions: active=%d", i, act)
		}
	}

	st := currentZXSecStats()
	if st.ActiveSessions != 0 || table.activeCount() != 0 {
		t.Fatalf("active sessions not zero: stats=%d table=%d", st.ActiveSessions, table.activeCount())
	}
	if st.ENOSPCFallbacks != 0 || table.enospcCount.Load() != 0 {
		t.Fatalf("unexpected ENOSPC: stats=%d table=%d", st.ENOSPCFallbacks, table.enospcCount.Load())
	}
	if table.allocCount.Load() != 1000 || table.freeCount.Load() != 1000 {
		t.Fatalf("expected 1000 allocs & frees across 500 TLS conns, got alloc=%d free=%d",
			table.allocCount.Load(), table.freeCount.Load())
	}
	if table.hwSealCalls.Load() < 500 || table.hwOpenCalls.Load() < 500 {
		t.Fatalf("hardware data path was not exercised: seal=%d open=%d",
			table.hwSealCalls.Load(), table.hwOpenCalls.Load())
	}
}

func TestZXSecTLS500ConcurrentUpgradeAndClose(t *testing.T) {
	table := newMockSecTable(256, 2)
	installMockBackend(t, table)

	srvCfg, cliCfg := newTestTLSConfigs(t, tls.VersionTLS13, tls.VersionTLS13)
	payload := bytes.Repeat([]byte("zx279133-conc-"), 80) // 1120B

	// 64 concurrent TLS connections = 128 simultaneous TX+RX slots (< 256 table capacity).
	sem := make(chan struct{}, 64)
	var wg sync.WaitGroup
	for i := 0; i < 500; i++ {
		wg.Add(1)
		useUTLS := (i % 4) == 0
		go func(u bool) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			runSingleTLSUpgradeCycle(t, srvCfg, cliCfg, u, payload)
		}(useUTLS)
	}
	wg.Wait()

	st := currentZXSecStats()
	if st.ActiveSessions != 0 || table.activeCount() != 0 {
		t.Fatalf("concurrent leak: stats.ActiveSessions=%d table.active=%d",
			st.ActiveSessions, table.activeCount())
	}
	if st.ENOSPCFallbacks != 0 || table.enospcCount.Load() != 0 {
		t.Fatalf("unexpected ENOSPC under concurrency: stats=%d table=%d",
			st.ENOSPCFallbacks, table.enospcCount.Load())
	}
	if table.allocCount.Load() != 1000 || table.freeCount.Load() != 1000 {
		t.Fatalf("expected 1000 allocs & frees, got alloc=%d free=%d",
			table.allocCount.Load(), table.freeCount.Load())
	}
}

func TestZXSecDisabledByEnvIsolation(t *testing.T) {
	t.Setenv(zx279133sec.EnvNoHWSEC, "1")
	resetZXSecStats()

	var openerCalled atomic.Bool
	initZXSecWithOpener(func() (zxsecBackend, error) {
		openerCalled.Store(true)
		return newMockSecTable(256, 1), nil
	})
	t.Cleanup(func() {
		initZXSecWithOpener(nil)
		resetZXSecStats()
	})

	if openerCalled.Load() {
		t.Fatalf("MIHOMO_NO_HW_SEC=1 must not invoke hardware device opener")
	}
	if zx279133sec.OnApplyConfigHook != nil ||
		zx279133sec.UpgradeTLSConnHook != nil ||
		zx279133sec.WrapSSMethodHook != nil ||
		zx279133sec.NewAESGCMHook != nil {
		t.Fatalf("all hardware hooks must remain nil when MIHOMO_NO_HW_SEC=1")
	}

	key24 := bytes.Repeat([]byte{0x42}, 24)
	aead, err := zx279133sec.FastNewAESGCM(key24)
	if err != nil {
		t.Fatalf("FastNewAESGCM(24B) failed in software mode: %v", err)
	}
	var nonce [12]byte
	msg := bytes.Repeat([]byte("pure-software-fallback"), 32)
	ct := aead.Seal(nil, nonce[:], msg, nil)
	pt, err := aead.Open(nil, nonce[:], ct, nil)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("software AES-192-GCM roundtrip failed: %v", err)
	}
	zx279133sec.CloseAEAD(aead)

	srvCfg, cliCfg := newTestTLSConfigs(t, tls.VersionTLS13, tls.VersionTLS13)
	runSingleTLSUpgradeCycle(t, srvCfg, cliCfg, false, msg)

	if st := currentZXSecStats(); st.ActiveSessions != 0 || st.TotalAllocated != 0 {
		t.Fatalf("expected zero hardware allocations, got %+v", st)
	}
}

func TestZXSecAES192AndPD0Threshold(t *testing.T) {
	// QueueID == 0 simulates ZX279133S PD0 1Q-Mux (512B adaptive threshold).
	table := newMockSecTable(256, 0)
	installMockBackend(t, table)

	keys := []struct {
		key     []byte
		wantAlg uint32
	}{
		{bytes.Repeat([]byte{0x11}, 16), zx279133sec.AlgAES128GCM},
		{bytes.Repeat([]byte{0x22}, 24), zx279133sec.AlgAES192GCM},
		{bytes.Repeat([]byte{0x33}, 32), zx279133sec.AlgAES256GCM},
	}

	var nonce [12]byte
	smallMsg := bytes.Repeat([]byte("s"), 300) // < 512B on PD0 -> software path
	largeMsg := bytes.Repeat([]byte("L"), 640) // >= 512B on PD0 -> hardware path

	for _, tc := range keys {
		aead, err := zx279133sec.FastNewAESGCM(tc.key)
		if err != nil {
			t.Fatalf("FastNewAESGCM(%dB): %v", len(tc.key), err)
		}
		if table.algAllocations(tc.wantAlg) != 1 {
			t.Fatalf("expected alg %d allocation count 1, got %d", tc.wantAlg, table.algAllocations(tc.wantAlg))
		}

		beforeSeal := table.hwSealCalls.Load()
		ctSmall := aead.Seal(nil, nonce[:], smallMsg, nil)
		if table.hwSealCalls.Load() != beforeSeal {
			t.Fatalf("300B packet on PD0 should bypass hardware (<512B)")
		}
		ptSmall, err := aead.Open(nil, nonce[:], ctSmall, nil)
		if err != nil || !bytes.Equal(ptSmall, smallMsg) {
			t.Fatalf("small packet Open mismatch: %v", err)
		}

		ctLarge := aead.Seal(nil, nonce[:], largeMsg, nil)
		if table.hwSealCalls.Load() != beforeSeal+1 {
			t.Fatalf("640B packet on PD0 must hit hardware (>=512B)")
		}
		beforeOpen := table.hwOpenCalls.Load()
		ptLarge, err := aead.Open(nil, nonce[:], ctLarge, nil)
		if err != nil || !bytes.Equal(ptLarge, largeMsg) {
			t.Fatalf("large packet Open mismatch: %v", err)
		}
		if table.hwOpenCalls.Load() != beforeOpen+1 {
			t.Fatalf("640B packet Open on PD0 must hit hardware")
		}

		zx279133sec.CloseAEAD(aead)
	}

	// Verify WrapConnWithAEADs releases tracked AEADs on conn.Close().
	a1, err := zx279133sec.FastNewAESGCM(bytes.Repeat([]byte{0x55}, 24))
	if err != nil {
		t.Fatalf("FastNewAESGCM: %v", err)
	}
	a2, err := zx279133sec.FastNewAESGCM(bytes.Repeat([]byte{0x66}, 24))
	if err != nil {
		t.Fatalf("FastNewAESGCM: %v", err)
	}
	c1, c2 := net.Pipe()
	defer c2.Close()
	wrapped := WrapConnWithAEADs(c1, a1, a2)
	if currentZXSecStats().ActiveSessions != 2 {
		t.Fatalf("expected 2 active sessions before Close, got %d", currentZXSecStats().ActiveSessions)
	}
	_ = wrapped.Close()
	if currentZXSecStats().ActiveSessions != 0 || table.activeCount() != 0 {
		t.Fatalf("expected 0 active sessions after WrapConnWithAEADs Close, got stats=%d table=%d",
			currentZXSecStats().ActiveSessions, table.activeCount())
	}

}

func TestHWSessionReleaseConnUnwrapAndSpliceClose(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)

	srvCfg, cliCfg := newTestTLSConfigs(t, tls.VersionTLS13, tls.VersionTLS13)
	cRaw, sRaw := net.Pipe()

	srvConn := tls.Server(sRaw, srvCfg)
	srvDone := make(chan error, 1)
	go func() {
		if err := srvConn.Handshake(); err != nil {
			_ = srvConn.Close()
			srvDone <- err
			return
		}
		srvDone <- nil
	}()

	cliTLS := tls.Client(cRaw, cliCfg)
	if err := cliTLS.Handshake(); err != nil {
		_ = cRaw.Close()
		t.Fatalf("client Handshake: %v", err)
	}
	if err := <-srvDone; err != nil {
		t.Fatalf("server Handshake: %v", err)
	}
	defer srvConn.Close()

	upgraded := zx279133sec.UpgradeTLSConn(cliTLS)
	if upgraded != cliTLS {
		t.Fatalf("outer *tls.Conn pointer changed")
	}
	// Calling UpgradeTLSConn a second time must be a no-op (no double allocation).
	if again := zx279133sec.UpgradeTLSConn(cliTLS); again != cliTLS {
		t.Fatalf("idempotent UpgradeTLSConn changed pointer")
	}
	if table.activeCount() != 2 {
		t.Fatalf("expected exactly 2 HW slots (TX+RX), got %d", table.activeCount())
	}

	inner := cliTLS.NetConn()
	rel, ok := inner.(*hwSessionReleaseConn)
	if !ok {
		t.Fatalf("cliTLS.NetConn() = %T, want *hwSessionReleaseConn", inner)
	}

	// Verify XTLS-Vision / Reality / gun.go connection unwrapping contracts.
	up, ok := inner.(N.WithUpstream)
	if !ok || up.Upstream() != cRaw {
		t.Fatalf("WithUpstream contract broken: ok=%v upstream=%v", ok, rel.Upstream())
	}
	nc, ok := inner.(interface{ NetConn() net.Conn })
	if !ok || nc.NetConn() != cRaw {
		t.Fatalf("NetConn() contract broken: ok=%v netConn=%v", ok, rel.NetConn())
	}
	ru, ok := inner.(N.ReaderWithUpstream)
	if !ok || !ru.ReaderReplaceable() {
		t.Fatalf("ReaderWithUpstream.ReaderReplaceable() must be true")
	}
	wu, ok := inner.(N.WriterWithUpstream)
	if !ok || !wu.WriterReplaceable() {
		t.Fatalf("WriterWithUpstream.WriterReplaceable() must be true")
	}

	// Simulate XTLS-Vision direct splice Close() path (closes tlsConn.NetConn() directly).
	if err := inner.Close(); err != nil {
		t.Fatalf("inner.Close: %v", err)
	}
	if table.activeCount() != 0 || currentZXSecStats().ActiveSessions != 0 {
		t.Fatalf("direct NetConn().Close() failed to release HW slots: table=%d stats=%d",
			table.activeCount(), currentZXSecStats().ActiveSessions)
	}

	// Subsequent outer tls.Conn.Close() must remain safe and idempotent.
	_ = cliTLS.Close()
	if table.activeCount() != 0 || currentZXSecStats().ActiveSessions != 0 {
		t.Fatalf("post-outer Close active count mismatch: table=%d stats=%d",
			table.activeCount(), currentZXSecStats().ActiveSessions)
	}
}
