package hub

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"io"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/metacubex/mihomo/component/ca"
	"github.com/metacubex/mihomo/transport/openvpn"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowaead"
	"github.com/metacubex/mihomo/transport/shadowsocks/shadowstream"
	"github.com/metacubex/mihomo/transport/snell"
	sudokucrypto "github.com/metacubex/mihomo/transport/sudoku/crypto"
	vlessenc "github.com/metacubex/mihomo/transport/vless/encryption"

	"github.com/metacubex/tls"

	"zte/zx279133sec"
)

func TestZXSecVisionEarlyRelease(t *testing.T) {
	table := newMockSecTable(256, 0)
	installMockBackend(t, table)

	srvCfg, cliCfg := newTestTLSConfigs(t, tls.VersionTLS13, tls.VersionTLS13)
	cRaw, sRaw := net.Pipe()
	srvConn := tls.Server(sRaw, srvCfg.Clone())
	done := make(chan error, 1)
	go func() {
		done <- srvConn.Handshake()
	}()

	cliConn := tls.Client(cRaw, cliCfg.Clone())
	if err := cliConn.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	zx279133sec.UpgradeTLSConn(cliConn)
	if got := table.activeCount(); got != 2 {
		t.Fatalf("active sessions after upgrade = %d, want 2", got)
	}

	inner, ok := cliConn.NetConn().(*hwSessionReleaseConn)
	if !ok {
		t.Fatalf("expected *hwSessionReleaseConn at cliConn.NetConn(), got %T", cliConn.NetConn())
	}
	if !inner.ReaderReplaceable() || !inner.WriterReplaceable() {
		t.Fatalf("ReaderReplaceable/WriterReplaceable must stay true")
	}

	// Simulate Vision switching RX to commandPaddingDirect using vc.netConn directly.
	if !zx279133sec.ReleaseTLSSession(cliConn.NetConn(), zx279133sec.KTLSRX) {
		t.Fatalf("expected KTLSRX release to return true")
	}
	if got := table.activeCount(); got != 1 {
		t.Fatalf("active sessions after RX release = %d, want 1", got)
	}
	if zx279133sec.ReleaseTLSSession(cliConn.NetConn(), zx279133sec.KTLSRX) {
		t.Fatalf("duplicate KTLSRX release must be idempotent (false)")
	}

	// Simulate Vision switching TX via outer *tls.Conn.
	if !zx279133sec.ReleaseTLSSession(cliConn, zx279133sec.KTLSTX) {
		t.Fatalf("expected KTLSTX release to return true")
	}
	if got := table.activeCount(); got != 0 {
		t.Fatalf("active sessions after TX+RX release = %d, want 0", got)
	}

	tlsStats := currentZXSecTLSStats()
	if tlsStats.VisionDirectRXReleases != 1 || tlsStats.VisionDirectTXReleases != 1 {
		t.Fatalf("vision release counters mismatch: %+v", tlsStats)
	}

	_ = cliConn.Close()
	_ = srvConn.Close()
	if got := currentZXSecStats().ActiveSessions; got != 0 {
		t.Fatalf("ActiveSessions after Close = %d, want 0", got)
	}
}

func TestZXSecTLS13KeyUpdateReupgrade(t *testing.T) {
	table := newMockSecTable(256, 1)
	installMockBackend(t, table)

	srvCfg, cliCfg := newTestTLSConfigs(t, tls.VersionTLS13, tls.VersionTLS13)
	cRaw, sRaw := net.Pipe()
	srvConn := tls.Server(sRaw, srvCfg.Clone())

	errCh := make(chan error, 1)
	go func() {
		if err := srvConn.Handshake(); err != nil {
			errCh <- err
			return
		}
		buf := make([]byte, 4096)
		for i := 0; i < 2; i++ {
			n, err := srvConn.Read(buf)
			if err != nil {
				errCh <- err
				return
			}
			if _, err := srvConn.Write(buf[:n]); err != nil {
				errCh <- err
				return
			}
		}
		errCh <- nil
	}()

	cliConn := tls.Client(cRaw, cliCfg.Clone())
	if err := cliConn.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	zx279133sec.UpgradeTLSConn(cliConn)

	payload := bytes.Repeat([]byte("K"), 1024)
	if _, err := cliConn.Write(payload); err != nil {
		t.Fatalf("write #1: %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(cliConn, echo); err != nil {
		t.Fatalf("read #1: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatalf("echo #1 mismatch")
	}

	// Simulate TLS 1.3 KeyUpdate replacing c.in.cipher and c.out.cipher with fresh software AEADs
	// sharing the same traffic secrets (so peer stays in sync while hc.cipher pointer changes).
	connType, connPtr, ok := resolveTLSConnTarget(cliConn)
	if !ok {
		t.Fatalf("resolveTLSConnTarget failed")
	}
	off := getTLSHalfOffsets(connType)
	inPtr := unsafe.Add(connPtr, off.inOff)
	outPtr := unsafe.Add(connPtr, off.outOff)
	inMu := (*sync.Mutex)(unsafe.Add(inPtr, off.muOff))
	outMu := (*sync.Mutex)(unsafe.Add(outPtr, off.muOff))
	vers := *(*uint16)(unsafe.Add(connPtr, off.versOff))
	suite := *(*uint16)(unsafe.Add(connPtr, off.suiteOff))

	cloneToSW := func(halfPtr unsafe.Pointer) {
		cipherPtr := (*any)(unsafe.Add(halfPtr, off.cipherOff))
		secret := *(*[]byte)(unsafe.Add(halfPtr, off.secretOff))
		key := deriveTLS13TrafficKey(suite, secret)
		if len(key) == 0 {
			t.Fatalf("deriveTLS13TrafficKey failed for vers=0x%x suite=0x%x", vers, suite)
		}
		blk, err := aes.NewCipher(key)
		if err != nil {
			t.Fatalf("aes.NewCipher: %v", err)
		}
		swAEAD, err := cipher.NewGCM(blk)
		if err != nil {
			t.Fatalf("cipher.NewGCM: %v", err)
		}
		rv := reflect.ValueOf(*cipherPtr)
		elem := rv.Elem()
		aeadField, _ := elem.Type().FieldByName("aead")
		cloned := reflect.New(elem.Type())
		cloned.Elem().Set(elem)
		*(*cipher.AEAD)(unsafe.Add(cloned.UnsafePointer(), aeadField.Offset)) = swAEAD
		*cipherPtr = cloned.Interface()
	}

	inMu.Lock()
	outMu.Lock()
	cloneToSW(inPtr)
	cloneToSW(outPtr)
	outMu.Unlock()
	inMu.Unlock()

	if _, err := cliConn.Write(payload); err != nil {
		t.Fatalf("write #2 after KeyUpdate: %v", err)
	}
	if _, err := io.ReadFull(cliConn, echo); err != nil {
		t.Fatalf("read #2 after KeyUpdate: %v", err)
	}
	if !bytes.Equal(echo, payload) {
		t.Fatalf("echo #2 mismatch")
	}

	tlsStats := currentZXSecTLSStats()
	if tlsStats.KeyUpdateReupgrades != 2 || tlsStats.KeyUpdateFailures != 0 {
		t.Fatalf("expected 2 KeyUpdate re-upgrades and 0 failures, got %+v", tlsStats)
	}
	if got := table.activeCount(); got != 2 {
		t.Fatalf("active sessions after KeyUpdate re-upgrade = %d, want 2 (old sessions must be freed)", got)
	}
	if table.allocCount.Load() != 4 || table.freeCount.Load() != 2 {
		t.Fatalf("alloc=%d free=%d, want alloc=4 free=2", table.allocCount.Load(), table.freeCount.Load())
	}

	_ = cliConn.Close()
	_ = srvConn.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("server goroutine: %v", err)
	}
	if got := table.activeCount(); got != 0 {
		t.Fatalf("active sessions after Close = %d, want 0", got)
	}
}

func TestZXSecTLS12AESCBCUpgradeAndClose(t *testing.T) {
	suites := []struct {
		name string
		id   uint16
		alg  uint32
	}{
		{"AES-128-CBC", tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, zx279133sec.AlgAES128CBC},
		{"AES-256-CBC", tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA, zx279133sec.AlgAES256CBC},
	}

	for _, tc := range suites {
		t.Run(tc.name, func(t *testing.T) {
			table := newMockSecTable(256, 1)
			installMockBackend(t, table)

			srvCfg, cliCfg := newTestTLSConfigs(t, tls.VersionTLS12, tls.VersionTLS12)
			srvCfg.CipherSuites = []uint16{tc.id}
			cliCfg.CipherSuites = []uint16{tc.id}

			cRaw, sRaw := net.Pipe()
			srvConn := tls.Server(sRaw, srvCfg.Clone())
			errCh := make(chan error, 1)
			go func() {
				if err := srvConn.Handshake(); err != nil {
					errCh <- err
					return
				}
				buf := make([]byte, 4096)
				for i := 0; i < 3; i++ {
					n, err := srvConn.Read(buf)
					if err != nil {
						errCh <- err
						return
					}
					if _, err := srvConn.Write(buf[:n]); err != nil {
						errCh <- err
						return
					}
				}
				errCh <- nil
			}()

			cliConn := tls.Client(cRaw, cliCfg.Clone())
			if err := cliConn.Handshake(); err != nil {
				t.Fatalf("handshake %s: %v", tc.name, err)
			}
			zx279133sec.UpgradeTLSConn(cliConn)

			if got := table.activeCount(); got != 2 {
				t.Fatalf("%s active sessions = %d, want 2", tc.name, got)
			}
			if got := table.algAllocations(tc.alg); got != 2 {
				t.Fatalf("%s algAllocations(%d) = %d, want 2", tc.name, tc.alg, got)
			}
			if currentZXSecTLSStats().UpgradeOKCBC != 1 {
				t.Fatalf("%s UpgradeOKCBC = %d, want 1", tc.name, currentZXSecTLSStats().UpgradeOKCBC)
			}

			for i := 0; i < 3; i++ {
				msg := bytes.Repeat([]byte{byte('A' + i)}, 1024+i*137)
				if _, err := cliConn.Write(msg); err != nil {
					t.Fatalf("write %d: %v", i, err)
				}
				resp := make([]byte, len(msg))
				if _, err := io.ReadFull(cliConn, resp); err != nil {
					t.Fatalf("read %d: %v", i, err)
				}
				if !bytes.Equal(resp, msg) {
					t.Fatalf("echo %d mismatch", i)
				}
			}

			_ = cliConn.Close()
			_ = srvConn.Close()
			if err := <-errCh; err != nil {
				t.Fatalf("server: %v", err)
			}
			if got := table.activeCount(); got != 0 {
				t.Fatalf("active sessions after Close = %d, want 0", got)
			}
		})
	}
}

func TestZXSecTLS13AESPriorityReorder(t *testing.T) {
	table := newMockSecTable(256, 0)
	installMockBackend(t, table)

	if !zx279133sec.HardwareAESPreferred() {
		t.Fatalf("expected HardwareAESPreferred() == true when AES-GCM backend active")
	}
	if len(metacubexTLS13NoAES) < 3 || metacubexTLS13NoAES[0] != tlsSuiteAES128GCMSHA256 {
		t.Fatalf("metacubex/tls NoAES order not prioritized: %#x", metacubexTLS13NoAES)
	}
	if len(metacubexUTLS13NoAES) < 3 || metacubexUTLS13NoAES[0] != tlsSuiteAES128GCMSHA256 {
		t.Fatalf("metacubex/utls NoAES order not prioritized: %#x", metacubexUTLS13NoAES)
	}
	if len(stdlibTLS13NoAES) < 3 || stdlibTLS13NoAES[0] != tlsSuiteAES128GCMSHA256 {
		t.Fatalf("crypto/tls NoAES order not prioritized: %#x", stdlibTLS13NoAES)
	}

	cfg, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		t.Fatalf("ca.GetTLSConfig: %v", err)
	}
	if len(cfg.CipherSuites) == 0 || cfg.CipherSuites[0] != tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 {
		t.Fatalf("TLS 1.2 CipherSuites not AES-GCM prioritized: %#x", cfg.CipherSuites)
	}

	// Disabling backend must restore original preference and turn off HardwareAESPreferred.
	initZXSecWithOpener(nil)
	if zx279133sec.HardwareAESPreferred() {
		t.Fatalf("expected HardwareAESPreferred() == false when backend disabled")
	}
	cfgOff, err := ca.GetTLSConfig(ca.Option{})
	if err != nil {
		t.Fatalf("ca.GetTLSConfig disabled: %v", err)
	}
	if len(cfgOff.CipherSuites) != 0 {
		t.Fatalf("expected nil CipherSuites when ZXSEC disabled, got %#x", cfgOff.CipherSuites)
	}
}

func TestZXSecTelemetrySnapshotAndReset(t *testing.T) {
	table := newMockSecTable(256, 0)
	installMockBackend(t, table)

	aead, err := zx279133sec.FastNewAESGCM(bytes.Repeat([]byte{0x11}, 32))
	if err != nil {
		t.Fatalf("FastNewAESGCM: %v", err)
	}
	defer zx279133sec.CloseAEAD(aead)

	raw := zx279133sec.GetTelemetrySnapshot()
	snap, ok := raw.(zxsecFullTelemetry)
	if !ok {
		t.Fatalf("unexpected telemetry type %T", raw)
	}
	if !snap.Enabled || !snap.AESPriorityPreferred || snap.Sessions.ActiveSessions != 1 || snap.Sessions.AllocAESGCM != 1 {
		t.Fatalf("unexpected snapshot before reset: %+v", snap)
	}
	if _, err := json.Marshal(snap); err != nil {
		t.Fatalf("telemetry JSON marshal failed: %v", err)
	}

	zx279133sec.ResetAllTelemetry()
	after := zx279133sec.GetTelemetrySnapshot().(zxsecFullTelemetry)
	if after.Sessions.ActiveSessions != 1 {
		t.Fatalf("ResetAllTelemetry must preserve live ActiveSessions gauge (=1), got %d", after.Sessions.ActiveSessions)
	}
	if after.Sessions.TotalAllocated != 0 || after.Sessions.AllocAESGCM != 0 {
		t.Fatalf("ResetAllTelemetry should zero monotonic counters, got %+v", after.Sessions)
	}
}

func TestZXSecMultiProtocolHWAllocAndClose(t *testing.T) {
	table := newMockSecTable(256, 0)
	installMockBackend(t, table)

	// 1. Shadowsocks shadowstream AES-256-CTR
	t.Run("shadowstream_AES_CTR", func(t *testing.T) {
		key := bytes.Repeat([]byte{0x22}, 32)
		ciph, err := shadowstream.AESCTR(key)
		if err != nil {
			t.Fatalf("AESCTR: %v", err)
		}
		c1, c2 := net.Pipe()
		sc1 := shadowstream.NewConn(c1, ciph)
		sc2 := shadowstream.NewConn(c2, ciph)

		msg := bytes.Repeat([]byte("CTR"), 400)
		done := make(chan error, 1)
		go func() {
			_, werr := sc1.Write(msg)
			done <- werr
		}()
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(sc2, got); err != nil {
			t.Fatalf("shadowstream read: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("shadowstream write: %v", err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("shadowstream payload mismatch")
		}
		if table.algAllocations(zx279133sec.AlgAES256CTR) < 2 {
			t.Fatalf("expected >=2 AES-256-CTR HW allocations, got %d", table.algAllocations(zx279133sec.AlgAES256CTR))
		}
		_ = sc1.Close()
		_ = sc2.Close()
		if table.activeCount() != 0 {
			t.Fatalf("shadowstream leaked %d sessions", table.activeCount())
		}
	})

	// 2. VLESS native encryption AES-256-GCM
	t.Run("vless_encryption_AES_GCM", func(t *testing.T) {
		c1, c2 := net.Pipe()
		cc := vlessenc.NewCommonConn(c1, true)
		cc.UnitedKey = bytes.Repeat([]byte{0x33}, 32)
		cc.AEAD = vlessenc.NewAEAD([]byte("tx-ctx"), cc.UnitedKey, true)
		cc.PeerAEAD = vlessenc.NewAEAD([]byte("rx-ctx"), cc.UnitedKey, true)
		if table.activeCount() != 2 {
			t.Fatalf("vless/encryption active sessions = %d, want 2", table.activeCount())
		}
		_ = cc.Close()
		_ = c2.Close()
		if table.activeCount() != 0 {
			t.Fatalf("vless/encryption leaked %d sessions", table.activeCount())
		}
	})

	// 3. Snell AES-128-GCM via shadowaead.Conn
	t.Run("snell_AES128GCM", func(t *testing.T) {
		ciph := snell.NewAES128GCM([]byte("test-snell-psk"))
		c1, c2 := net.Pipe()
		sc1 := shadowaead.NewConn(c1, ciph)
		sc2 := shadowaead.NewConn(c2, ciph)
		msg := bytes.Repeat([]byte("S"), 1024)
		done := make(chan error, 1)
		go func() {
			_, werr := sc1.Write(msg)
			done <- werr
		}()
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(sc2, got); err != nil {
			t.Fatalf("snell read: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("snell write: %v", err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("snell payload mismatch")
		}
		_ = sc1.Close()
		_ = sc2.Close()
		if table.activeCount() != 0 {
			t.Fatalf("snell leaked %d sessions", table.activeCount())
		}
	})

	// 4. OpenVPN DataChannel AES-256-GCM & AES-256-CBC (StatelessCBC)
	t.Run("openvpn_GCM_and_CBC", func(t *testing.T) {
		keysA := &openvpn.KeyMaterial{
			SendCipherKey: bytes.Repeat([]byte{0x41}, 32),
			RecvCipherKey: bytes.Repeat([]byte{0x42}, 32),
			SendHMACKey:   bytes.Repeat([]byte{0x43}, 32),
			RecvHMACKey:   bytes.Repeat([]byte{0x44}, 32),
		}
		keysB := &openvpn.KeyMaterial{
			SendCipherKey: keysA.RecvCipherKey,
			RecvCipherKey: keysA.SendCipherKey,
			SendHMACKey:   keysA.RecvHMACKey,
			RecvHMACKey:   keysA.SendHMACKey,
		}
		for _, tc := range []struct {
			cipher string
			alg    uint32
		}{
			{openvpn.CipherAES256GCM, zx279133sec.AlgAES256GCM},
			{openvpn.CipherAES256CBC, zx279133sec.AlgAES256CBC},
		} {
			dcA, err := openvpn.NewDataChannel(keysA, tc.cipher, openvpn.AuthSHA256, 7, 1)
			if err != nil {
				t.Fatalf("NewDataChannel(%s) A: %v", tc.cipher, err)
			}
			dcB, err := openvpn.NewDataChannel(keysB, tc.cipher, openvpn.AuthSHA256, 7, 1)
			if err != nil {
				t.Fatalf("NewDataChannel(%s) B: %v", tc.cipher, err)
			}
			plain := bytes.Repeat([]byte("OVPN"), 256)
			pkt, err := dcA.Encrypt(plain)
			if err != nil {
				t.Fatalf("Encrypt(%s): %v", tc.cipher, err)
			}
			out, err := dcB.Decrypt(pkt)
			if err != nil {
				t.Fatalf("Decrypt(%s): %v", tc.cipher, err)
			}
			if !bytes.Equal(out, plain) {
				t.Fatalf("%s roundtrip mismatch", tc.cipher)
			}
			if table.algAllocations(tc.alg) == 0 {
				t.Fatalf("expected HW allocation for openvpn %s", tc.cipher)
			}
			_ = dcA.Close()
			_ = dcB.Close()
			if table.activeCount() != 0 {
				t.Fatalf("openvpn %s leaked %d sessions", tc.cipher, table.activeCount())
			}
		}
	})

	// 5. Sudoku RecordConn AES-128-GCM with epoch rotation & Close()
	t.Run("sudoku_AES128GCM_rotate_and_close", func(t *testing.T) {
		origKU := atomic.LoadInt64(&sudokucrypto.KeyUpdateAfterBytes)
		atomic.StoreInt64(&sudokucrypto.KeyUpdateAfterBytes, 256)
		defer atomic.StoreInt64(&sudokucrypto.KeyUpdateAfterBytes, origKU)

		k1 := bytes.Repeat([]byte{0x51}, 32)
		k2 := bytes.Repeat([]byte{0x52}, 32)
		c1, c2 := net.Pipe()
		rc1, err := sudokucrypto.NewRecordConn(c1, "aes-128-gcm", k1, k2)
		if err != nil {
			t.Fatalf("NewRecordConn 1: %v", err)
		}
		rc2, err := sudokucrypto.NewRecordConn(c2, "aes-128-gcm", k2, k1)
		if err != nil {
			t.Fatalf("NewRecordConn 2: %v", err)
		}

		msg := bytes.Repeat([]byte("U"), 400)
		done := make(chan error, 1)
		go func() {
			for i := 0; i < 3; i++ {
				if _, werr := rc1.Write(msg); werr != nil {
					done <- werr
					return
				}
			}
			done <- nil
		}()
		got := make([]byte, len(msg))
		for i := 0; i < 3; i++ {
			if _, err := io.ReadFull(rc2, got); err != nil {
				t.Fatalf("sudoku read %d: %v", i, err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("sudoku payload %d mismatch", i)
			}
		}
		if err := <-done; err != nil {
			t.Fatalf("sudoku write: %v", err)
		}
		// 3 writes >= 256B trigger epoch rotation; old epoch AEADs must be freed immediately.
		if table.activeCount() != 2 {
			t.Fatalf("sudoku active sessions after epoch rotations = %d, want 2", table.activeCount())
		}
		_ = rc1.Close()
		_ = rc2.Close()
		if table.activeCount() != 0 {
			t.Fatalf("sudoku leaked %d sessions", table.activeCount())
		}
	})
}
