package vmess

import (
	"bytes"
	"context"
	"crypto/cipher"
	"io"
	"net"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/component/ca"

	"github.com/gofrs/uuid/v5"
	"github.com/metacubex/http"
	"github.com/metacubex/tls"

	"zte/zx279133sec"
)

type testClosableAEAD struct {
	cipher.AEAD
	closed *atomic.Int64
}

func (c *testClosableAEAD) Close() error {
	c.closed.Add(1)
	return nil
}

func TestStreamTLSConnAndWSInvokeUpgradeHook(t *testing.T) {
	prevHook := zx279133sec.UpgradeTLSConnHook
	t.Cleanup(func() {
		zx279133sec.UpgradeTLSConnHook = prevHook
	})

	var upgrades atomic.Int64
	zx279133sec.UpgradeTLSConnHook = func(conn net.Conn) net.Conn {
		upgrades.Add(1)
		return conn
	}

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
		MinVersion:   tls.VersionTLS13,
	}

	// 1) Test StreamTLSConn standard TLS branch
	c1, s1 := net.Pipe()
	srvDone := make(chan error, 1)
	go func() {
		sc := tls.Server(s1, srvCfg)
		err := sc.Handshake()
		_, _ = io.Copy(io.Discard, sc)
		_ = s1.Close()
		srvDone <- err
	}()

	gotConn, err := StreamTLSConn(context.Background(), c1, &TLSConfig{
		Host:        "example.com",
		FingerPrint: fp,
	})
	if err != nil {
		_ = c1.Close()
		t.Fatalf("StreamTLSConn failed: %v", err)
	}
	_ = gotConn.Close()
	if err := <-srvDone; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	if upgrades.Load() != 1 {
		t.Fatalf("expected 1 UpgradeTLSConn call from StreamTLSConn, got %d", upgrades.Load())
	}

	// 2) Test StreamWebsocketConn wss:// branch
	c2, s2 := net.Pipe()
	wsDone := make(chan error, 1)
	go func() {
		sc := tls.Server(s2, srvCfg)
		if err := sc.Handshake(); err != nil {
			_ = s2.Close()
			wsDone <- err
			return
		}
		buf := make([]byte, 512)
		_, _ = sc.Read(buf)
		_, _ = sc.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		_, _ = io.Copy(io.Discard, sc)
		_ = s2.Close()
		wsDone <- nil
	}()

	cliTLSCfg, err := ca.GetTLSConfig(ca.Option{
		TLSConfig:   &tls.Config{ServerName: "example.com", NextProtos: []string{"http/1.1"}},
		Fingerprint: fp,
	})
	if err != nil {
		t.Fatalf("GetTLSConfig: %v", err)
	}
	wsConn, err := StreamWebsocketConn(context.Background(), c2, &WebsocketConfig{
		Host:             "example.com",
		Port:             "443",
		Path:             "/ws",
		Headers:          http.Header{},
		TLS:              true,
		TLSConfig:        cliTLSCfg,
		V2rayHttpUpgrade: true,
	})
	if err != nil {
		_ = c2.Close()
		t.Fatalf("StreamWebsocketConn wss failed: %v", err)
	}
	_ = wsConn.Close()
	if err := <-wsDone; err != nil {
		t.Fatalf("ws server error: %v", err)
	}
	if upgrades.Load() != 2 {
		t.Fatalf("expected 2 total UpgradeTLSConn calls after wss, got %d", upgrades.Load())
	}
}

func TestVMessConnAES128GCMClosesHardwareAEADs(t *testing.T) {
	prevNew := zx279133sec.NewAESGCMHook
	t.Cleanup(func() {
		zx279133sec.NewAESGCMHook = prevNew
	})

	var allocs, closes atomic.Int64
	zx279133sec.NewAESGCMHook = func(key []byte) (cipher.AEAD, error) {
		allocs.Add(1)
		base, err := zx279133sec.NewAESGCM(key)
		if err != nil {
			return nil, err
		}
		return &testClosableAEAD{AEAD: base, closed: &closes}, nil
	}

	cRaw, sRaw := net.Pipe()
	go func() {
		_, _ = io.Copy(io.Discard, sRaw)
		_ = sRaw.Close()
	}()

	u := uuid.Must(uuid.FromString("b831381d-6324-4d53-ad4f-8cda48b30811"))
	vc, err := newConn(cRaw, newID(&u), &DstAddr{
		AddrType: AtypIPv4,
		Addr:     []byte{1, 1, 1, 1},
		Port:     443,
	}, SecurityAES128GCM, true)
	if err != nil {
		_ = cRaw.Close()
		t.Fatalf("newConn failed: %v", err)
	}
	if allocs.Load() != 2 {
		t.Fatalf("expected 2 AEAD allocations (TX+RX), got %d", allocs.Load())
	}
	payload := bytes.Repeat([]byte("vmess-hw-aead-"), 32)
	if _, err := vc.Write(payload); err != nil {
		t.Fatalf("vc.Write: %v", err)
	}
	_ = vc.Close()
	_ = vc.Close()
	if closes.Load() != 2 {
		t.Fatalf("expected 2 AEAD Close calls on vc.Close(), got %d", closes.Load())
	}
}
