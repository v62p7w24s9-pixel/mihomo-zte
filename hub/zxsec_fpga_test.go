package hub

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	shadowsocks "github.com/metacubex/sing-shadowsocks2"
	_ "github.com/metacubex/sing-shadowsocks2/shadowaead"
	mshadowaead "github.com/metacubex/mihomo/transport/shadowsocks/shadowaead"
	_ "github.com/metacubex/sing-shadowsocks2/shadowaead_2022"
	"github.com/metacubex/sing/common/bufio"
	M "github.com/metacubex/sing/common/metadata"

	"zte/zx279133sec"
)

type hubSimFPGATransport struct {
	mu      sync.Mutex
	staging [8]uint32
	slots   [512]struct {
		valid bool
		alg   uint8
		key   [32]byte
	}
	frames uint32
}

func (*hubSimFPGATransport) Iface() string   { return "fpga0" }
func (*hubSimFPGATransport) SrcMAC() [6]byte { return [6]byte{2, 0, 0, 0, 0, 2} }
func (*hubSimFPGATransport) DstMAC() [6]byte { return [6]byte{2, 0xa7, 0xe5, 0, 0, 1} }
func (*hubSimFPGATransport) Close() error    { return nil }

func (m *hubSimFPGATransport) CtrlRead(addr uint16) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch addr {
	case zx279133sec.FPGARegMagicVer:
		return zx279133sec.FPGAMagicVerM4, nil
	case zx279133sec.FPGARegRxDataCount:
		return m.frames, nil
	case zx279133sec.FPGARegCryptoCap:
		return 0x00030007, nil
	default:
		return 0, nil
	}
}

func (m *hubSimFPGATransport) CtrlWrite(addr uint16, val uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if addr >= zx279133sec.FPGARegKeyDataBase && addr < zx279133sec.FPGARegKeyDataBase+32 && (addr&3) == 0 {
		m.staging[(addr-zx279133sec.FPGARegKeyDataBase)/4] = val
		return nil
	}
	if addr == zx279133sec.FPGARegKeyMeta && (val&0x80000000) != 0 {
		slot := val & 0x1ff
		m.slots[slot].valid = (val & (1 << 12)) != 0
		m.slots[slot].alg = uint8((val >> 9) & 0x7)
		if m.slots[slot].valid {
			for i := 0; i < 8; i++ {
				binary.BigEndian.PutUint32(m.slots[slot].key[i*4:], m.staging[i])
			}
		} else {
			clear(m.slots[slot].key[:])
		}
	}
	return nil
}

func (m *hubSimFPGATransport) ExchangeBatchWindow(txFrames [][]byte, rxBufs [][]byte) ([]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	outLens := make([]int, len(txFrames))
	for f, tx := range txFrames {
		m.frames++
		rx := rxBufs[f][:len(tx)]
		copy(rx, tx)
		rx[19] |= 0x80
		jobs := int(tx[18])
		off := zx279133sec.FPGABatchHeaderLen
		for j := 0; j < jobs; j++ {
			kid := binary.BigEndian.Uint16(tx[off : off+2])
			op := tx[off+2]
			dec := (op & 0x80) != 0
			alg := op & 0x0f
			aadLen := int(binary.BigEndian.Uint16(tx[off+4 : off+6]))
			dLen := int(binary.BigEndian.Uint16(tx[off+6 : off+8]))
			nonce := tx[off+8 : off+20]
			aad := tx[off+24 : off+24+aadLen]
			dPos := off + 24 + aadLen
			tPos := dPos + dLen
			pad := (-(aadLen + dLen)) & 7

			if kid >= 512 || !m.slots[kid].valid || m.slots[kid].alg != alg {
				rx[off+3] = 0x02
			} else {
				var aead interface {
					Seal(dst, nonce, plaintext, additionalData []byte) []byte
					Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
				}
				switch alg {
				case zx279133sec.FPGAAlgAES128GCM:
					aead, _ = newSoftwareAESGCM(m.slots[kid].key[:16])
				case zx279133sec.FPGAAlgAES256GCM:
					aead, _ = newSoftwareAESGCM(m.slots[kid].key[:32])
				case zx279133sec.FPGAAlgChaCha20Poly1305:
					aead, _ = zx279133sec.NewSoftwareChaCha20Poly1305(m.slots[kid].key[:32])
				}
				if !dec {
					ct := aead.Seal(nil, nonce, tx[dPos:dPos+dLen], aad)
					rx[off+3] = 0
					copy(rx[dPos:dPos+dLen], ct[:dLen])
					copy(rx[tPos:tPos+16], ct[dLen:])
				} else {
					full := make([]byte, dLen+16)
					copy(full, tx[dPos:dPos+dLen])
					copy(full[dLen:], tx[tPos:tPos+16])
					pt, err := aead.Open(nil, nonce, full, aad)
					if err != nil {
						rx[off+3] = 1
						clear(rx[dPos : tPos+16])
					} else {
						rx[off+3] = 0
						copy(rx[dPos:dPos+dLen], pt)
					}
				}
			}
			off += zx279133sec.FPGAJobHeaderLen + aadLen + dLen + zx279133sec.FPGATagLen + pad
		}
		outLens[f] = len(tx)
	}
	return outLens, nil
}

func makeTestECDSACert(t *testing.T) gotls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fpga.local"},
		DNSNames:     []string{"fpga.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestZXSecFPGAModeBTLSChaCha20AndSS2022(t *testing.T) {
	t.Setenv(zx279133sec.EnvPrismFPGAOffload, "all")
	sim := &hubSimFPGATransport{}
	cleanFPGA := zx279133sec.SetFPGATransportForTest(sim)
	defer cleanFPGA()

	resetZXSecStats()
	// Initialize with SEC offline (nil error opener) to prove standalone FPGA Mode B + dual-engine hooks!
	initZXSecWithOpener(func() (zxsecBackend, error) {
		return nil, errors.New("mock sec offline")
	})
	defer func() {
		initZXSecWithOpener(nil)
		resetZXSecStats()
	}()

	// 1. TLS 1.3 ChaCha20-Poly1305 (0x1303) & TLS 1.2 ChaCha20-Poly1305 (0xcca9)
	cert := makeTestECDSACert(t)
	for _, tc := range []struct {
		name string
		ver  uint16
	}{
		{"TLS13_ChaCha20", gotls.VersionTLS13},
		{"TLS12_ChaCha20", gotls.VersionTLS12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cRaw, sRaw := net.Pipe()
			sTLS := gotls.Server(sRaw, &gotls.Config{
				Certificates: []gotls.Certificate{cert},
				MinVersion:   tc.ver,
				MaxVersion:   tc.ver,
				CipherSuites: []uint16{gotls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256},
			})
			cTLS := gotls.Client(cRaw, &gotls.Config{
				ServerName:         "fpga.local",
				InsecureSkipVerify: true,
				MinVersion:         tc.ver,
				MaxVersion:         tc.ver,
				CipherSuites:       []uint16{gotls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256},
			})
			// Force TLS 1.3 suite to 0x1303 when testing TLS 1.3
			t.Setenv("GODEBUG", "tls13=1")

			errCh := make(chan error, 1)
			go func() { errCh <- sTLS.Handshake() }()
			if err := cTLS.Handshake(); err != nil {
				t.Fatalf("client handshake: %v", err)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("server handshake: %v", err)
			}

			zx279133sec.UpgradeTLSConn(cTLS)
			zx279133sec.UpgradeTLSConn(sTLS)

			msg := bytes.Repeat([]byte("Artix7-FPGA-ModeB-TLS!"), 40) // 880B -> hits FPGA HW
			done := make(chan error, 1)
			go func() {
				buf := make([]byte, len(msg))
				if _, rErr := io.ReadFull(sTLS, buf); rErr != nil {
					done <- rErr
					return
				}
				if !bytes.Equal(buf, msg) {
					done <- errors.New("server payload mismatch")
					return
				}
				_, wErr := sTLS.Write(buf)
				done <- wErr
			}()
			if _, err := cTLS.Write(msg); err != nil {
				t.Fatalf("cTLS.Write: %v", err)
			}
			echo := make([]byte, len(msg))
			if _, err := io.ReadFull(cTLS, echo); err != nil {
				t.Fatalf("cTLS.Read: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatalf("server goroutine: %v", err)
			}
			_ = cTLS.Close()
			_ = sTLS.Close()
		})
	}

	// 2. Shadowsocks chacha20-ietf-poly1305 & SS-2022 2022-blake3-chacha20-poly1305 (16 KiB multi-chunk FPGA TX)
	rawSS, err := shadowsocks.CreateMethod("chacha20-ietf-poly1305", shadowsocks.MethodOptions{Password: "fpga-secret-pass"})
	if err != nil {
		t.Fatalf("shadowaead.New: %v", err)
	}
	wrappedSS := zx279133sec.WrapSSMethod("chacha20-ietf-poly1305", "fpga-secret-pass", time.Now, rawSS)

	key32 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	raw2022, err := shadowsocks.CreateMethod("2022-blake3-chacha20-poly1305", shadowsocks.MethodOptions{Password: key32, TimeFunc: time.Now})
	if err != nil {
		t.Fatalf("shadowaead_2022.NewWithPassword: %v", err)
	}
	wrapped2022 := zx279133sec.WrapSSMethod("2022-blake3-chacha20-poly1305", key32, time.Now, raw2022)

	for _, m := range []struct {
		name string
		cli  shadowsocks.Method
		srv  shadowsocks.Method
	}{
		{"SS_ChaCha20", wrappedSS, rawSS},
		{"SS2022_ChaCha20", wrapped2022, raw2022},
	} {
		t.Run(m.name, func(t *testing.T) {
			ln, lErr := net.Listen("tcp", "127.0.0.1:0")
			if lErr != nil {
				t.Fatal(lErr)
			}
			defer ln.Close()

			dest := M.ParseSocksaddrHostPort("example.com", 443)
			payload := bytes.Repeat([]byte("G7615v1-XC7A100T-SS-16K!"), 700) // 16,800 B -> 10 x 1800B FPGA chunks
			srvDone := make(chan error, 1)
			go func() {
				rawPeer, aErr := ln.Accept()
				if aErr != nil {
					srvDone <- aErr
					return
				}
				defer rawPeer.Close()
				_, cErr := io.Copy(io.Discard, rawPeer)
				srvDone <- cErr
			}()

			rawCli, dErr := net.Dial("tcp", ln.Addr().String())
			if dErr != nil {
				t.Fatal(dErr)
			}
			cliConn, cErr := m.cli.DialConn(rawCli, dest)
			if cErr != nil {
				_ = rawCli.Close()
				t.Fatalf("DialConn: %v", cErr)
			}
			if _, wErr := cliConn.Write(payload); wErr != nil {
				_ = cliConn.Close()
				t.Fatalf("cliConn.Write: %v", wErr)
			}
			if currentZXSecStats().AllocChaCha20 == 0 {
				_ = cliConn.Close()
				t.Fatalf("expected FPGA ChaCha20 session allocation for %s", m.name)
			}
			_ = cliConn.Close()
			if sErr := <-srvDone; sErr != nil {
				t.Fatalf("server drain: %v", sErr)
			}
		})
	}

	if got := currentZXSecStats().ActiveSessions; got != 0 {
		t.Fatalf("expected 0 leaked active sessions after Close(), got %d", got)
	}
	rawJSON, err := json.Marshal(zx279133sec.GetTelemetrySnapshot())
	if err != nil {
		t.Fatalf("json.Marshal(/zxsec): %v", err)
	}
	if !bytes.Contains(rawJSON, []byte(`"fpga":`)) || !bytes.Contains(rawJSON, []byte(`"chacha20_poly1305":`)) {
		t.Fatalf("expected fpga telemetry in /zxsec snapshot: %s", string(rawJSON))
	}
}

func TestZXSecSSFastConnBufioCopyReadWaiter(t *testing.T) {
	t.Setenv(zx279133sec.EnvPrismFPGAOffload, "all")
	sim := &hubSimFPGATransport{}
	cleanFPGA := zx279133sec.SetFPGATransportForTest(sim)
	defer cleanFPGA()
	resetZXSecStats()
	initZXSecWithOpener(func() (zxsecBackend, error) { return nil, errors.New("mock sec offline") })
	defer initZXSecWithOpener(nil)

	psk := bytes.Repeat([]byte{0x66}, 32)
	rawCliM, err := shadowsocks.CreateMethod("chacha20-ietf-poly1305", shadowsocks.MethodOptions{Key: psk})
	if err != nil {
		t.Fatal(err)
	}
	wrappedCli := zx279133sec.WrapSSMethod("chacha20-ietf-poly1305", "", time.Now, rawCliM)
	srvCiph, err := mshadowaead.Chacha20Poly1305(psk)
	if err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	payload := make([]byte, 65536)
	for i := range payload {
		payload[i] = byte(i*97 + 13)
	}
	dest := M.ParseSocksaddrHostPort("example.com", 443)
	srvErr := make(chan error, 1)
	go func() {
		rawSrv, aErr := ln.Accept()
		if aErr != nil {
			srvErr <- aErr
			return
		}
		sc := mshadowaead.NewConn(rawSrv, srvCiph)
		defer sc.Close()
		hdrAndBody := make([]byte, 15+len(payload))
		if _, rErr := io.ReadFull(sc, hdrAndBody); rErr != nil {
			srvErr <- rErr
			return
		}
		if !bytes.Equal(hdrAndBody[15:], payload) {
			srvErr <- errors.New("server rx mismatch")
			return
		}
		for off := 0; off < len(payload); off += 8192 {
			if _, wErr := sc.Write(payload[off : off+8192]); wErr != nil {
				srvErr <- wErr
				return
			}
		}
		srvErr <- nil
	}()

	rawDial, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cliConn, err := wrappedCli.DialConn(rawDial, dest)
	if err != nil {
		_ = rawDial.Close()
		t.Fatal(err)
	}
	if _, ok := bufio.CreateReadWaiter(bufio.NewExtendedReader(cliConn)); !ok {
		_ = cliConn.Close()
		t.Fatalf("expected zxsecSSFastConn to satisfy bufio.CreateReadWaiter")
	}
	if _, err := cliConn.Write(payload); err != nil {
		_ = cliConn.Close()
		t.Fatal(err)
	}
	var rxBuf bytes.Buffer
	if _, err := bufio.Copy(&rxBuf, cliConn); err != nil {
		_ = cliConn.Close()
		t.Fatalf("bufio.Copy via ReadWaiter failed: %v", err)
	}
	_ = cliConn.Close()
	if sErr := <-srvErr; sErr != nil {
		t.Fatalf("server error: %v", sErr)
	}
	if !bytes.Equal(rxBuf.Bytes(), payload) {
		t.Fatalf("bufio.Copy echo mismatch: got %d B", rxBuf.Len())
	}
	if got := currentZXSecStats().ActiveSessions; got != 0 {
		t.Fatalf("leaked sessions: %d", got)
	}
}
