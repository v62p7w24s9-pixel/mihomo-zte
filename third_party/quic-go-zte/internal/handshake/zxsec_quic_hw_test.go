// SPDX-License-Identifier: MIT
package handshake

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"sync"
	"testing"

	"github.com/metacubex/tls"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/metacubex/quic-go/internal/monotime"
	"github.com/metacubex/quic-go/internal/protocol"
	"github.com/metacubex/quic-go/internal/utils"
	"github.com/metacubex/quic-go/internal/wire"

	"zte/zx279133sec"
)

type mockQuicV3Transport struct {
	mu       sync.Mutex
	keyBuf   [32]byte
	keys     [512][32]byte
	keyAlg   [512]uint8
	keyValid [512]bool
	scratch  uint32
}

func (m *mockQuicV3Transport) Iface() string    { return "fpga0-mock-v3" }
func (m *mockQuicV3Transport) SrcMAC() [6]byte  { return [6]byte{2, 0, 0, 0, 0, 2} }
func (m *mockQuicV3Transport) DstMAC() [6]byte  { return [6]byte{2, 0xa7, 0xe5, 0, 0, 1} }
func (m *mockQuicV3Transport) Close() error     { return nil }

func (m *mockQuicV3Transport) CtrlRead(addr uint16) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch addr {
	case zx279133sec.FPGARegMagicVer:
		return zx279133sec.FPGAMagicVerM5, nil
	case zx279133sec.FPGARegCryptoCap:
		return 0x070502ff, nil
	case zx279133sec.FPGARegScratch:
		return m.scratch, nil
	case zx279133sec.FPGARegXADCTemp:
		return 0x0a3d0a16, nil
	case zx279133sec.FPGARegXADCVolt1:
		return 0x099a0555, nil
	case zx279133sec.FPGARegXADCVolt2:
		return 0x00000558, nil
	default:
		return 1, nil
	}
}

func (m *mockQuicV3Transport) CtrlWrite(addr uint16, val uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if addr == zx279133sec.FPGARegScratch {
		m.scratch = val
		return nil
	}
	if addr >= zx279133sec.FPGARegKeyDataBase && addr < zx279133sec.FPGARegKeyDataBase+32 {
		off := addr - zx279133sec.FPGARegKeyDataBase
		binary.BigEndian.PutUint32(m.keyBuf[off:off+4], val)
		return nil
	}
	if addr == zx279133sec.FPGARegKeyMeta {
		slot := val & 0x1ff
		alg := uint8((val >> 9) & 0x7)
		valid := (val & (1 << 12)) != 0
		m.keyValid[slot] = valid
		m.keyAlg[slot] = alg
		if valid {
			m.keys[slot] = m.keyBuf
		} else {
			clear(m.keys[slot][:])
		}
	}
	return nil
}

func (m *mockQuicV3Transport) hpMask(slot uint16, samp []byte) [5]byte {
	var out [5]byte
	alg := m.keyAlg[slot]
	k := m.keys[slot]
	if alg == zx279133sec.FPGAAlgChaCha20Poly1305 {
		c, _ := chacha20.NewUnauthenticatedCipher(k[:32], samp[4:16])
		c.SetCounter(binary.LittleEndian.Uint32(samp[0:4]))
		c.XORKeyStream(out[:], out[:])
		return out
	}
	kl := 16
	if alg == zx279133sec.FPGAAlgAES256GCM {
		kl = 32
	}
	b, _ := aes.NewCipher(k[:kl])
	var blk [16]byte
	b.Encrypt(blk[:], samp[:16])
	copy(out[:], blk[:5])
	return out
}

func (m *mockQuicV3Transport) makeAEAD(slot uint16) cipher.AEAD {
	alg := m.keyAlg[slot]
	k := m.keys[slot]
	switch alg {
	case zx279133sec.FPGAAlgAES128GCM:
		b, _ := aes.NewCipher(k[:16])
		g, _ := cipher.NewGCM(b)
		return g
	case zx279133sec.FPGAAlgAES256GCM:
		b, _ := aes.NewCipher(k[:32])
		g, _ := cipher.NewGCM(b)
		return g
	default:
		g, _ := chacha20poly1305.New(k[:32])
		return g
	}
}

func (m *mockQuicV3Transport) ExchangeBatchWindow(txFrames [][]byte, rxBufs [][]byte) ([]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lens := make([]int, len(txFrames))
	for f, tx := range txFrames {
		rx := rxBufs[f]
		copy(rx[:len(tx)], tx)
		copy(rx[0:6], tx[6:12])
		copy(rx[6:12], tx[0:6])
		rx[19] |= 0x80
		nJobs := int(tx[18])
		off := 22
		for j := 0; j < nJobs; j++ {
			slot := binary.BigEndian.Uint16(tx[off : off+2])
			op := tx[off+2]
			pnOff := int(tx[off+3])
			aadLen := int(binary.BigEndian.Uint16(tx[off+4 : off+6]))
			dataLen := int(binary.BigEndian.Uint16(tx[off+6 : off+8]))
			var nonce [12]byte
			copy(nonce[:], tx[off+8:off+20])
			expPN := binary.BigEndian.Uint32(tx[off+20 : off+24])
			dec := (op & 0x80) != 0
			isQuic := (op & 0x10) != 0
			aead := m.makeAEAD(slot)
			aStart := off + 24
			dStart := aStart + aadLen
			tStart := dStart + dataLen

			if isQuic && !dec {
				hdr := append([]byte(nil), tx[aStart:dStart]...)
				pt := append([]byte(nil), tx[dStart:tStart]...)
				ctTag := aead.Seal(nil, nonce[:], pt, hdr)
				pnLen := int(hdr[0]&0x03) + 1
				mask := m.hpMask(slot|1, ctTag[4-pnLen:20-pnLen])
				hdr[0] ^= mask[0] & 0x1f
				for b := 0; b < pnLen; b++ {
					hdr[pnOff+b] ^= mask[1+b]
				}
				rx[off+3] = 0
				copy(rx[aStart:dStart], hdr)
				copy(rx[dStart:tStart], ctTag[:dataLen])
				copy(rx[tStart:tStart+16], ctTag[dataLen:])
			} else if isQuic && dec {
				hdrPre := append([]byte(nil), tx[aStart:dStart]...)
				dataTag := append([]byte(nil), tx[dStart:tStart+16]...)
				mask := m.hpMask(slot|1, dataTag[4:20])
				b0 := hdrPre[0] ^ (mask[0] & 0x1f)
				pnLen := int(b0&0x03) + 1
				fullHdr := make([]byte, pnOff+pnLen)
				copy(fullHdr, hdrPre)
				fullHdr[0] = b0
				var trunc uint64
				for b := 0; b < pnLen; b++ {
					ub := dataTag[b] ^ mask[1+b]
					fullHdr[pnOff+b] = ub
					trunc = (trunc << 8) | uint64(ub)
				}
				recPN := zx279133sec.DecodeQUICPacketNumber(uint64(expPN), trunc, pnLen)
				n := nonce
				v := binary.BigEndian.Uint64(n[4:12]) ^ recPN
				binary.BigEndian.PutUint64(n[4:12], v)
				pt, err := aead.Open(nil, n[:], dataTag[pnLen:], fullHdr)
				if err != nil {
					rx[off+3] = 1
					clear(rx[aStart : tStart+16])
				} else {
					rx[off+3] = 0
					copy(rx[aStart:tStart], append(fullHdr, pt...))
				}
			}
			pad := (-(aadLen + dataLen)) & 7
			off = tStart + 16 + pad
		}
		lens[f] = len(tx)
	}
	return lens, nil
}

func TestZXSecQUIC1RTTSinglePassAndKeyUpdateInterop(t *testing.T) {
	t.Setenv(zx279133sec.EnvPrismFPGAForce, "1")
	cleanup := zx279133sec.SetFPGATransportForTest(&mockQuicV3Transport{})
	defer cleanup()

	suites := []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
	}
	connID := protocol.ParseConnectionID([]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88})

	for _, sid := range suites {
		cs := getCipherSuite(sid)
		secC := bytes.Repeat([]byte{0x31}, cs.Hash.Size())
		secS := bytes.Repeat([]byte{0x72}, cs.Hash.Size())

		client := newUpdatableAEAD(&utils.RTTStats{}, nil, utils.DefaultLogger, protocol.Version1)
		server := newUpdatableAEAD(&utils.RTTStats{}, nil, utils.DefaultLogger, protocol.Version1)
		client.SetWriteKey(cs, secC)
		client.SetReadKey(cs, secS)
		server.SetReadKey(cs, secC)
		server.SetWriteKey(cs, secS)
		client.SetHandshakeConfirmed()
		server.SetHandshakeConfirmed()

		for step := 0; step < 6; step++ {
			if step == 3 {
				// Force local key update -> rotates FPGA (2k, 2k+1) slots!
				client.rollKeys()
				server.rollKeys()
			}
			pn := protocol.PacketNumber(100 + step)
			pnLen := protocol.PacketNumberLen2
			kp := client.KeyPhase()

			raw := make([]byte, 0, 1500)
			var err error
			raw, err = wire.AppendShortHeader(raw, connID, pn, pnLen, kp)
			if err != nil {
				t.Fatalf("AppendShortHeader: %v", err)
			}
			hdrLen := protocol.ByteCount(len(raw))
			payload := bytes.Repeat([]byte{byte(0x40 + step)}, 600)
			raw = append(raw, payload...)

			// 1. Hardware Single-Pass TX Protect -> Hardware Single-Pass RX Open
			wirePkt, ok := client.ProtectSinglePass(raw, pn, hdrLen, protocol.ByteCount(pnLen))
			if !ok {
				t.Fatalf("suite 0x%x step %d: ProtectSinglePass returned false", sid, step)
			}
			rxBuf := append([]byte(nil), wirePkt...)
			gotPN, gotPNLen, gotKP, gotDec, parseErr, ok2 := server.TryOpenSinglePass(rxBuf, connID.Len(), monotime.Now())
			if !ok2 || parseErr != nil || gotPN != pn || gotPNLen != pnLen || gotKP != kp || !bytes.Equal(gotDec, payload) {
				t.Fatalf("suite 0x%x step %d: TryOpenSinglePass ok=%v err=%v pn=%d", sid, step, ok2, parseErr, gotPN)
			}
		}

		client.CloseHW()
		server.CloseHW()
	}

	snap := zx279133sec.SnapshotFPGATelemetry()
	if snap.ActiveSlots != 0 {
		t.Fatalf("expected 0 active FPGA slots after CloseHW(), got %d", snap.ActiveSlots)
	}
	if snap.QUIC1RTTHWPkts < 36 {
		t.Fatalf("expected >= 36 QUIC 1-RTT HW packets across 3 suites + KeyUpdate, got %d", snap.QUIC1RTTHWPkts)
	}
}
