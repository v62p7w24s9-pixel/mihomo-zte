//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"sync/atomic"
	"testing"
	"unsafe"
)

func mustHexV3(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

func TestV3XADCTelemetryDecode(t *testing.T) {
	// Matches tb_v3_quic_vip_xadc.sv golden register values:
	// TEMP=0x0a3d0a16 (44.5C / max 49.3C), VOLT1=0x099a0555 (1000mV / 1800mV), VOLT2=0x00000558 (1002mV)
	tc, tmax, vint, vaux, vbram, ot := DecodeXADCTelemetry(0x0a3d0a16, 0x099a0555, 0x00000558)
	if tc != 44.5 || tmax != 49.3 {
		t.Fatalf("XADC temp mismatch: got %.1f / %.1f, want 44.5 / 49.3", tc, tmax)
	}
	if vint != 1000 || vaux != 1800 || vbram != 1002 || ot {
		t.Fatalf("XADC rails mismatch: int=%d aux=%d bram=%d ot=%v", vint, vaux, vbram, ot)
	}
	_, _, _, _, _, otHi := DecodeXADCTelemetry(0x8b600b60, 0x099a0555, 0x00000558)
	if !otHi {
		t.Fatalf("expected OTAlarm=true when bit 31 is set")
	}
}

// mockV3SimRing simulates the kernel + Artix-7 v3.0 (0xA7E5_0005) Lockless SQ/CQ
// Shared-Memory Ring at arena+0x1E0000, including out-of-order CQE completion,
// VIP Express flag verification, and RFC 9001 single-pass QUIC 1-RTT crypto!
type mockV3SimRing struct {
	mu       sync.Mutex
	arena    []byte
	hdr      *fpgaKernelRingHdr
	keys     [512][32]byte
	keyAlg   [512]uint8
	keyValid [512]bool
	kicks    atomic.Uint64
	vipSQEs  atomic.Uint64
}

func newMockV3Engine(t *testing.T) (*FPGAEngine, *mockV3SimRing) {
	t.Helper()
	arena := make([]byte, fpgaRingCtrlMinArena)
	hdr := (*fpgaKernelRingHdr)(unsafe.Pointer(&arena[fpgaRingCtrlOff]))
	hdr.RingMagic = fpgaRingMagic
	hdr.RingVer = fpgaRingVer
	hdr.SQEntries = fpgaRingEntries
	hdr.CQEntries = fpgaRingEntries
	hdr.XADCTempRaw = 0x0a3d0a16
	hdr.XADCVolt1Raw = 0x099a0555
	hdr.XADCVolt2Raw = 0x00000558
	hdr.RingFlags = fpgaRingFlagNeedWakeup

	sim := &mockV3SimRing{
		arena: arena,
		hdr:   hdr,
	}

	dev := &fpgaArenaDevice{
		arena: arena,
		info: fpgaKernelInfo{
			ArenaSize:      fpgaRingCtrlMinArena,
			SlotSize:       65536,
			NumSlots:       30,
			RingWindow:     16,
			MaxRecordBytes: 65535,
			MagicVer:       FPGAMagicVerM5,
			CryptoCap:      0x070502ff,
			LinkUp:         1,
		},
		setKeyHook: func(slot uint16, alg uint8, valid bool, key []byte) error {
			sim.mu.Lock()
			defer sim.mu.Unlock()
			sim.keyValid[slot] = valid
			sim.keyAlg[slot] = alg
			clear(sim.keys[slot][:])
			if valid {
				copy(sim.keys[slot][:], key)
			}
			return nil
		},
		ctrlHook: func(addr uint16, write bool, val uint32) (uint32, error) {
			if addr == FPGARegMagicVer {
				return FPGAMagicVerM5, nil
			}
			if addr == FPGARegCryptoCap {
				return 0x070502ff, nil
			}
			return fpgaScratchMagic, nil
		},
	}
	dev.freeMask.Store((uint32(1) << 30) - 1)
	dev.initShmRing()
	if !dev.RingActive() {
		t.Fatalf("expected Lockless SQ/CQ Shared-Memory Ring to activate on 2 MiB arena")
	}

	dev.ring.kickHook = func(_ uint32) error {
		sim.kicks.Add(1)
		sim.processPendingSQEs(t)
		return nil
	}

	eng := &FPGAEngine{
		arena:     dev,
		magicVer:  dev.MagicVer(),
		cryptoCap: dev.CryptoCap(),
		stopCh:    make(chan struct{}),
	}
	return eng, sim
}

func (sim *mockV3SimRing) makeAEAD(slot uint16) cipher.AEAD {
	alg := sim.keyAlg[slot]
	k := sim.keys[slot]
	switch alg {
	case FPGAAlgAES128GCM:
		b, _ := aes.NewCipher(k[:16])
		g, _ := cipher.NewGCM(b)
		return g
	case FPGAAlgAES256GCM:
		b, _ := aes.NewCipher(k[:32])
		g, _ := cipher.NewGCM(b)
		return g
	default:
		c, _ := NewSoftwareChaCha20Poly1305(k[:32])
		return c
	}
}

func (sim *mockV3SimRing) hpMask(hpSlot uint16, sample []byte) [5]byte {
	var m [5]byte
	alg := sim.keyAlg[hpSlot]
	k := sim.keys[hpSlot]
	if alg == FPGAAlgChaCha20Poly1305 {
		ctr := binary.LittleEndian.Uint32(sample[0:4])
		var blk [64]byte
		chacha20Block(&k, ctr, sample[4:16], &blk)
		copy(m[:], blk[0:5])
		return m
	}
	kl := 16
	if alg == FPGAAlgAES256GCM {
		kl = 32
	}
	b, _ := aes.NewCipher(k[:kl])
	var out [16]byte
	b.Encrypt(out[:], sample[:16])
	copy(m[:], out[0:5])
	return m
}

func (sim *mockV3SimRing) processPendingSQEs(t *testing.T) {
	sim.mu.Lock()
	defer sim.mu.Unlock()

	sqh := sim.hdr.SQHead
	sqt := atomic.LoadUint32(&sim.hdr.SQTail)
	var pending []fpgaKernelSQE
	for sqh != sqt {
		pending = append(pending, sim.hdr.SQE[sqh&fpgaRingMask])
		sqh++
	}
	atomic.StoreUint32(&sim.hdr.SQHead, sqh)

	// Complete SQEs in reverse order when >1 to prove out-of-order CQE safety!
	for idx := len(pending) - 1; idx >= 0; idx-- {
		sqe := pending[idx]
		if (sqe.Flags & uint32(FPGABatchFlagVIP)) != 0 {
			sim.vipSQEs.Add(1)
		}
		jBase := int(sqe.JobBaseIdx)
		for k := 0; k < int(sqe.NumJobs); k++ {
			j := &sim.hdr.Jobs[jBase+k]
			if !sim.keyValid[j.KeyID] {
				j.Status = 0x02
				continue
			}
			aead := sim.makeAEAD(j.KeyID)
			isQUIC := (j.JobFlags & FPGAJobFlagQUIC1RTT) != 0
			if !isQUIC {
				aad := sim.arena[j.AADOff : j.AADOff+uint32(j.AADLen)]
				in := sim.arena[j.InOff : j.InOff+uint32(j.DataLen)]
				out := sim.arena[j.OutOff : j.OutOff+uint32(j.DataLen)]
				if j.Decrypt == 0 {
					ct := aead.Seal(nil, j.Nonce[:], in, aad)
					copy(out, ct[:j.DataLen])
					copy(j.Tag[:], ct[j.DataLen:])
					j.Status = 0
				} else {
					buf := make([]byte, int(j.DataLen)+16)
					copy(buf, in)
					copy(buf[j.DataLen:], j.Tag[:])
					pt, err := aead.Open(nil, j.Nonce[:], buf, aad)
					if err != nil {
						j.Status = 1
					} else {
						copy(out, pt)
						j.Status = 0
					}
				}
				continue
			}

			// Single-pass RFC 9001 QUIC 1-RTT simulation matching mode_b_engine.sv
			hpSlot := j.KeyID | 1
			if !sim.keyValid[hpSlot] {
				j.Status = 0x02
				continue
			}
			pnOff := int(j.PNOffset)
			if j.Decrypt == 0 {
				hdr := append([]byte(nil), sim.arena[j.AADOff:j.AADOff+uint32(j.AADLen)]...)
				pt := append([]byte(nil), sim.arena[j.InOff:j.InOff+uint32(j.DataLen)]...)
				ctTag := aead.Seal(nil, j.Nonce[:], pt, hdr)
				pnLen := int(hdr[0]&0x03) + 1
				sampOff := 4 - pnLen
				mask := sim.hpMask(hpSlot, ctTag[sampOff:sampOff+16])
				if (hdr[0] & 0x80) != 0 {
					hdr[0] ^= mask[0] & 0x0f
				} else {
					hdr[0] ^= mask[0] & 0x1f
				}
				for b := 0; b < pnLen; b++ {
					hdr[pnOff+b] ^= mask[1+b]
				}
				copy(sim.arena[j.AADOff:j.AADOff+uint32(j.AADLen)], hdr)
				copy(sim.arena[j.OutOff:j.OutOff+uint32(j.DataLen)], ctTag[:j.DataLen])
				copy(j.Tag[:], ctTag[j.DataLen:])
				j.Status = 0
				atomic.AddUint32(&sim.hdr.QUICOpsRaw, 1)
			} else {
				hdrPre := append([]byte(nil), sim.arena[j.AADOff:j.AADOff+uint32(j.AADLen)]...)
				dataAndTag := make([]byte, int(j.DataLen)+16)
				copy(dataAndTag, sim.arena[j.InOff:j.InOff+uint32(j.DataLen)])
				copy(dataAndTag[j.DataLen:], j.Tag[:])
				mask := sim.hpMask(hpSlot, dataAndTag[4:20])
				b0 := hdrPre[0]
				if (b0 & 0x80) != 0 {
					b0 ^= mask[0] & 0x0f
				} else {
					b0 ^= mask[0] & 0x1f
				}
				pnLen := int(b0&0x03) + 1
				fullHdr := make([]byte, pnOff+pnLen)
				copy(fullHdr, hdrPre)
				fullHdr[0] = b0
				var truncPN uint64
				for b := 0; b < pnLen; b++ {
					ub := dataAndTag[b] ^ mask[1+b]
					fullHdr[pnOff+b] = ub
					truncPN = (truncPN << 8) | uint64(ub)
				}
				recPN := DecodeQUICPacketNumber(uint64(j.QuicExpPN), truncPN, pnLen)
				nonce := makeQUICNonce(j.Nonce, recPN)
				pt, err := aead.Open(nil, nonce[:], dataAndTag[pnLen:], fullHdr)
				if err != nil {
					j.Status = 0x01
					clear(sim.arena[j.AADOff : j.AADOff+uint32(j.AADLen)])
					clear(sim.arena[j.OutOff : j.OutOff+uint32(j.DataLen)])
				} else {
					j.Status = 0
					copy(sim.arena[j.AADOff:j.AADOff+uint32(pnOff)], fullHdr[:pnOff])
					copy(sim.arena[j.OutOff:j.OutOff+uint32(pnLen)], fullHdr[pnOff:pnOff+pnLen])
					copy(sim.arena[j.OutOff+uint32(pnLen):j.OutOff+uint32(j.DataLen)], pt)
					atomic.AddUint32(&sim.hdr.QUICOpsRaw, 1)
				}
			}
		}

		cqt := sim.hdr.CQTail
		sim.hdr.CQE[cqt&fpgaRingMask] = fpgaKernelCQE{
			UserCookie: sqe.UserCookie,
			Res:        0,
			NumJobs:    sqe.NumJobs,
		}
		atomic.StoreUint32(&sim.hdr.CQTail, cqt+1)
	}
	atomic.StoreUint32(&sim.hdr.RingFlags, fpgaRingFlagNeedWakeup)
}

func TestV3RFC9001QUIC1RTTSingleAndBatchAndRing(t *testing.T) {
	t.Setenv(EnvPrismFPGAForce, "1")
	resetFPGATelemetryCounters()

	eng, sim := newMockV3Engine(t)
	fpgaGlobalMu.Lock()
	prev := fpgaGlobalEngine
	fpgaGlobalEngine = eng
	fpgaGlobalMu.Unlock()
	defer func() {
		fpgaGlobalMu.Lock()
		fpgaGlobalEngine = prev
		fpgaGlobalMu.Unlock()
		_ = eng.Close()
		resetFPGATelemetryCounters()
	}()

	// 1. RFC 9001 Appendix A.2 (AES-128-GCM Client Initial) exact wire test
	kA2 := mustHexV3(t, "1f369613dd76d5467730efcbe3b1a22d")
	ivA2 := mustHexV3(t, "fa044b2f42a3fd3b46fb255c")
	hpA2 := mustHexV3(t, "9f50449e04a0e810283a1e9933adedd2")
	hdrA2 := mustHexV3(t, "c300000001088394c8f03e5157080000449e00000002")
	ptA2 := mustHexV3(t,
		"060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868"+
			"04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578"+
			"616d706c652e636f6dff01000100000a00080006001d00170018001000070005"+
			"04616c706e000500050100000000003300260024001d00209370b2c9caa47fba"+
			"baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400"+
			"0d0010000e0403050306030203080408050806002d00020101001c0002400100"+
			"3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000"+
			"75300901100f088394c8f03e51570806048000ffff")
	if len(ptA2) < 1162 {
		ptA2 = append(ptA2, make([]byte, 1162-len(ptA2))...)
	}

	ctxA2, err := NewQUIC1RTTContext(FPGAAlgAES128GCM, kA2, hpA2, ivA2)
	if err != nil || !ctxA2.HasHardware() {
		t.Fatalf("NewQUIC1RTTContext(A2): hw=%v err=%v", ctxA2 != nil && ctxA2.HasHardware(), err)
	}
	defer ctxA2.Close()

	wireA2, err := ctxA2.ProtectPacket(nil, hdrA2, ptA2, 18, 2)
	if err != nil {
		t.Fatalf("ProtectPacket(A2): %v", err)
	}
	wantPrefixA2 := mustHexV3(t, "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11")
	if !bytes.Equal(wireA2[:len(wantPrefixA2)], wantPrefixA2) {
		t.Fatalf("RFC 9001 A.2 prefix mismatch:\ngot  %x\nwant %x", wireA2[:len(wantPrefixA2)], wantPrefixA2)
	}
	wantSuffixA2 := mustHexV3(t, "e221af44860018ab0856972e194cd934")
	if !bytes.Equal(wireA2[len(wireA2)-16:], wantSuffixA2) {
		t.Fatalf("RFC 9001 A.2 tag mismatch:\ngot  %x\nwant %x", wireA2[len(wireA2)-16:], wantSuffixA2)
	}

	gotHdrA2, gotPtA2, gotPNA2, err := ctxA2.UnprotectPacket(nil, wireA2, 18, 0)
	if err != nil || gotPNA2 != 2 || !bytes.Equal(gotHdrA2, hdrA2) || !bytes.Equal(gotPtA2, ptA2) {
		t.Fatalf("UnprotectPacket(A2) failed: pn=%d err=%v", gotPNA2, err)
	}

	// Tampered tag -> must reject with ErrAuthFailed and zero-scrub destination
	badWire := append([]byte(nil), wireA2...)
	badWire[len(badWire)-1] ^= 0x01
	dstScrub := bytes.Repeat([]byte{0xaa}, len(badWire))
	if _, _, _, tErr := ctxA2.UnprotectPacket(dstScrub[:0], badWire, 18, 0); tErr != ErrAuthFailed {
		t.Fatalf("expected ErrAuthFailed on tampered QUIC packet, got %v", tErr)
	}
	for i := 0; i < len(badWire)-16; i++ {
		if dstScrub[i] != 0 {
			t.Fatalf("RFC 9001 §5.5 scrub leaked byte 0x%02x at offset %d", dstScrub[i], i)
		}
	}

	// 2. RFC 9001 Appendix A.5 (ChaCha20-Poly1305 1-byte PING Short Header) via ProtectBatch/UnprotectBatch
	kA5 := mustHexV3(t, "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8")
	ivA5 := mustHexV3(t, "e0459b3474bdd0e44a41c144")
	hpA5 := mustHexV3(t, "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4")
	hdrA5 := mustHexV3(t, "4200bff4")
	ptA5 := mustHexV3(t, "01")
	wantWireA5 := mustHexV3(t, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb")

	ctxA5, err := NewQUIC1RTTContext(FPGAAlgChaCha20Poly1305, kA5, hpA5, ivA5)
	if err != nil || !ctxA5.HasHardware() {
		t.Fatalf("NewQUIC1RTTContext(A5): err=%v", err)
	}
	defer ctxA5.Close()

	// Pipelined multi-SQE burst (8 packets -> 1 RING_KICK + zero-syscall coalescing!)
	txBatch := make([]QUIC1RTTTxPacket, 8)
	for i := range txBatch {
		if i == 0 {
			txBatch[i] = QUIC1RTTTxPacket{
				UnprotectedHdr: hdrA5,
				Plaintext:      ptA5,
				PNOffset:       1,
				PacketNumber:   654360564,
			}
		} else {
			pay := bytes.Repeat([]byte{byte(0x30 + i)}, 900)
			h := []byte{0x41, 0x11, 0x22, 0x33, 0x44, 0x00, byte(i)}
			txBatch[i] = QUIC1RTTTxPacket{
				UnprotectedHdr: h,
				Plaintext:      pay,
				PNOffset:       5,
				PacketNumber:   uint64(0x10000 + i),
			}
		}
	}
	if err := ctxA5.ProtectBatch(txBatch); err != nil {
		t.Fatalf("ProtectBatch: %v", err)
	}
	if !bytes.Equal(txBatch[0].Dst, wantWireA5) {
		t.Fatalf("RFC 9001 A.5 wire mismatch:\ngot  %x\nwant %x", txBatch[0].Dst, wantWireA5)
	}

	rxBatch := make([]QUIC1RTTRxPacket, len(txBatch))
	for i := range txBatch {
		exp := uint64(0x10000)
		pnOff := 5
		if i == 0 {
			exp = 654360564
			pnOff = 1
		}
		rxBatch[i] = QUIC1RTTRxPacket{
			RawPacket:  txBatch[i].Dst,
			PNOffset:   pnOff,
			ExpectedPN: exp,
		}
	}
	if err := ctxA5.UnprotectBatch(rxBatch); err != nil {
		t.Fatalf("UnprotectBatch: %v", err)
	}
	for i := range rxBatch {
		if rxBatch[i].Err != nil ||
			rxBatch[i].PacketNumber != txBatch[i].PacketNumber ||
			!bytes.Equal(rxBatch[i].OutHdr, txBatch[i].UnprotectedHdr) ||
			!bytes.Equal(rxBatch[i].OutPayload, txBatch[i].Plaintext) {
			t.Fatalf("UnprotectBatch[%d] mismatch: err=%v pn=%d", i, rxBatch[i].Err, rxBatch[i].PacketNumber)
		}
	}

	// 3. Concurrent Zero-Wait Work-Conserving Coalescer race stress (16 goroutines)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			pay := bytes.Repeat([]byte{byte(gid)}, 384)
			hdr := []byte{0x41, 0xaa, 0xbb, 0xcc, 0xdd, 0x01, byte(gid)}
			pn := uint64(0x20100 + gid)
			w, pErr := ctxA5.ProtectPacket(nil, hdr, pay, 5, pn)
			if pErr != nil {
				t.Errorf("goroutine %d ProtectPacket: %v", gid, pErr)
				return
			}
			uh, up, rpn, uErr := ctxA5.UnprotectPacket(nil, w, 5, 0x20100)
			if uErr != nil || rpn != pn || !bytes.Equal(uh, hdr) || !bytes.Equal(up, pay) {
				t.Errorf("goroutine %d UnprotectPacket: err=%v rpn=%d", gid, uErr, rpn)
			}
		}(g)
	}
	wg.Wait()

	snap := SnapshotFPGATelemetry()
	if !snap.RingActive || snap.TempC != 44.5 || snap.VCCIntMV != 1000 ||
		snap.QUIC1RTTHWPkts == 0 || snap.RingZeroSyscallBatches == 0 || sim.vipSQEs.Load() == 0 {
		t.Fatalf("unexpected v3.0 telemetry snapshot: %+v (vipSQEs=%d)", snap, sim.vipSQEs.Load())
	}
}
