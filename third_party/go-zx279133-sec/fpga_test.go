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
	"syscall"
	"testing"
)

// rtlSimFPGATransport simulates the exact Artix-7 XC7A100T M4 Mode B RTL
// register map (0x88B6) and multi-job AEAD batch frame processor (0x88B5).
type rtlSimFPGATransport struct {
	mu          sync.Mutex
	stagingKey  [8]uint32
	slots       [512]struct {
		valid bool
		alg   uint8
		key   [32]byte
	}
	rxDataCount uint32
	scratch     uint32
	failNextWin atomic.Int32
}

func newRTLSimFPGATransport() *rtlSimFPGATransport {
	return &rtlSimFPGATransport{}
}

func (*rtlSimFPGATransport) Iface() string   { return "fpga0" }
func (*rtlSimFPGATransport) SrcMAC() [6]byte { return [6]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02} }
func (*rtlSimFPGATransport) DstMAC() [6]byte { return defaultFPGADstMAC }
func (*rtlSimFPGATransport) Close() error    { return nil }

func (m *rtlSimFPGATransport) simulateHotReset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rxDataCount = 0
	m.scratch = 0
	for i := range m.slots {
		m.slots[i].valid = false
		clear(m.slots[i].key[:])
	}
}

func (m *rtlSimFPGATransport) CtrlRead(addr uint16) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch addr {
	case FPGARegMagicVer:
		return FPGAMagicVerM4, nil
	case FPGARegRxDataCount:
		return m.rxDataCount, nil
	case FPGARegScratch:
		return m.scratch, nil
	case FPGARegCryptoCap:
		return 0x00030007, nil // AES-128-GCM | AES-256-GCM | ChaCha20-Poly1305
	default:
		return 0, nil
	}
}

func (m *rtlSimFPGATransport) CtrlWrite(addr uint16, val uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if addr == FPGARegScratch {
		m.scratch = val
		return nil
	}
	if addr >= FPGARegKeyDataBase && addr < FPGARegKeyDataBase+32 && (addr&3) == 0 {
		m.stagingKey[(addr-FPGARegKeyDataBase)/4] = val
		return nil
	}
	if addr == FPGARegKeyMeta && (val&0x80000000) != 0 {
		slot := val & 0x1ff
		alg := uint8((val >> 9) & 0x7)
		valid := (val & (1 << 12)) != 0
		m.slots[slot].valid = valid
		m.slots[slot].alg = alg
		if valid {
			for i := 0; i < 8; i++ {
				binary.BigEndian.PutUint32(m.slots[slot].key[i*4:], m.stagingKey[i])
			}
		} else {
			clear(m.slots[slot].key[:])
		}
	}
	return nil
}

func (m *rtlSimFPGATransport) buildSlotAEADLocked(slot uint16, alg uint8) (cipher.AEAD, bool) {
	if slot >= 512 || !m.slots[slot].valid || m.slots[slot].alg != alg {
		return nil, false
	}
	switch alg {
	case FPGAAlgAES128GCM:
		blk, err := aes.NewCipher(m.slots[slot].key[:16])
		if err != nil {
			return nil, false
		}
		g, err := cipher.NewGCM(blk)
		return g, err == nil
	case FPGAAlgAES256GCM:
		blk, err := aes.NewCipher(m.slots[slot].key[:32])
		if err != nil {
			return nil, false
		}
		g, err := cipher.NewGCM(blk)
		return g, err == nil
	case FPGAAlgChaCha20Poly1305:
		c, err := NewSoftwareChaCha20Poly1305(m.slots[slot].key[:32])
		return c, err == nil
	default:
		return nil, false
	}
}

func (m *rtlSimFPGATransport) ExchangeBatchWindow(txFrames [][]byte, rxBufs [][]byte) ([]int, error) {
	if rem := m.failNextWin.Load(); rem > 0 {
		m.failNextWin.Add(-1)
		return nil, syscall.ETIMEDOUT
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	gotLens := make([]int, len(txFrames))
	for fIdx, tx := range txFrames {
		if len(tx) < FPGAMinFrameLen || len(tx) > FPGAMaxFrameLen {
			return nil, ErrInvalidArg
		}
		if binary.BigEndian.Uint16(tx[12:14]) != FPGAEtherTypeData ||
			binary.BigEndian.Uint16(tx[14:16]) != FPGAMagic {
			return nil, ErrInvalidArg
		}
		m.rxDataCount++
		rx := rxBufs[fIdx][:len(tx)]
		copy(rx, tx)
		copy(rx[0:6], tx[6:12])
		copy(rx[6:12], tx[0:6])
		rx[19] |= 0x80 // reply flag

		jobCount := int(tx[18])
		off := FPGABatchHeaderLen
		for j := 0; j < jobCount; j++ {
			keyID := binary.BigEndian.Uint16(tx[off+0 : off+2])
			op := tx[off+2]
			decrypt := (op & 0x80) != 0
			alg := op & 0x0f
			aadLen := int(binary.BigEndian.Uint16(tx[off+4 : off+6]))
			dataLen := int(binary.BigEndian.Uint16(tx[off+6 : off+8]))
			nonce := tx[off+8 : off+20]
			aad := tx[off+24 : off+24+aadLen]
			dataPos := off + 24 + aadLen
			tagPos := dataPos + dataLen

			aead, ok := m.buildSlotAEADLocked(keyID, alg)
			if !ok {
				rx[off+3] = 0x01 // RTL aead_engine ST_BAD -> done_auth_ok=0 -> job_status=0x01
				clear(rx[dataPos : tagPos+16])
			} else if !decrypt {
				sealed := aead.Seal(nil, nonce, tx[dataPos:dataPos+dataLen], aad)
				rx[off+3] = 0x00
				copy(rx[dataPos:dataPos+dataLen], sealed[:dataLen])
				copy(rx[tagPos:tagPos+16], sealed[dataLen:])
			} else {
				full := make([]byte, dataLen+16)
				copy(full, tx[dataPos:dataPos+dataLen])
				copy(full[dataLen:], tx[tagPos:tagPos+16])
				pt, err := aead.Open(nil, nonce, full, aad)
				if err != nil {
					rx[off+3] = 0x01 // auth failed -> RTL zero-fills payload+tag
					clear(rx[dataPos : tagPos+16])
				} else {
					rx[off+3] = 0x00
					copy(rx[dataPos:dataPos+dataLen], pt)
				}
			}
			off += fpgaJobWireSize(aadLen, dataLen)
		}
		gotLens[fIdx] = len(tx)
	}
	return gotLens, nil
}

// TestRFC8439ChaCha20Poly1305Vector verifies pure-stdlib swChaCha20Poly1305 against
// RFC 8439 Section 2.8.2 official AEAD test vector.
func TestRFC8439ChaCha20Poly1305Vector(t *testing.T) {
	key, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	wantCT, _ := hex.DecodeString(
		"d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
			"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
			"92p"[0:0] +
			"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
			"3ff4def08e4b7a9de576d26586cec64b6116" +
			"1ae10b594f09e26a7e902ecbd0600691")

	aead, err := NewSoftwareChaCha20Poly1305(key)
	if err != nil {
		t.Fatalf("NewSoftwareChaCha20Poly1305: %v", err)
	}
	got := aead.Seal(nil, nonce, pt, aad)
	if !bytes.Equal(got, wantCT) {
		t.Fatalf("RFC 8439 ciphertext mismatch:\ngot : %x\nwant: %x", got, wantCT)
	}
	dec, err := aead.Open(nil, nonce, got, aad)
	if err != nil || !bytes.Equal(dec, pt) {
		t.Fatalf("RFC 8439 open failed: err=%v", err)
	}
	got[len(got)-1] ^= 0x01
	if _, err := aead.Open(nil, nonce, got, aad); err == nil {
		t.Fatalf("tampered RFC 8439 tag must fail authentication")
	}
}

func TestFPGAModeBConcurrentBatchAndTamper(t *testing.T) {
	t.Setenv(EnvPrismFPGAOffload, "all")
	sim := newRTLSimFPGATransport()
	cleanup := SetFPGATransportForTest(sim)
	defer cleanup()

	if !FPGAAvailable() || !FPGAChaCha20Available() {
		t.Fatalf("expected simulated FPGA Mode B engine available")
	}

	k128 := bytes.Repeat([]byte{0x12}, 16)
	k256 := bytes.Repeat([]byte{0x34}, 32)
	kCha := bytes.Repeat([]byte{0x56}, 32)

	a128, hw1, err := NewFPGAAESGCM(k128, nil)
	if err != nil || !hw1 {
		t.Fatalf("NewFPGAAESGCM(128): hw=%v err=%v", hw1, err)
	}
	defer CloseAEAD(a128)

	a256, hw2, err := NewFPGAAESGCM(k256, nil)
	if err != nil || !hw2 {
		t.Fatalf("NewFPGAAESGCM(256): hw=%v err=%v", hw2, err)
	}
	defer CloseAEAD(a256)

	aCha, hw3, err := NewFPGAChaCha20Poly1305(kCha, nil)
	if err != nil || !hw3 {
		t.Fatalf("NewFPGAChaCha20Poly1305: hw=%v err=%v", hw3, err)
	}
	defer CloseAEAD(aCha)

	// 1. Concurrent 24-goroutine micro-batching across all 3 ciphers + in-place Seal/Open
	ciphers := []cipher.AEAD{a128, a256, aCha}
	var wg sync.WaitGroup
	for g := 0; g < 24; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c := ciphers[id%len(ciphers)]
			var nonce [12]byte
			binary.LittleEndian.PutUint32(nonce[:4], uint32(id))
			aad := []byte("tls13-aad-hdr")
			for iter := 0; iter < 12; iter++ {
				binary.LittleEndian.PutUint32(nonce[4:8], uint32(iter))
				pt := bytes.Repeat([]byte{byte(id + iter + 1)}, 512+(iter*17))
				buf := make([]byte, len(pt), len(pt)+16)
				copy(buf, pt)
				ct := c.Seal(buf[:0], nonce[:], buf, aad)
				// Tamper check on first iteration
				if iter == 0 {
					bad := append([]byte(nil), ct...)
					bad[len(bad)-1] ^= 0x80
					if _, tErr := c.Open(nil, nonce[:], bad, aad); tErr == nil {
						t.Errorf("tampered tag accepted on goroutine %d", id)
						return
					}
				}
				dec, oErr := c.Open(ct[:0], nonce[:], ct, aad)
				if oErr != nil || !bytes.Equal(dec, pt) {
					t.Errorf("roundtrip failed on goroutine %d iter %d: %v", id, iter, oErr)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	// 2. Oversize (>1840B) and short (<128B) transparent fallback
	var nonce [12]byte
	shortPT := []byte("short-header")
	ctShort := aCha.Seal(nil, nonce[:], shortPT, nil)
	if dec, err := aCha.Open(nil, nonce[:], ctShort, nil); err != nil || !bytes.Equal(dec, shortPT) {
		t.Fatalf("short payload fallback failed: %v", err)
	}
	jumboPT := bytes.Repeat([]byte{0xab}, 8192)
	ctJumbo := a256.Seal(nil, nonce[:], jumboPT, nil)
	if dec, err := a256.Open(nil, nonce[:], ctJumbo, nil); err != nil || !bytes.Equal(dec, jumboPT) {
		t.Fatalf("jumbo 8KiB payload fallback failed: %v", err)
	}

	// 3. Shadowsocks 16 KiB multi-chunk pipelined FPGA TX -> SSArenaReader RX
	ssPayload := make([]byte, 16384)
	for i := range ssPayload {
		ssPayload[i] = byte(i * 31)
	}
	var wire bytes.Buffer
	var txNonce, rxNonce [12]byte
	w := NewSSArenaWriter(aCha, 0x3FFF)
	nW, err := w.WriteChunks(txNonce[:], ssPayload, &wire, nil)
	if err != nil || nW != len(ssPayload) {
		t.Fatalf("SSArenaWriter.WriteChunks(FPGA): n=%d err=%v", nW, err)
	}
	r := NewSSArenaReader(aCha, 0xFFFF)
	gotSS := make([]byte, 0, len(ssPayload))
	tmp := make([]byte, 4096)
	for len(gotSS) < len(ssPayload) {
		nR, rErr := r.ReadInto(rxNonce[:], tmp, &wire, nil)
		if nR > 0 {
			gotSS = append(gotSS, tmp[:nR]...)
		}
		if rErr != nil {
			t.Fatalf("SSArenaReader.ReadInto(FPGA): %v", rErr)
		}
	}
	if !bytes.Equal(gotSS, ssPayload) {
		t.Fatalf("Shadowsocks 16KiB FPGA multi-chunk stream mismatch")
	}

	// 4. Hot-reset + single transient timeout lossless recovery & automatic shadow key reprogram
	sim.simulateHotReset()
	sim.failNextWin.Store(1)
	probePT := bytes.Repeat([]byte{0x7e}, 600)
	// First op hits transient timeout and completes losslessly in fallback while marking needReprobe.
	ct1 := aCha.Seal(nil, nonce[:], probePT, nil)
	if dec1, err := aCha.Open(nil, nonce[:], ct1, nil); err != nil || !bytes.Equal(dec1, probePT) {
		t.Fatalf("post-hot-reset lossless roundtrip failed: %v", err)
	}

	snap := SnapshotFPGATelemetry()
	if !snap.Available || snap.ActiveSlots != 3 {
		t.Fatalf("unexpected FPGA telemetry active slots: %+v", snap)
	}
	if snap.AESGCM.TX.HWOps == 0 || snap.ChaCha20Poly1305.TX.HWOps == 0 {
		t.Fatalf("expected non-zero HW ops for both AES-GCM and ChaCha20: %+v", snap)
	}
	if snap.KeyReprograms == 0 {
		t.Fatalf("expected automatic shadow key reprogram after hot reset: %+v", snap)
	}
}

func TestFPGAArena16KBMultiChunkAndSmallPacketCoalescing(t *testing.T) {
	arenaMem := make([]byte, 16*65536)
	keys := make(map[uint16]cipher.AEAD)

	kCha := make([]byte, 32)
	for i := range kCha {
		kCha[i] = byte(0x50 + i)
	}
	swCha, err := NewSoftwareChaCha20Poly1305(kCha)
	if err != nil {
		t.Fatal(err)
	}
	keys[0] = swCha

	dev := &fpgaArenaDevice{
		arena: arenaMem,
		info: fpgaKernelInfo{
			ArenaSize:      uint32(len(arenaMem)),
			SlotSize:       65536,
			NumSlots:       16,
			RingWindow:     8,
			MaxRecordBytes: 65535,
			MagicVer:       FPGAMagicVerM4,
			CryptoCap:      0x0004023f,
		},
	}
	dev.freeMask.Store(0xffff)
	var submitCalls atomic.Uint64
	var submitJobs atomic.Uint64
	dev.submitHook = func(descs []fpgaKernelJobDesc) error {
		submitCalls.Add(1)
		submitJobs.Add(uint64(len(descs)))
		for i := range descs {
			d := &descs[i]
			c := keys[d.KeyID]
			aad := arenaMem[d.AADOff : d.AADOff+uint32(d.AADLen)]
			in := arenaMem[d.InOff : d.InOff+uint32(d.DataLen)]
			if d.Decrypt == 0 {
				res := c.Seal(nil, d.Nonce[:], in, aad)
				copy(arenaMem[d.OutOff:d.OutOff+uint32(d.DataLen)], res[:d.DataLen])
				copy(d.Tag[:], res[d.DataLen:])
				d.Status = 0
			} else {
				full := make([]byte, int(d.DataLen)+16)
				copy(full, in)
				copy(full[d.DataLen:], d.Tag[:])
				pt, oErr := c.Open(nil, d.Nonce[:], full, aad)
				if oErr != nil {
					clear(arenaMem[d.OutOff : d.OutOff+uint32(d.DataLen)])
					d.Status = 1
				} else {
					copy(arenaMem[d.OutOff:d.OutOff+uint32(d.DataLen)], pt)
					d.Status = 0
				}
			}
		}
		return nil
	}

	eng := &FPGAEngine{
		arena:     dev,
		magicVer:  FPGAMagicVerM4,
		cryptoCap: 0x0004023f,
		stopCh:    make(chan struct{}),
	}
	aead := &fpgaAEAD{
		eng:      eng,
		slot:     0,
		alg:      FPGAAlgChaCha20Poly1305,
		minBytes: FPGADefaultMinBytes,
		fallback: swCha,
		soft:     swCha,
	}

	// 1. 48 KiB Shadowsocks stream (2 x 16,383B + 16,382B = 3 chunks in ONE ioctl!)
	plain48k := make([]byte, 49148)
	for i := range plain48k {
		plain48k[i] = byte((i*31 + 7) & 0xff)
	}
	var wireBuf bytes.Buffer
	var txNonce, rxNonce [12]byte
	w := NewSSArenaWriter(aead, 0x3fff)
	nw, err := w.WriteChunks(txNonce[:], plain48k, &wireBuf, nil)
	if err != nil || nw != len(plain48k) {
		t.Fatalf("WriteChunks 48K: nw=%d err=%v", nw, err)
	}
	if submitCalls.Load() != 1 || submitJobs.Load() != 3 {
		t.Fatalf("expected 1 TX ioctl with 3x16KB jobs, got calls=%d jobs=%d", submitCalls.Load(), submitJobs.Load())
	}

	r := NewSSArenaReader(aead, 0x3fff)
	got48k := make([]byte, len(plain48k))
	nr, err := r.ReadInto(rxNonce[:], got48k, bytes.NewReader(wireBuf.Bytes()), nil)
	if err != nil || nr != len(plain48k) || !bytes.Equal(got48k, plain48k) {
		t.Fatalf("ReadInto 48K mismatch: nr=%d err=%v", nr, err)
	}
	if submitCalls.Load() != 2 || submitJobs.Load() != 6 {
		t.Fatalf("expected 1 RX ioctl with 3x16KB jobs, got total calls=%d jobs=%d", submitCalls.Load(), submitJobs.Load())
	}

	// 2. 20 x 300B small-packet multiplexed stream -> decrypted in ONE single lookahead ioctl!
	wireBuf.Reset()
	wSmall := NewSSArenaWriter(aead, 300)
	smallSrc := plain48k[:6000]
	if _, err := wSmall.WriteChunks(txNonce[:], smallSrc, &wireBuf, nil); err != nil {
		t.Fatal(err)
	}
	callsBefore := submitCalls.Load()
	gotSmall := make([]byte, 6000)
	nr, err = r.ReadInto(rxNonce[:], gotSmall, bytes.NewReader(wireBuf.Bytes()), nil)
	if err != nil || nr != 6000 || !bytes.Equal(gotSmall, smallSrc) {
		t.Fatalf("ReadInto 20x300B mismatch: nr=%d err=%v", nr, err)
	}
	if submitCalls.Load()-callsBefore != 1 {
		t.Fatalf("expected 20x300B small packets to coalesce into 1 RX ioctl, got %d", submitCalls.Load()-callsBefore)
	}

	// 3. 24 concurrent goroutines hitting Seal/Open (16,384B TLS record + 256B small packets) under -race!
	var wg sync.WaitGroup
	for g := 0; g < 24; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sz := 256
			if id%3 == 0 {
				sz = 16384
			}
			var nn [12]byte
			nn[0] = byte(id)
			msg := plain48k[:sz]
			aad := []byte("tls13-aad-hdr")
			ct := aead.Seal(nil, nn[:], msg, aad)
			pt, oErr := aead.Open(nil, nn[:], ct, aad)
			if oErr != nil || !bytes.Equal(pt, msg) {
				t.Errorf("goroutine %d sz=%d failed: %v", id, sz, oErr)
			}
		}(g)
	}
	wg.Wait()
}

func TestFPGAArenaAsyncRing16AndZeroCopyDirectSlice(t *testing.T) {
	arenaMem := make([]byte, 16*65536)
	k256 := bytes.Repeat([]byte{0x42}, 32)
	sw256, err := NewSoftwareChaCha20Poly1305(k256)
	if err != nil {
		t.Fatal(err)
	}
	dev := &fpgaArenaDevice{
		arena: arenaMem,
		info: fpgaKernelInfo{
			ArenaSize: uint32(len(arenaMem)), SlotSize: 65536, NumSlots: 16,
			RingWindow: 16, MaxRecordBytes: 65535, MagicVer: FPGAMagicVerM4, CryptoCap: 0x000402ff,
		},
	}
	dev.freeMask.Store(0xffff)
	var mu sync.Mutex
	var nextCookie uint32
	var inFlight, maxInFlight int32
	pending := make(map[uint32][]fpgaKernelJobDesc)
	dev.submitAsyncHook = func(descs []fpgaKernelJobDesc) (uint32, error) {
		cp := append([]fpgaKernelJobDesc(nil), descs...)
		mu.Lock()
		nextCookie++
		c := nextCookie
		pending[c] = cp
		cur := atomic.AddInt32(&inFlight, 1)
		for {
			m := atomic.LoadInt32(&maxInFlight)
			if cur <= m || atomic.CompareAndSwapInt32(&maxInFlight, m, cur) {
				break
			}
		}
		mu.Unlock()
		return c, nil
	}
	dev.reapHook = func(cookie uint32, descs []fpgaKernelJobDesc) error {
		mu.Lock()
		cp, ok := pending[cookie]
		delete(pending, cookie)
		atomic.AddInt32(&inFlight, -1)
		mu.Unlock()
		if !ok {
			t.Fatalf("unknown async cookie %d", cookie)
		}
		for i := range cp {
			d := &cp[i]
			aad := arenaMem[d.AADOff : d.AADOff+uint32(d.AADLen)]
			in := arenaMem[d.InOff : d.InOff+uint32(d.DataLen)]
			if d.Decrypt == 0 {
				res := sw256.Seal(nil, d.Nonce[:], in, aad)
				copy(arenaMem[d.OutOff:d.OutOff+uint32(d.DataLen)], res[:d.DataLen])
				copy(descs[i].Tag[:], res[d.DataLen:])
			} else {
				full := append(append([]byte(nil), in...), d.Tag[:]...)
				pt, oerr := sw256.Open(nil, d.Nonce[:], full, aad)
				if oerr != nil {
					descs[i].Status = 1
				} else {
					copy(arenaMem[d.OutOff:d.OutOff+uint32(d.DataLen)], pt)
				}
			}
		}
		return nil
	}
	eng := &FPGAEngine{arena: dev, magicVer: FPGAMagicVerM4, cryptoCap: 0x000402ff, stopCh: make(chan struct{})}
	aead := &fpgaAEAD{eng: eng, soft: sw256, fallback: sw256, alg: FPGAAlgChaCha20Poly1305, slot: 0, minBytes: FPGADefaultMinBytes}
	plain := make([]byte, 6*0x3fff)
	for i := range plain {
		plain[i] = byte(i*131 + 17)
	}
	var txNonce, rxNonce [12]byte
	var wire bytes.Buffer
	w := NewSSArenaWriter(aead, 0x3fff)
	if nw, err := w.WriteChunks(txNonce[:], plain, &wire, nil); err != nil || nw != len(plain) {
		t.Fatalf("async WriteChunks: nw=%d err=%v", nw, err)
	}
	if atomic.LoadInt32(&maxInFlight) < 2 {
		t.Fatalf("expected TX double-slot async overlap (maxInFlight>=2), got %d", maxInFlight)
	}
	r := NewSSArenaReader(aead, 0x3fff)
	var got []byte
	for len(got) < len(plain) {
		sl, zc, rerr := r.ReadDirectSlice(rxNonce[:], &wire, nil)
		if rerr != nil || !zc {
			t.Fatalf("ReadDirectSlice: zc=%v err=%v", zc, rerr)
		}
		got = append(got, sl...)
	}
	r.Close()
	if !bytes.Equal(got, plain) || dev.FreeSlotCount() != 16 {
		t.Fatalf("mismatch or leaked slots: match=%v free=%d", bytes.Equal(got, plain), dev.FreeSlotCount())
	}
}

func TestFPGAHotReloadZeroTimeoutAndSealArenaBatch(t *testing.T) {
	t.Setenv(EnvPrismFPGAOffload, "all")
	sim := newRTLSimFPGATransport()
	cleanup := SetFPGATransportForTest(sim)
	defer cleanup()

	k256 := bytes.Repeat([]byte{0x9a}, 32)
	kCha := bytes.Repeat([]byte{0xbc}, 32)

	a256, hw1, err := NewFPGAAESGCM(k256, nil)
	if err != nil || !hw1 {
		t.Fatalf("NewFPGAAESGCM: hw=%v err=%v", hw1, err)
	}
	defer CloseAEAD(a256)

	aCha, hw2, err := NewFPGAChaCha20Poly1305(kCha, nil)
	if err != nil || !hw2 {
		t.Fatalf("NewFPGAChaCha20Poly1305: hw=%v err=%v", hw2, err)
	}
	defer CloseAEAD(aCha)

	ba, ok := aCha.(ArenaBatchAEAD)
	if !ok {
		t.Fatalf("expected fpgaAEAD to implement ArenaBatchAEAD")
	}

	// Pre-encrypt valid ciphertexts BEFORE hot bitstream reload.
	var n0, n1 [12]byte
	n1[0] = 1
	pt0 := bytes.Repeat([]byte{0x33}, 512)
	pt1 := bytes.Repeat([]byte{0x44}, 640)
	ct0Before := a256.Seal(nil, n0[:], pt0, []byte("aad0"))
	ct1Before := aCha.Seal(nil, n1[:], pt1, []byte("aad1"))

	// Simulate LuCI "reload_bitstream" with ZERO transport timeout (FPGA replies immediately with Status=0x01)
	// and non-zero rxDataCount (e.g. boot KAT ran right after bitstream reload).
	sim.simulateHotReset()
	sim.mu.Lock()
	sim.rxDataCount = 7
	sim.mu.Unlock()

	// 1. Concurrent Decrypt (Open) right after zero-timeout hot reload MUST recover keys & succeed without ErrAuthFailed!
	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if id%2 == 0 {
				got, oErr := a256.Open(nil, n0[:], ct0Before, []byte("aad0"))
				if oErr != nil || !bytes.Equal(got, pt0) {
					t.Errorf("post-reload concurrent Open(a256) #%d failed: %v", id, oErr)
				}
			} else {
				got, oErr := aCha.Open(nil, n1[:], ct1Before, []byte("aad1"))
				if oErr != nil || !bytes.Equal(got, pt1) {
					t.Errorf("post-reload concurrent Open(aCha) #%d failed: %v", id, oErr)
				}
			}
		}(g)
	}
	wg.Wait()

	// 2. Subsequent HW ops run directly in FPGA hardware again, while tampered ciphertext MUST still fail with ErrAuthFailed!
	badCT := append([]byte(nil), ct0Before...)
	badCT[len(badCT)-1] ^= 0xff
	if _, tErr := a256.Open(nil, n0[:], badCT, []byte("aad0")); tErr == nil {
		t.Fatalf("tampered ciphertext must fail authentication after hot-reload recovery")
	}

	// 3. Simulate a SECOND zero-timeout hot reload right before SealArenaBatch & OpenArenaBatch!
	sim.simulateHotReset()
	items := make([]AEADBatchItem, 4)
	var nonces [4][12]byte
	for i := range items {
		nonces[i][0] = byte(0x20 + i)
		items[i] = AEADBatchItem{
			Nonce:     nonces[i][:],
			Plaintext: bytes.Repeat([]byte{byte(0x60 + i)}, 400),
			AAD:       []byte("batch-aad"),
		}
	}
	if err := ba.SealArenaBatch(items); err != nil {
		t.Fatalf("SealArenaBatch across hot reload failed: %v", err)
	}
	// Verify every batch item produced a valid authentic tag (not zeroed!) and OpenArenaBatch succeeds even across another hot reload!
	sim.simulateHotReset()
	decItems := make([]AEADBatchItem, len(items))
	for i := range items {
		decItems[i] = AEADBatchItem{
			Nonce:      nonces[i][:],
			Ciphertext: items[i].Dst,
			AAD:        []byte("batch-aad"),
		}
	}
	if err := ba.OpenArenaBatch(decItems); err != nil {
		t.Fatalf("OpenArenaBatch across hot reload failed: %v", err)
	}
	for i := range decItems {
		if !bytes.Equal(decItems[i].Dst, items[i].Plaintext) {
			t.Fatalf("batch item %d plaintext mismatch after hot-reload recovery", i)
		}
	}
	if SnapshotFPGATelemetry().KeyReprograms < 3 {
		t.Fatalf("expected >=3 key reprograms, got %d", SnapshotFPGATelemetry().KeyReprograms)
	}
}
