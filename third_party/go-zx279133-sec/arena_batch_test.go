// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"math/rand"
	"testing"
	"unsafe"
)

// simulateKernelArenaBatch reproduces zx279133-ipsec.c:zx_sec_submit_batch() with
// ZX_SEC_BATCH_F_ARENA_OPS (8-byte descriptor alignment, non-overlapping in-place
// arena bounds, AES-GCM seal/open execution, and status writeback into arena_desc).
func simulateKernelArenaBatch(t *testing.T, ref cipher.AEAD, arena []byte, expectSessID uint32) (arenaBatchSubmitFn, *int, *int) {
	t.Helper()
	var ioctlCalls int
	var totalOps int
	const opSize = uint32(unsafe.Sizeof(Op{}))

	fn := func(slotOff uint32, slotBuf []byte, count int) error {
		ioctlCalls++
		totalOps += count
		if count <= 0 || count > MaxBatch {
			t.Fatalf("invalid batch count %d", count)
		}
		if (slotOff & 7) != 0 {
			t.Fatalf("unaligned descArenaOff 0x%x (must satisfy & 7 == 0)", slotOff)
		}
		arenaSize := uint32(len(arena))
		descEnd := slotOff + uint32(count)*opSize
		if descEnd > arenaSize {
			t.Fatalf("descriptor array [0x%x..0x%x) exceeds arena 0x%x", slotOff, descEnd, arenaSize)
		}

		ops := unsafe.Slice((*Op)(unsafe.Pointer(&arena[slotOff])), count)
		for i := 0; i < count; i++ {
			op := &ops[i]
			if op.SessID != expectSessID {
				t.Fatalf("op[%d] sessID=%d want=%d", i, op.SessID, expectSessID)
			}
			if op.TagLen != gcmTagSize || op.PayloadLen == 0 || op.PayloadLen > MaxDataLen {
				t.Fatalf("op[%d] invalid lengths tag=%d payload=%d", i, op.TagLen, op.PayloadLen)
			}
			if op.AADLen > maxInlineAAD || op.AADOff < descEnd || op.AADOff+uint32(op.AADLen) > arenaSize {
				t.Fatalf("op[%d] invalid AAD range off=0x%x len=%d", i, op.AADOff, op.AADLen)
			}
			ioSpan := op.PayloadLen + uint32(op.TagLen)
			if op.DataOff < descEnd || op.DataOff+ioSpan > arenaSize {
				t.Fatalf("op[%d] invalid Data range off=0x%x span=%d", i, op.DataOff, ioSpan)
			}
			// Ensure zero overlap with preceding ops in the same batch.
			for j := 0; j < i; j++ {
				prev := &ops[j]
				prevSpan := prev.PayloadLen + uint32(prev.TagLen)
				if !(op.DataOff+ioSpan <= prev.DataOff || prev.DataOff+prevSpan <= op.DataOff) {
					t.Fatalf("op[%d] data [0x%x..0x%x) overlaps op[%d] [0x%x..0x%x)",
						i, op.DataOff, op.DataOff+ioSpan, j, prev.DataOff, prev.DataOff+prevSpan)
				}
			}

			var aad []byte
			if op.AADLen > 0 {
				aad = arena[op.AADOff : op.AADOff+uint32(op.AADLen)]
			}
			nonce := op.IV[:12]
			if op.Dir == DirEncrypt {
				pt := make([]byte, op.PayloadLen)
				copy(pt, arena[op.DataOff:op.DataOff+op.PayloadLen])
				ct := ref.Seal(nil, nonce, pt, aad)
				copy(arena[op.DataOff:op.DataOff+ioSpan], ct)
				op.Status = 0
			} else if op.Dir == DirDecrypt {
				ct := make([]byte, ioSpan)
				copy(ct, arena[op.DataOff:op.DataOff+ioSpan])
				pt, err := ref.Open(nil, nonce, ct, aad)
				if err != nil {
					op.Status = -74 // -EBADMSG
				} else {
					copy(arena[op.DataOff:op.DataOff+op.PayloadLen], pt)
					op.Status = 0
				}
			} else {
				t.Fatalf("op[%d] unknown dir %d", i, op.Dir)
			}
		}
		return nil
	}
	return fn, &ioctlCalls, &totalOps
}

func TestArenaBatch1000RandomGSOBursts(t *testing.T) {
	ResetTelemetry()
	rng := rand.New(rand.NewSource(20261222))

	// Simulate LowMemArenaSize (512 KiB = 8 * 64 KiB slots) and borrow ONLY 1 slot (slot #3)
	// across all 1,000 GSO bursts to prove zero multi-slot starvation on 256 MiB routers.
	arena := make([]byte, LowMemArenaSize)
	const slotOff = uint32(3 * DefaultSlotSize)
	slotBuf := arena[slotOff : slotOff+DefaultSlotSize]

	for _, keyLen := range []int{16, 32} {
		key := make([]byte, keyLen)
		_, _ = rng.Read(key)
		blk, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		refGCM, err := cipher.NewGCM(blk)
		if err != nil {
			t.Fatal(err)
		}

		submitFn, ioctlCalls, totalOps := simulateKernelArenaBatch(t, refGCM, arena, 42)

		for burst := 0; burst < 500; burst++ {
			nPkts := 1 + rng.Intn(MaxBatch) // 1..64 packets per QUIC GSO burst
			sealItems := make([]AEADBatchItem, nPkts)
			wantCT := make([][]byte, nPkts)
			origPT := make([][]byte, nPkts)

			for i := 0; i < nPkts; i++ {
				nonce := make([]byte, 12)
				_, _ = rng.Read(nonce)
				aadLen := rng.Intn(65) // 0..64 B QUIC header
				if burst%50 == 0 && i == 0 {
					aadLen = 140 // exercise > maxInlineAAD software fallback interleaving
				}
				aad := make([]byte, aadLen)
				_, _ = rng.Read(aad)

				var pLen int
				switch {
				case burst%37 == 0 && i == nPkts/2:
					pLen = 0 // 0-byte GMAC edge case
				case burst%29 == 0:
					pLen = 1200 + rng.Intn(250) // full 64 * ~1350B multi-chunk reuse of single 64KiB slot
				default:
					pLen = 1 + rng.Intn(1420)
				}
				pt := make([]byte, pLen)
				_, _ = rng.Read(pt)
				origPT[i] = pt
				wantCT[i] = refGCM.Seal(nil, nonce, pt, aad)

				var dst []byte
				if i%2 == 0 {
					dst = make([]byte, pLen+16)
				}
				sealItems[i] = AEADBatchItem{
					Nonce:     nonce,
					AAD:       aad,
					Plaintext: pt,
					Dst:       dst,
				}
			}

			if err := executePackedArenaBatch(42, false, refGCM, slotOff, slotBuf, sealItems, submitFn, true); err != nil {
				t.Fatalf("keyLen=%d burst=%d SealArenaBatch failed: %v", keyLen, burst, err)
			}
			for i := 0; i < nPkts; i++ {
				if !bytes.Equal(sealItems[i].Dst, wantCT[i]) {
					t.Fatalf("keyLen=%d burst=%d pkt=%d ciphertext mismatch", keyLen, burst, i)
				}
			}

			openItems := make([]AEADBatchItem, nPkts)
			for i := 0; i < nPkts; i++ {
				openItems[i] = AEADBatchItem{
					Nonce:      sealItems[i].Nonce,
					AAD:        sealItems[i].AAD,
					Ciphertext: sealItems[i].Dst,
					Dst:        make([]byte, 0, len(origPT[i])),
				}
			}
			if err := executePackedArenaBatch(42, true, refGCM, slotOff, slotBuf, openItems, submitFn, true); err != nil {
				t.Fatalf("keyLen=%d burst=%d OpenArenaBatch failed: %v", keyLen, burst, err)
			}
			for i := 0; i < nPkts; i++ {
				if !bytes.Equal(openItems[i].Dst, origPT[i]) {
					t.Fatalf("keyLen=%d burst=%d pkt=%d decrypted plaintext mismatch", keyLen, burst, i)
				}
			}
		}

		if *ioctlCalls == 0 || *totalOps < *ioctlCalls*16 {
			t.Fatalf("expected high ArenaBatch coalescing ratio >= 16 ops/ioctl, got ops=%d ioctls=%d", *totalOps, *ioctlCalls)
		}
	}
}

func TestArenaBatchTamperedTagAndFallback(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 16)
	blk, _ := aes.NewCipher(key)
	refGCM, _ := cipher.NewGCM(blk)

	arena := make([]byte, DefaultSlotSize)
	submitFn, _, _ := simulateKernelArenaBatch(t, refGCM, arena, 7)

	items := make([]AEADBatchItem, 8)
	for i := range items {
		nonce := bytes.Repeat([]byte{byte(i + 1)}, 12)
		aad := []byte("quic-short-hdr")
		pt := bytes.Repeat([]byte{byte(0xa0 + i)}, 1200)
		ct := refGCM.Seal(nil, nonce, pt, aad)
		if i == 5 {
			ct[len(ct)-1] ^= 0x01 // corrupt GCM tag on packet #5
		}
		items[i] = AEADBatchItem{
			Nonce:      nonce,
			AAD:        aad,
			Ciphertext: ct,
		}
	}

	err := executePackedArenaBatch(7, true, refGCM, 0, arena, items, submitFn, false)
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on tampered packet, got %v", err)
	}

	// Also verify top-level SealArenaBatch / OpenArenaBatch software fallback on plain cipher.AEAD.
	swItems := []AEADBatchItem{
		{Nonce: bytes.Repeat([]byte{1}, 12), AAD: []byte("h1"), Plaintext: []byte("hello-1")},
		{Nonce: bytes.Repeat([]byte{2}, 12), AAD: []byte("h2"), Plaintext: []byte("hello-2")},
	}
	if err := SealArenaBatch(refGCM, swItems); err != nil {
		t.Fatalf("SealArenaBatch software fallback: %v", err)
	}
	openSW := []AEADBatchItem{
		{Nonce: swItems[0].Nonce, AAD: swItems[0].AAD, Ciphertext: swItems[0].Dst},
		{Nonce: swItems[1].Nonce, AAD: swItems[1].AAD, Ciphertext: swItems[1].Dst},
	}
	if err := OpenArenaBatch(refGCM, openSW); err != nil {
		t.Fatalf("OpenArenaBatch software fallback: %v", err)
	}
	if string(openSW[0].Dst) != "hello-1" || string(openSW[1].Dst) != "hello-2" {
		t.Fatalf("unexpected software fallback plaintexts: %q %q", openSW[0].Dst, openSW[1].Dst)
	}
}
