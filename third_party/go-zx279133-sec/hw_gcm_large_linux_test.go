//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"testing"
)

func TestGCMInvertAndTailTagExact(t *testing.T) {
	keySizes := []int{16, 24, 32}
	payloadSizes := []int{65265, 65280, 65500, 65535}
	aadSizes := []int{0, 13, 128}

	for _, ks := range keySizes {
		key := make([]byte, ks)
		for i := range key {
			key[i] = byte(i*17 + ks)
		}
		blk, err := aes.NewCipher(key)
		if err != nil {
			t.Fatalf("aes.NewCipher(%d): %v", ks, err)
		}
		swGCM, err := cipher.NewGCM(blk)
		if err != nil {
			t.Fatalf("cipher.NewGCM: %v", err)
		}

		var zero [16]byte
		blk.Encrypt(zero[:], zero[:])
		x := gcmFieldElement{
			low:  binary.BigEndian.Uint64(zero[:8]),
			high: binary.BigEndian.Uint64(zero[8:]),
		}
		hInv, ok := gcmInvert(x)
		if !ok {
			t.Fatalf("gcmInvert failed for key size %d", ks)
		}
		var helper gcmLargeHelper
		helper.blk = blk
		gcmBuildProductTable(x, &helper.productTable)
		gcmBuildProductTable(hInv, &helper.invProductTable)
		helper.hasHInv = true

		// Verify mul followed by mulInv is exact identity.
		probe := gcmFieldElement{low: 0x0123456789abcdef, high: 0xfedcba9876543210}
		got := probe
		helper.mul(&got)
		helper.mulInv(&got)
		if got != probe {
			t.Fatalf("mul/mulInv roundtrip mismatch: got %+v want %+v", got, probe)
		}

		nonce := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0}
		var j0, tagMask [16]byte
		copy(j0[:12], nonce)
		j0[15] = 1
		blk.Encrypt(tagMask[:], j0[:])

		for _, aLen := range aadSizes {
			aad := make([]byte, aLen)
			for i := range aad {
				aad[i] = byte(i*31 + 7)
			}
			dataRel := 0
			if aLen > 0 {
				dataRel = maxInlineAAD
			}
			n1 := (int(MaxDataLen) - gcmTagSize - aLen) &^ 15
			if lim := (65536 - gcmTagSize - dataRel) &^ 15; lim < n1 {
				n1 = lim
			}

			for _, pLen := range payloadSizes {
				pt := make([]byte, pLen)
				for i := range pt {
					pt[i] = byte((i*131 + pLen) & 0xff)
				}
				fullCT := swGCM.Seal(nil, nonce, pt, aad)
				prefixCT := swGCM.Seal(nil, nonce, pt[:n1], aad)
				t1 := prefixCT[n1:]

				var calcTag [16]byte
				helper.finishTailTag(t1, &tagMask, aLen, n1, fullCT[n1:pLen], pLen, &calcTag)
				if !bytes.Equal(calcTag[:], fullCT[pLen:]) {
					t.Fatalf("tag mismatch ks=%d aLen=%d pLen=%d n1=%d", ks, aLen, pLen, n1)
				}

				decTail := make([]byte, pLen-n1)
				helper.swCTRTail(nonce, uint32(2+n1/16), fullCT[n1:pLen], decTail)
				if !bytes.Equal(decTail, pt[n1:]) {
					t.Fatalf("tail CTR mismatch ks=%d aLen=%d pLen=%d", ks, aLen, pLen)
				}
			}
		}
	}
}

func TestHWGCMLargeHardwareRoundtrip(t *testing.T) {
	if _, err := DefaultDevice(); err != nil {
		t.Skipf("/dev/zx279133-sec unavailable: %v", err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(0xa5 ^ i)
	}
	aead, err := NewAESGCM(key)
	if err != nil {
		t.Fatalf("NewAESGCM: %v", err)
	}
	if closer, ok := aead.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	blk, _ := aes.NewCipher(key)
	sw, _ := cipher.NewGCM(blk)

	nonce := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	for _, aLen := range []int{0, 13, 128} {
		aad := make([]byte, aLen)
		for i := range aad {
			aad[i] = byte(i + 3)
		}
		for _, pLen := range []int{65265, 65280, 65500, 65535} {
			pt := make([]byte, pLen)
			for i := range pt {
				pt[i] = byte((i*29 + 11) & 0xff)
			}
			swCT := sw.Seal(nil, nonce, pt, aad)
			hwCT := aead.Seal(nil, nonce, pt, aad)
			if !bytes.Equal(hwCT, swCT) {
				t.Fatalf("HW Seal != SW Seal for aLen=%d pLen=%d", aLen, pLen)
			}
			gotPT, err := aead.Open(nil, nonce, swCT, aad)
			if err != nil {
				t.Fatalf("HW Open failed for aLen=%d pLen=%d: %v", aLen, pLen, err)
			}
			if !bytes.Equal(gotPT, pt) {
				t.Fatalf("HW Open plaintext mismatch for aLen=%d pLen=%d", aLen, pLen)
			}
			// Corrupt tag byte -> must reject.
			badTag := append([]byte(nil), swCT...)
			badTag[len(badTag)-1] ^= 0x01
			if _, err := aead.Open(nil, nonce, badTag, aad); err == nil {
				t.Fatalf("HW Open accepted corrupted tag for aLen=%d pLen=%d", aLen, pLen)
			}
			// Corrupt ciphertext byte in prefix -> must reject.
			badCT := append([]byte(nil), swCT...)
			badCT[100] ^= 0x80
			if _, err := aead.Open(nil, nonce, badCT, aad); err == nil {
				t.Fatalf("HW Open accepted corrupted prefix for aLen=%d pLen=%d", aLen, pLen)
			}
		}
	}
}
