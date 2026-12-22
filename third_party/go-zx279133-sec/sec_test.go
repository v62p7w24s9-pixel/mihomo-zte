// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAEADRoundtripAndVectors(t *testing.T) {
	key256 := []byte{
		0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
		0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
		0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
		0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
	}
	nonce := []byte{0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88}
	aad := []byte("tls13-record-")

	hwAEAD, err := NewAESGCM(key256)
	if err != nil {
		t.Fatalf("NewAESGCM failed: %v", err)
	}
	defer func() {
		if c, ok := hwAEAD.(io.Closer); ok {
			if err := c.Close(); err != nil {
				t.Errorf("Close failed: %v", err)
			}
		}
	}()

	blk, _ := aes.NewCipher(key256)
	refAEAD, _ := cipher.NewGCM(blk)

	for _, sz := range []int{0, 32, 255, 256, 1408, 16384} {
		pt := make([]byte, sz)
		for i := range pt {
			pt[i] = byte(i*31 + 7)
		}

		ct := hwAEAD.Seal(nil, nonce, pt, aad)
		refCT := refAEAD.Seal(nil, nonce, pt, aad)
		if !bytes.Equal(ct, refCT) {
			t.Fatalf("Seal mismatch at size=%d", sz)
		}

		dec, err := hwAEAD.Open(nil, nonce, ct, aad)
		if err != nil || !bytes.Equal(dec, pt) {
			t.Fatalf("Open mismatch at size=%d: err=%v", sz, err)
		}

		// Tamper authentication tag and verify pre-existing dst prefix is untouched.
		ct[len(ct)-1] ^= 0x80
		prefix := []byte("keep-prefix")
		dstBuf := make([]byte, len(prefix), len(prefix)+sz+32)
		copy(dstBuf, prefix)
		if _, err := hwAEAD.Open(dstBuf, nonce, ct, aad); err == nil {
			t.Fatalf("expected error on tampered tag at size=%d", sz)
		}
		if !bytes.Equal(dstBuf, prefix) {
			t.Fatalf("Open mutated dst prefix on auth failure at size=%d", sz)
		}
	}
}

func TestConcurrentGoroutines(t *testing.T) {
	key128 := []byte("0123456789abcdef")
	aead, err := NewAESGCM(key128)
	if err != nil {
		t.Fatalf("NewAESGCM: %v", err)
	}
	defer func() {
		if c, ok := aead.(io.Closer); ok {
			_ = c.Close()
		}
	}()

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			nonce := make([]byte, 12)
			nonce[0] = byte(id)
			pt := bytes.Repeat([]byte{byte(id + 1)}, 2048)
			for i := 0; i < 32; i++ {
				nonce[11] = byte(i)
				ct := aead.Seal(nil, nonce, pt, nonce[:5])
				got, err := aead.Open(nil, nonce, ct, nonce[:5])
				if err != nil || !bytes.Equal(got, pt) {
					t.Errorf("goroutine %d iter %d failed: %v", id, i, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestDeviceNilAndBoundsSafety(t *testing.T) {
	var d *Device
	if got := d.Info(); got != (Info{}) {
		t.Fatalf("expected zero Info on nil Device, got %+v", got)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("expected nil Close error on nil Device, got %v", err)
	}
	if off, buf, ok := d.TryAcquireSlot(); ok || off != 0 || buf != nil {
		t.Fatalf("expected TryAcquireSlot false on nil Device")
	}
	d.ReleaseSlot(0)
	d.ReleaseSlot(65536)

	if _, err := d.AllocSession(AlgAES256GCM, nil); err == nil {
		t.Fatalf("expected error for empty key")
	}
	if _, err := d.AllocSession(AlgAES256GCM, make([]byte, 32)); err != ErrUnavailable {
		t.Fatalf("expected ErrUnavailable on nil Device AllocSession, got %v", err)
	}
	if err := d.FreeSession(0); err != nil {
		t.Fatalf("expected nil FreeSession error on nil Device, got %v", err)
	}
	if _, err := d.SubmitBatch(nil); err != ErrInvalidArg {
		t.Fatalf("expected ErrInvalidArg for empty SubmitBatch, got %v", err)
	}
	if _, err := d.SubmitBatch(make([]Op, MaxBatch+1)); err != ErrInvalidArg {
		t.Fatalf("expected ErrInvalidArg for oversized SubmitBatch, got %v", err)
	}
	if _, err := d.SubmitBatch(make([]Op, 1)); err != ErrUnavailable {
		t.Fatalf("expected ErrUnavailable on nil Device SubmitBatch, got %v", err)
	}
}

func TestEnableKTLSValidation(t *testing.T) {
	if err := EnableKTLS(nil, KTLSTX, TLSVersion13, TLSCipherAESGCM256,
		make([]byte, 32), make([]byte, 12), make([]byte, 8)); err != ErrInvalidArg {
		t.Fatalf("expected ErrInvalidArg for nil conn, got %v", err)
	}
	var dummy net.TCPConn
	if err := EnableKTLS(&dummy, KTLSDir(99), TLSVersion13, TLSCipherAESGCM256,
		make([]byte, 32), make([]byte, 12), make([]byte, 8)); err != ErrInvalidArg {
		t.Fatalf("expected ErrInvalidArg for bad dir, got %v", err)
	}
	if err := EnableKTLS(&dummy, KTLSTX, 0x0301, TLSCipherAESGCM256,
		make([]byte, 32), make([]byte, 12), make([]byte, 8)); err != ErrInvalidArg {
		t.Fatalf("expected ErrInvalidArg for bad TLS version, got %v", err)
	}
	if err := EnableKTLS(&dummy, KTLSTX, TLSVersion13, TLSCipherAESGCM128,
		make([]byte, 32), make([]byte, 12), make([]byte, 8)); err != ErrInvalidArg {
		t.Fatalf("expected ErrInvalidArg for mismatched key length, got %v", err)
	}
	if err := EnableKTLS(&dummy, KTLSTX, TLSVersion13, TLSCipherAESGCM256,
		make([]byte, 32), make([]byte, 8), make([]byte, 8)); err != ErrInvalidArg {
		t.Fatalf("expected ErrInvalidArg for short IV, got %v", err)
	}
}

func TestAES192AndAdaptiveTuning(t *testing.T) {
	key192 := []byte("0123456789abcdef01234567")
	aead, err := NewAESGCM(key192)
	if err != nil {
		t.Fatalf("NewAESGCM(24B) failed: %v", err)
	}
	defer CloseAEAD(aead)

	nonce := make([]byte, 12)
	pt := bytes.Repeat([]byte("A"), 1024)
	ct := aead.Seal(nil, nonce, pt, []byte("aad"))
	got, err := aead.Open(nil, nonce, ct, []byte("aad"))
	if err != nil || !bytes.Equal(got, pt) {
		t.Fatalf("AES-192-GCM roundtrip failed: err=%v", err)
	}

	// MIHOMO_NO_HW_SEC=1 disables device access cleanly.
	t.Setenv(EnvNoHWSEC, "1")
	if !DisabledByEnv() {
		t.Fatalf("expected DisabledByEnv() == true")
	}
	if _, err := OpenDevice(DefaultArenaSize); err != ErrUnavailable {
		t.Fatalf("expected ErrUnavailable when %s=1, got %v", EnvNoHWSEC, err)
	}

	// 256 MiB router (F7005MV3) vs 512 MiB router (SR1010/SG350H) arena sizing.
	if kb := parseMemTotalKiB("MemTotal:       239616 kB\nMemFree: 120000 kB\n"); kb != 239616 {
		t.Fatalf("parseMemTotalKiB got %d", kb)
	} else if got := RecommendedArenaSize(kb); got != LowMemArenaSize {
		t.Fatalf("expected LowMemArenaSize (%d), got %d", LowMemArenaSize, got)
	}
	if got := RecommendedArenaSize(500 * 1024); got != DefaultArenaSize {
		t.Fatalf("expected DefaultArenaSize (%d), got %d", DefaultArenaSize, got)
	}

	// ZX279133S PD0 single-queue (QueueID==0) vs PD1..PD3 multi-queue threshold.
	if got := RecommendedMinHWBytes(0, 0); got != SingleQueueMinHWBytes {
		t.Fatalf("expected %dB for QueueID=0, got %d", SingleQueueMinHWBytes, got)
	}
	if got := RecommendedMinHWBytes(1, 0); got != DefaultMinHWBytes {
		t.Fatalf("expected %dB for QueueID=1, got %d", DefaultMinHWBytes, got)
	}
	if got := RecommendedMinHWBytes(0, 1024); got != 1024 {
		t.Fatalf("expected explicit threshold 1024, got %d", got)
	}

	// 5-second atomic GC cooldown on ENOSPC.
	var last atomic.Int64
	t0 := time.Unix(1000, 0)
	if !shouldTriggerGCRetry(&last, t0) {
		t.Fatalf("first GC retry should trigger")
	}
	if shouldTriggerGCRetry(&last, t0.Add(2*time.Second)) {
		t.Fatalf("GC retry inside 5s cooldown must be suppressed")
	}
	if !shouldTriggerGCRetry(&last, t0.Add(6*time.Second)) {
		t.Fatalf("GC retry after 5s cooldown should trigger")
	}
}

func TestAESCCMVectorAndRoundtrip(t *testing.T) {
	// NIST SP 800-38C / RFC 3610 compatible vector with 12-byte nonce (L=3) and 16-byte tag.
	key := mustHex(t, "404142434445464748494a4b4c4d4e4f")
	nonce := mustHex(t, "101112131415161718191a1b")
	aad := mustHex(t, "000102030405060708090a0b0c0d0e0f10111213")
	pt := mustHex(t, "202122232425262728292a2b2c2d2e2f3031323334353637")

	for _, tagSize := range []int{8, 16} {
		aead, err := NewAESCCM(key, tagSize)
		if err != nil {
			t.Fatalf("NewAESCCM(tag=%d) failed: %v", tagSize, err)
		}
		defer CloseAEAD(aead)

		if aead.NonceSize() != 12 || aead.Overhead() != tagSize {
			t.Fatalf("unexpected CCM sizes: nonce=%d overhead=%d", aead.NonceSize(), aead.Overhead())
		}

		ct := aead.Seal(nil, nonce, pt, aad)
		if len(ct) != len(pt)+tagSize {
			t.Fatalf("unexpected CCM ct len: %d", len(ct))
		}
		got, err := aead.Open(nil, nonce, ct, aad)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("CCM roundtrip failed (tag=%d): err=%v", tagSize, err)
		}

		// Tampered ciphertext must fail authentication.
		bad := append([]byte(nil), ct...)
		bad[len(bad)-1] ^= 0x01
		if _, err := aead.Open(nil, nonce, bad, aad); err != ErrAuthFailed {
			t.Fatalf("expected ErrAuthFailed on tampered CCM tag, got %v", err)
		}

		// Large multi-block payload with empty AAD.
		big := bytes.Repeat([]byte{0x5a, 0xa5, 0x33, 0xcc}, 512)
		bigCT := aead.Seal(nil, nonce, big, nil)
		bigGot, err := aead.Open(nil, nonce, bigCT, nil)
		if err != nil || !bytes.Equal(bigGot, big) {
			t.Fatalf("CCM large payload roundtrip failed: err=%v", err)
		}
	}
}

func TestAESCTRCBCECBHMACRoundtrip(t *testing.T) {
	// 1) 128-bit big-endian counter carry test.
	var ctr [16]byte
	for i := 8; i < 16; i++ {
		ctr[i] = 0xff
	}
	addCounterBE128(&ctr, 2)
	if ctr[7] != 1 || ctr[15] != 1 {
		t.Fatalf("addCounterBE128 carry failed: %x", ctr)
	}

	// 2) AES-128/192/256-CTR arbitrary chunking vs stdlib.
	iv := mustHex(t, "000102030405060708090a0b0c0d0e0f")
	plain := bytes.Repeat([]byte("zx279133-sec-ctr-test!"), 120)
	for _, klen := range []int{16, 24, 32} {
		key := bytes.Repeat([]byte{byte(klen)}, klen)
		s, err := NewAESCTR(key, iv)
		if err != nil {
			t.Fatalf("NewAESCTR(%d) failed: %v", klen, err)
		}
		defer CloseStream(s)

		blk, _ := aes.NewCipher(key)
		ref := cipher.NewCTR(blk, iv)
		want := make([]byte, len(plain))
		ref.XORKeyStream(want, plain)

		got := make([]byte, len(plain))
		// Feed uneven chunks (7, 13, 1024, remainder).
		cuts := []int{7, 13, 1024, len(plain) - 7 - 13 - 1024}
		off := 0
		for _, c := range cuts {
			s.XORKeyStream(got[off:off+c], plain[off:off+c])
			off += c
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("AES-%d-CTR mismatch", klen*8)
		}
	}

	// 3) AES-128/192/256-CBC with SetIV, in-place decrypt, and concurrent StatelessCBC.
	cbcPlain := bytes.Repeat([]byte("0123456789abcdef"), 128) // 2048 bytes
	for _, klen := range []int{16, 24, 32} {
		key := bytes.Repeat([]byte{byte(klen + 3)}, klen)
		enc, err := NewAESCBCEncrypter(key, iv)
		if err != nil {
			t.Fatalf("NewAESCBCEncrypter(%d): %v", klen, err)
		}
		dec, err := NewAESCBCDecrypter(key, iv)
		if err != nil {
			t.Fatalf("NewAESCBCDecrypter(%d): %v", klen, err)
		}
		defer CloseBlockMode(enc)
		defer CloseBlockMode(dec)

		ct := make([]byte, len(cbcPlain))
		enc.CryptBlocks(ct, cbcPlain)

		blk, _ := aes.NewCipher(key)
		wantCT := make([]byte, len(cbcPlain))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(wantCT, cbcPlain)
		if !bytes.Equal(ct, wantCT) {
			t.Fatalf("AES-%d-CBC encrypt mismatch", klen*8)
		}

		// In-place decrypt.
		inPlace := append([]byte(nil), ct...)
		dec.CryptBlocks(inPlace, inPlace)
		if !bytes.Equal(inPlace, cbcPlain) {
			t.Fatalf("AES-%d-CBC in-place decrypt mismatch", klen*8)
		}

		// SetIV reuse & StatelessCBC concurrent safety.
		iv2 := mustHex(t, "f0e1d2c3b4a5968778695a4b3c2d1e0f")
		enc.SetIV(iv2)
		dec.SetIV(iv2)
		ct2 := make([]byte, len(cbcPlain))
		enc.CryptBlocks(ct2, cbcPlain)
		pt2 := make([]byte, len(cbcPlain))
		dec.CryptBlocks(pt2, ct2)
		if !bytes.Equal(pt2, cbcPlain) {
			t.Fatalf("AES-%d-CBC SetIV roundtrip failed", klen*8)
		}

		sEnc, okEnc := enc.(StatelessCBC)
		sDec, okDec := dec.(StatelessCBC)
		if !okEnc || !okDec {
			t.Fatalf("expected CBCMode to implement StatelessCBC")
		}
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(id byte) {
				defer wg.Done()
				var piv [16]byte
				piv[0] = id
				cBuf := make([]byte, len(cbcPlain))
				pBuf := make([]byte, len(cbcPlain))
				sEnc.CryptWithIV(cBuf, cbcPlain, piv[:])
				sDec.CryptWithIV(pBuf, cBuf, piv[:])
				if !bytes.Equal(pBuf, cbcPlain) {
					t.Errorf("StatelessCBC mismatch for goroutine %d", id)
				}
			}(byte(g))
		}
		wg.Wait()
	}

	// 4) AES-128/192/256-ECB.
	for _, klen := range []int{16, 24, 32} {
		key := bytes.Repeat([]byte{byte(klen + 7)}, klen)
		ecb, err := NewAESECB(key)
		if err != nil {
			t.Fatalf("NewAESECB(%d): %v", klen, err)
		}
		ct := make([]byte, len(cbcPlain))
		pt := make([]byte, len(cbcPlain))
		ecb.EncryptBlocks(ct, cbcPlain)
		ecb.DecryptBlocks(pt, ct)
		_ = ecb.Close()
		if !bytes.Equal(pt, cbcPlain) {
			t.Fatalf("AES-%d-ECB roundtrip failed", klen*8)
		}
	}

	// 5) HMAC-SHA256 RFC 4231 Test Case 2 ("Jefe").
	h, err := NewHMACSHA256([]byte("Jefe"))
	if err != nil {
		t.Fatalf("NewHMACSHA256: %v", err)
	}
	defer CloseCloser(h)
	_, _ = h.Write([]byte("what do ya want for nothing?"))
	gotMAC := h.Sum(nil)
	ref := hmac.New(sha256.New, []byte("Jefe"))
	_, _ = ref.Write([]byte("what do ya want for nothing?"))
	if !bytes.Equal(gotMAC, ref.Sum(nil)) {
		t.Fatalf("HMAC-SHA256 mismatch: got %x", gotMAC)
	}
}

func TestAlgNamesAndTelemetryStats(t *testing.T) {
	if AlgName(AlgAES128GCM) != "aes-128-gcm" || AlgName(AlgAES192CTR) != "aes-192-ctr" || AlgName(AlgHMACSHA256) != "hmac-sha256" {
		t.Fatalf("unexpected AlgName output")
	}
	names := SupportedAlgNames(0x1ffffe)
	if len(names) != 20 {
		t.Fatalf("expected 20 algorithms in mask 0x1ffffe, got %d (%v)", len(names), names)
	}

	ResetTelemetry()
	RecordOpHW(AlgAES128GCM, false, 16384)
	RecordOpHW(AlgAES256GCM, true, 1331)
	RecordOpSWFallback(AlgAES128GCM, false, 128, FallbackShortPayload)
	RecordOpSWFallback(AlgAES128GCM, true, 2048, FallbackSlotBusy)
	RecordOpHW(AlgAES128CBC, false, 4096)
	RecordOpSWFallback(AlgAES256CTR, false, 300, FallbackClosed)

	snap := SnapshotTelemetry()
	if snap.AESGCM.TX.HWOps != 1 || snap.AESGCM.TX.HWBytes != 16384 || snap.AESGCM.TX.Buckets.GE16K != 1 {
		t.Fatalf("unexpected AESGCM TX HW stats: %+v", snap.AESGCM.TX)
	}
	if snap.AESGCM.TX.SWOps != 1 || snap.AESGCM.TX.SWFallbackShort != 1 || snap.AESGCM.TX.Buckets.LT512 != 1 {
		t.Fatalf("unexpected AESGCM TX SW stats: %+v", snap.AESGCM.TX)
	}
	if snap.AESGCM.RX.HWOps != 1 || snap.AESGCM.RX.HWBytes != 1331 || snap.AESGCM.RX.Buckets.B512To4K != 2 {
		t.Fatalf("unexpected AESGCM RX stats: %+v", snap.AESGCM.RX)
	}
	if snap.AESGCM.RX.SWFallbackSlotBusy != 1 {
		t.Fatalf("expected RX slot busy == 1, got %d", snap.AESGCM.RX.SWFallbackSlotBusy)
	}
	if snap.AESCBC.TX.HWOps != 1 || snap.AESCBC.TX.Buckets.B4KTo16K != 1 {
		t.Fatalf("unexpected AESCBC stats: %+v", snap.AESCBC)
	}
	if snap.AESCTR.TX.SWFallbackClosed != 1 {
		t.Fatalf("unexpected AESCTR stats: %+v", snap.AESCTR)
	}

	ResetTelemetry()
	snap2 := SnapshotTelemetry()
	if snap2.AESGCM.TX.HWOps != 0 || snap2.AESGCM.RX.HWOps != 0 || snap2.AESCBC.TX.HWOps != 0 {
		t.Fatalf("ResetTelemetry did not zero counters: %+v", snap2)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}
