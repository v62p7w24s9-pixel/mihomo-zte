// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"unsafe"
)

func mockHWSubmit(sw cipher.AEAD, slotOff uint32, slotBuf []byte, count int, calls *int, maxOps *int) error {
	*calls++
	if count > *maxOps {
		*maxOps = count
	}
	ops := unsafe.Slice((*Op)(unsafe.Pointer(&slotBuf[0])), count)
	for i := 0; i < count; i++ {
		op := &ops[i]
		rel := op.DataOff - slotOff
		pLen := op.PayloadLen
		if op.Dir == DirEncrypt {
			plain := make([]byte, pLen)
			copy(plain, slotBuf[rel:rel+pLen])
			sw.Seal(slotBuf[rel:rel], op.IV[:12], plain, nil)
			op.Status = 0
		} else {
			ct := make([]byte, pLen+gcmTagSize)
			copy(ct, slotBuf[rel:rel+pLen+gcmTagSize])
			if _, err := sw.Open(slotBuf[rel:rel], op.IV[:12], ct, nil); err != nil {
				op.Status = 1
			} else {
				op.Status = 0
			}
		}
	}
	return nil
}

func encodeStandardSS(t *testing.T, aead cipher.AEAD, payload []byte, maxChunk int) []byte {
	t.Helper()
	var nonce [12]byte
	var out bytes.Buffer
	for len(payload) > 0 {
		n := len(payload)
		if n > maxChunk {
			n = maxChunk
		}
		var lenPlain [2]byte
		binary.BigEndian.PutUint16(lenPlain[:], uint16(n))
		out.Write(aead.Seal(nil, nonce[:], lenPlain[:], nil))
		SSIncreaseNonce(nonce[:])
		out.Write(aead.Seal(nil, nonce[:], payload[:n], nil))
		SSIncreaseNonce(nonce[:])
		payload = payload[n:]
	}
	return out.Bytes()
}

func TestSSWriteSlotBatch_ExactWireInteropAndBatching(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	sw, err := cipher.NewGCM(blk)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		size     int
		maxChunk int
		wantOps  int
	}{
		{"small_64B", 64, 0x3FFF, 2},
		{"one_16K_chunk", 0x3FFF, 0x3FFF, 2},
		{"two_chunks_32K", 32768, 0x3FFF, 6},      // 16383 + 16383 + 2 -> 3 chunks = 6 ops in 1 ioctl!
		{"three_chunks_49K", 3 * 0x3FFF, 0x3FFF, 6}, // exact 3 chunks in 1 ioctl!
		{"ss2022_32K", 32734, 32734, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plain := make([]byte, tc.size)
			_, _ = rand.Read(plain)
			wantWire := encodeStandardSS(t, sw, plain, tc.maxChunk)

			slotBuf := make([]byte, DefaultSlotSize)
			const slotOff = uint32(65536)
			var nonce [12]byte
			var frames [ssMaxTxBatchChunks][]byte
			calls, maxOps := 0, 0
			var gotWire bytes.Buffer

			rem := plain
			for len(rem) > 0 {
				consumed, nFrames, err := ssWriteSlotBatch(
					1, nonce[:], tc.maxChunk, rem, slotOff, slotBuf,
					func(off uint32, buf []byte, cnt int) error {
						return mockHWSubmit(sw, off, buf, cnt, &calls, &maxOps)
					},
					false, &frames,
				)
				if err != nil {
					t.Fatalf("ssWriteSlotBatch: %v", err)
				}
				for i := 0; i < nFrames; i++ {
					gotWire.Write(frames[i])
				}
				rem = rem[consumed:]
			}
			if !bytes.Equal(gotWire.Bytes(), wantWire) {
				t.Fatalf("wire mismatch: got %d B, want %d B", gotWire.Len(), len(wantWire))
			}
			if calls != 1 || maxOps != tc.wantOps {
				t.Fatalf("calls=%d maxOps=%d, want calls=1 maxOps=%d", calls, maxOps, tc.wantOps)
			}
		})
	}
}

func TestSSDecodeSlotFrames_PipelinedBatch2AndFragmented(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	blk, _ := aes.NewCipher(key)
	sw, _ := cipher.NewGCM(blk)

	plain := make([]byte, 5*0x3FFF+777)
	_, _ = rand.Read(plain)
	wire := encodeStandardSS(t, sw, plain, 0x3FFF)

	for _, tc := range []struct {
		name      string
		readStep  int
		dstSize   int
		wantPipe2 bool
	}{
		{"bulk_64K_pipelined", 49269, 65536, true},
		{"bulk_32K_pipelined", 32852, 32768, true},
		{"tiny_fragment_17B", 17, 32768, false},
		{"small_dst_4K", 32852, 4096, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewSSArenaReader(sw, 0x3FFF)
			slotBuf := make([]byte, DefaultSlotSize)
			const slotOff = uint32(131072)
			var nonce [12]byte
			calls, maxOps := 0, 0
			srcPos := 0
			dst := make([]byte, tc.dstSize)
			var out bytes.Buffer

			for out.Len() < len(plain) {
				if len(r.plainStash) > 0 {
					n, err := r.ReadInto(nonce[:], dst, nil, nil)
					if err != nil {
						t.Fatal(err)
					}
					out.Write(dst[:n])
					continue
				}
				total := copy(slotBuf[ssRxDataBase:], r.rxStash)
				r.rxStash = r.rxStash[:0]
				if srcPos < len(wire) {
					take := tc.readStep
					if take > len(wire)-srcPos {
						take = len(wire) - srcPos
					}
					if total+take > len(slotBuf)-ssRxDataBase {
						take = len(slotBuf) - ssRxDataBase - total
					}
					total += copy(slotBuf[ssRxDataBase+total:], wire[srcPos:srcPos+take])
					srcPos += take
				}
				n, err := r.decodeSlotFrames(
					1, sw, nonce[:], dst, slotOff, slotBuf, total,
					func(off uint32, buf []byte, cnt int) error {
						return mockHWSubmit(sw, off, buf, cnt, &calls, &maxOps)
					},
					false,
					nil,
				)
				if err != nil {
					t.Fatalf("decodeSlotFrames: %v", err)
				}
				out.Write(dst[:n])
			}
			if !bytes.Equal(out.Bytes(), plain) {
				t.Fatalf("decrypted mismatch: got %d B, want %d B", out.Len(), len(plain))
			}
			if tc.wantPipe2 && maxOps < 2 {
				t.Fatalf("expected pipelined SUBMIT_BATCH(2), got maxOps=%d", maxOps)
			}
		})
	}
}

func TestSSDecodeSlotFrames_AuthFailureRejected(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	blk, _ := aes.NewCipher(key)
	sw, _ := cipher.NewGCM(blk)

	plain := make([]byte, 20000)
	_, _ = rand.Read(plain)
	wire := encodeStandardSS(t, sw, plain, 0x3FFF)

	// Corrupt 2nd frame's length tag (pipelined op[1] in SUBMIT_BATCH(2)).
	corrupt := append([]byte(nil), wire...)
	corrupt[ssHdrLen+0x3FFF+gcmTagSize+10] ^= 0xFF

	r := NewSSArenaReader(sw, 0x3FFF)
	slotBuf := make([]byte, DefaultSlotSize)
	const slotOff = uint32(65536)
	var nonce [12]byte
	total := copy(slotBuf[ssRxDataBase:], corrupt)
	calls, maxOps := 0, 0
	_, err := r.decodeSlotFrames(
		1, sw, nonce[:], make([]byte, 32768), slotOff, slotBuf, total,
		func(off uint32, buf []byte, cnt int) error {
			return mockHWSubmit(sw, off, buf, cnt, &calls, &maxOps)
		},
		false,
		nil,
	)
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on corrupted pipelined hdr, got %v", err)
	}
}

func TestSSSoftwareFallbackRoundTrip(t *testing.T) {
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	blk, _ := aes.NewCipher(key)
	sw, _ := cipher.NewGCM(blk)

	plain := make([]byte, 40000)
	_, _ = rand.Read(plain)

	var wire bytes.Buffer
	var txNonce, rxNonce [12]byte
	w := NewSSArenaWriter(sw, 0x3FFF)
	n, err := w.WriteChunks(txNonce[:], plain, &wire, nil)
	if err != nil || n != len(plain) {
		t.Fatalf("WriteChunks: n=%d err=%v", n, err)
	}

	r := NewSSArenaReader(sw, 0x3FFF)
	var got bytes.Buffer
	buf := make([]byte, 7000)
	for {
		m, err := r.ReadInto(rxNonce[:], buf, &wire, nil)
		if m > 0 {
			got.Write(buf[:m])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("ReadInto: %v", err)
		}
	}
	if !bytes.Equal(got.Bytes(), plain) {
		t.Fatalf("roundtrip mismatch")
	}
}
