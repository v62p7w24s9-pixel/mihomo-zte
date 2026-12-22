//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"sync"
)

// gcmFieldElement represents a 128-bit element of GF(2^128) in NIST SP 800-38D
// bit-reflected order (same representation as Go crypto/internal/fips140/aes/gcm).
type gcmFieldElement struct {
	low, high uint64
}

var gcmReductionTable8 = func() [256]uint16 {
	var t [256]uint16
	for i := 0; i < 256; i++ {
		var v uint16
		for b := 0; b < 8; b++ {
			if (i>>b)&1 != 0 {
				v ^= 0xe100 >> (7 - b)
			}
		}
		t[i] = v
	}
	return t
}()

type gcmLargeHelper struct {
	once         sync.Once
	ok           bool
	blk          cipher.Block
	ctrSessID    uint32
	productTable [256]gcmFieldElement
}

func reverseBits8(i int) int {
	i = ((i & 0x0f) << 4) | ((i & 0xf0) >> 4)
	i = ((i & 0x33) << 2) | ((i & 0xcc) >> 2)
	i = ((i & 0x55) << 1) | ((i & 0xaa) >> 1)
	return i
}

func gcmAdd(x, y *gcmFieldElement) gcmFieldElement {
	return gcmFieldElement{x.low ^ y.low, x.high ^ y.high}
}

func gcmDouble(x *gcmFieldElement) (double gcmFieldElement) {
	msbSet := x.high&1 == 1
	double.high = x.high >> 1
	double.high |= x.low << 63
	double.low = x.low >> 1
	if msbSet {
		double.low ^= 0xe100000000000000
	}
	return
}

func (h *gcmLargeHelper) init(dev *Device, key []byte) bool {
	h.once.Do(func() {
		var ctrAlg uint32
		switch len(key) {
		case 16:
			ctrAlg = AlgAES128CTR
		case 24:
			ctrAlg = AlgAES192CTR
		case 32:
			ctrAlg = AlgAES256CTR
		default:
			return
		}
		if dev == nil || (dev.info.AlgMask&(1<<ctrAlg)) == 0 {
			return
		}
		blk, err := aes.NewCipher(key)
		if err != nil {
			return
		}
		sid, err := dev.AllocSession(ctrAlg, key)
		if err != nil {
			return
		}
		var zero [16]byte
		blk.Encrypt(zero[:], zero[:])
		x := gcmFieldElement{
			binary.BigEndian.Uint64(zero[:8]),
			binary.BigEndian.Uint64(zero[8:]),
		}
		h.productTable[reverseBits8(1)] = x
		for i := 2; i < 256; i += 2 {
			h.productTable[reverseBits8(i)] = gcmDouble(&h.productTable[reverseBits8(i/2)])
			h.productTable[reverseBits8(i+1)] = gcmAdd(&h.productTable[reverseBits8(i)], &x)
		}
		h.blk = blk
		h.ctrSessID = sid
		h.ok = true
	})
	return h.ok
}

func (h *gcmLargeHelper) close(dev *Device) {
	if h != nil && h.ok && dev != nil {
		_ = dev.FreeSession(h.ctrSessID)
		h.ok = false
	}
}

func (h *gcmLargeHelper) mul(y *gcmFieldElement) {
	var z gcmFieldElement
	for i := 0; i < 2; i++ {
		word := y.high
		if i == 1 {
			word = y.low
		}
		for j := 0; j < 64; j += 8 {
			msw := z.high & 0xff
			z.high >>= 8
			z.high |= z.low << 56
			z.low >>= 8
			z.low ^= uint64(gcmReductionTable8[msw]) << 48
			t := &h.productTable[word&0xff]
			z.low ^= t.low
			z.high ^= t.high
			word >>= 8
		}
	}
	*y = z
}

func (h *gcmLargeHelper) updateBlocks(y *gcmFieldElement, blocks []byte) {
	for len(blocks) >= 16 {
		y.low ^= binary.BigEndian.Uint64(blocks[:8])
		y.high ^= binary.BigEndian.Uint64(blocks[8:16])
		h.mul(y)
		blocks = blocks[16:]
	}
}

func (h *gcmLargeHelper) update(y *gcmFieldElement, data []byte) {
	full := (len(data) >> 4) << 4
	h.updateBlocks(y, data[:full])
	if len(data) != full {
		var partial [16]byte
		copy(partial[:], data[full:])
		h.updateBlocks(y, partial[:])
	}
}

func (h *gcmLargeHelper) auth(out *[16]byte, ciphertext, additionalData []byte, tagMask *[16]byte) {
	var y gcmFieldElement
	h.update(&y, additionalData)
	h.update(&y, ciphertext)
	y.low ^= uint64(len(additionalData)) * 8
	y.high ^= uint64(len(ciphertext)) * 8
	h.mul(&y)
	binary.BigEndian.PutUint64(out[:8], y.low)
	binary.BigEndian.PutUint64(out[8:], y.high)
	for i := range out {
		out[i] ^= tagMask[i]
	}
}

// ctrCryptHW runs hardware AES-CTR in <= 32 KiB 16-byte-aligned chunks using
// a single borrowed arena slot so 65535B SS-2022 payloads stay hardware-offloaded.
func (h *gcmLargeHelper) ctrCryptHW(dev *Device, nonce, src, dst []byte) bool {
	slotOff, slotBuf, ok := dev.TryAcquireSlot()
	if !ok {
		return false
	}
	defer dev.ReleaseSlot(slotOff)

	const chunkCap = 32768
	var iv [16]byte
	copy(iv[:12], nonce)
	ctr := uint32(2)

	for off := 0; off < len(src); off += chunkCap {
		n := len(src) - off
		if n > chunkCap {
			n = chunkCap
		}
		hwLen := (n + 15) &^ 15
		copy(slotBuf[:n], src[off:off+n])
		if hwLen > n {
			clear(slotBuf[n:hwLen])
		}
		binary.BigEndian.PutUint32(iv[12:16], ctr)
		var op Op
		op.SessID = h.ctrSessID
		op.Dir = DirEncrypt // CTR encrypt == decrypt
		op.DataOff = slotOff
		op.PayloadLen = uint32(hwLen)
		op.IV = iv
		if err := dev.SubmitOne(&op); err != nil || op.Status != 0 {
			return false
		}
		copy(dst[off:off+n], slotBuf[:n])
		ctr += uint32(hwLen / 16)
	}
	return true
}

func (g *hwGCM) sealLargeHW(dst, nonce, plaintext, additionalData []byte) ([]byte, bool) {
	if !g.large.init(g.dev, g.rawKey) {
		return nil, false
	}
	pLen := len(plaintext)
	ret, out := sliceForAppend(dst, pLen+gcmTagSize)
	if !g.large.ctrCryptHW(g.dev, nonce, plaintext, out[:pLen]) {
		return nil, false
	}
	var j0, tagMask, tag [16]byte
	copy(j0[:12], nonce)
	j0[15] = 1
	g.large.blk.Encrypt(tagMask[:], j0[:])
	g.large.auth(&tag, out[:pLen], additionalData, &tagMask)
	copy(out[pLen:], tag[:])
	sdkStats.aesGCM.tx.recordHW(pLen)
	return ret, true
}

func (g *hwGCM) openLargeHW(dst, nonce, ciphertext, additionalData []byte) ([]byte, bool, error) {
	if !g.large.init(g.dev, g.rawKey) {
		return nil, false, nil
	}
	pLen := len(ciphertext) - gcmTagSize
	var j0, tagMask, expectedTag [16]byte
	copy(j0[:12], nonce)
	j0[15] = 1
	g.large.blk.Encrypt(tagMask[:], j0[:])
	g.large.auth(&expectedTag, ciphertext[:pLen], additionalData, &tagMask)
	if subtle.ConstantTimeCompare(expectedTag[:], ciphertext[pLen:]) != 1 {
		sdkStats.aesGCM.rx.recordHW(pLen)
		return nil, true, ErrAuthFailed
	}
	ret, out := sliceForAppend(dst, pLen)
	if !g.large.ctrCryptHW(g.dev, nonce, ciphertext[:pLen], out) {
		return nil, false, nil
	}
	sdkStats.aesGCM.rx.recordHW(pLen)
	return ret, true, nil
}
