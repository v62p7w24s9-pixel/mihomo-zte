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
	once            sync.Once
	ok              bool
	hasHInv         bool
	blk             cipher.Block
	ctrSessID       uint32
	productTable    [256]gcmFieldElement
	invProductTable [256]gcmFieldElement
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

func gcmMulElem(a, b gcmFieldElement) gcmFieldElement {
	var z gcmFieldElement
	v := b
	for i := 0; i < 64; i++ {
		if (a.low>>(63-uint(i)))&1 != 0 {
			z = gcmAdd(&z, &v)
		}
		v = gcmDouble(&v)
	}
	for i := 0; i < 64; i++ {
		if (a.high>>(63-uint(i)))&1 != 0 {
			z = gcmAdd(&z, &v)
		}
		v = gcmDouble(&v)
	}
	return z
}

// gcmInvert computes H^(-1) = H^(2^128 - 2) in GF(2^128) (bit-reflected NIST order)
// and self-verifies H * H^(-1) == 1 ({1<<63, 0}).
func gcmInvert(h gcmFieldElement) (gcmFieldElement, bool) {
	if h.low == 0 && h.high == 0 {
		return gcmFieldElement{}, false
	}
	sq := gcmMulElem(h, h)
	res := sq
	for k := 2; k <= 127; k++ {
		sq = gcmMulElem(sq, sq)
		res = gcmMulElem(res, sq)
	}
	chk := gcmMulElem(h, res)
	if chk.low != (uint64(1)<<63) || chk.high != 0 {
		return gcmFieldElement{}, false
	}
	return res, true
}

func gcmBuildProductTable(x gcmFieldElement, tbl *[256]gcmFieldElement) {
	tbl[reverseBits8(1)] = x
	for i := 2; i < 256; i += 2 {
		tbl[reverseBits8(i)] = gcmDouble(&tbl[reverseBits8(i/2)])
		tbl[reverseBits8(i+1)] = gcmAdd(&tbl[reverseBits8(i)], &x)
	}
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
		gcmBuildProductTable(x, &h.productTable)
		if hInv, ok := gcmInvert(x); ok {
			gcmBuildProductTable(hInv, &h.invProductTable)
			h.hasHInv = true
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

func (h *gcmLargeHelper) mulTable(y *gcmFieldElement, tbl *[256]gcmFieldElement) {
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
			t := &tbl[word&0xff]
			z.low ^= t.low
			z.high ^= t.high
			word >>= 8
		}
	}
	*y = z
}

func (h *gcmLargeHelper) mul(y *gcmFieldElement) {
	h.mulTable(y, &h.productTable)
}

func (h *gcmLargeHelper) mulInv(y *gcmFieldElement) {
	h.mulTable(y, &h.invProductTable)
}

func (h *gcmLargeHelper) swCTRTail(nonce []byte, startCtr uint32, src, dst []byte) {
	var iv, ks [16]byte
	copy(iv[:12], nonce)
	ctr := startCtr
	for off := 0; off < len(src); off += 16 {
		binary.BigEndian.PutUint32(iv[12:16], ctr)
		h.blk.Encrypt(ks[:], iv[:])
		end := off + 16
		if end > len(src) {
			end = len(src)
		}
		for i := off; i < end; i++ {
			dst[i] = src[i] ^ ks[i-off]
		}
		ctr++
	}
}

func (h *gcmLargeHelper) finishTailTag(
	t1 []byte,
	tagMask *[16]byte,
	aLen int,
	n1 int,
	c2 []byte,
	totalCTLen int,
	out *[16]byte,
) {
	// T1 = (Y1 ^ L1) * H ^ E_K(J0)  ==>  Y1 = (T1 ^ E_K(J0)) * H^(-1) ^ L1.
	y := gcmFieldElement{
		low:  binary.BigEndian.Uint64(t1[:8]) ^ binary.BigEndian.Uint64(tagMask[:8]),
		high: binary.BigEndian.Uint64(t1[8:16]) ^ binary.BigEndian.Uint64(tagMask[8:16]),
	}
	h.mulInv(&y)
	y.low ^= uint64(aLen) * 8
	y.high ^= uint64(n1) * 8

	full := len(c2) &^ 15
	if full > 0 {
		h.updateBlocks(&y, c2[:full])
	}
	if rem := len(c2) - full; rem > 0 {
		var partial [16]byte
		copy(partial[:rem], c2[full:])
		h.updateBlocks(&y, partial[:])
	}
	y.low ^= uint64(aLen) * 8
	y.high ^= uint64(totalCTLen) * 8
	h.mul(&y)

	binary.BigEndian.PutUint64(out[:8], y.low)
	binary.BigEndian.PutUint64(out[8:], y.high)
	for i := range out {
		out[i] ^= tagMask[i]
	}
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

func (g *hwGCM) hwLargePrefixCap(aLen int) (dataRel uint32, n1 int, ok bool) {
	if g.dev == nil || !g.large.hasHInv || aLen > maxInlineAAD {
		return 0, 0, false
	}
	if aLen > 0 {
		dataRel = maxInlineAAD
	}
	maxByHW := int(MaxDataLen) - gcmTagSize - aLen
	maxBySlot := int(g.dev.info.SlotSize) - gcmTagSize - int(dataRel)
	lim := maxByHW
	if maxBySlot < lim {
		lim = maxBySlot
	}
	n1 = lim &^ 15
	if n1 < 16 {
		return 0, 0, false
	}
	return dataRel, n1, true
}

func (g *hwGCM) sealLargeHW(dst, nonce, plaintext, additionalData []byte) ([]byte, bool) {
	if !g.large.init(g.dev, g.rawKey) {
		return nil, false
	}
	pLen := len(plaintext)
	aLen := len(additionalData)

	// Fast path: 1 hardware AES-GCM Encrypt on 16B-aligned prefix (up to 65264B)
	// + GF(2^128) H^(-1) continuation on only the <= 4 KiB tail (<= 271B for SS-2022).
	if dataRel, n1, ok := g.hwLargePrefixCap(aLen); ok && pLen > n1 && pLen-n1 <= 4096 {
		if slotOff, slotBuf, got := g.dev.TryAcquireSlot(); got {
			if aLen > 0 {
				copy(slotBuf[:aLen], additionalData)
			}
			copy(slotBuf[dataRel:dataRel+uint32(n1)], plaintext[:n1])
			var op Op
			op.SessID = g.sessID
			op.Dir = DirEncrypt
			op.TagLen = gcmTagSize
			op.AADLen = uint16(aLen)
			if aLen > 0 {
				op.AADOff = slotOff
			}
			op.DataOff = slotOff + dataRel
			op.PayloadLen = uint32(n1)
			copy(op.IV[:12], nonce)
			if err := g.dev.SubmitOne(&op); err == nil && op.Status == 0 {
				ret, out := sliceForAppend(dst, pLen+gcmTagSize)
				copy(out[:n1], slotBuf[dataRel:dataRel+uint32(n1)])
				var t1 [16]byte
				copy(t1[:], slotBuf[dataRel+uint32(n1):dataRel+uint32(n1)+gcmTagSize])
				g.dev.ReleaseSlot(slotOff)

				g.large.swCTRTail(nonce, uint32(2+n1/16), plaintext[n1:], out[n1:pLen])
				var j0, tagMask, tag [16]byte
				copy(j0[:12], nonce)
				j0[15] = 1
				g.large.blk.Encrypt(tagMask[:], j0[:])
				g.large.finishTailTag(t1[:], &tagMask, aLen, n1, out[n1:pLen], pLen, &tag)
				copy(out[pLen:], tag[:])
				sdkStats.aesGCM.tx.recordHW(pLen)
				return ret, true
			}
			g.dev.ReleaseSlot(slotOff)
		}
	}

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
	aLen := len(additionalData)

	// Fast path: 2-pass hardware CTR + hardware GCM-Encrypt (SEP_DST across 2 slots)
	// offloads 99.6% of GHASH to BTTL SEC, leaving <= 17 blocks in software for SS-2022.
	if dataRel, n1, ok := g.hwLargePrefixCap(aLen); ok && pLen > n1 && pLen-n1 <= 4096 {
		slotAOff, slotABuf, gotA := g.dev.TryAcquireSlot()
		if gotA {
			slotBOff, slotBBuf, gotB := g.dev.TryAcquireSlot()
			if gotB {
				copy(slotABuf[dataRel:dataRel+uint32(n1)], ciphertext[:n1])
				var opCTR Op
				opCTR.SessID = g.large.ctrSessID
				opCTR.Dir = DirEncrypt
				opCTR.Flags = OpFlagSepDst
				opCTR.DataOff = slotAOff + dataRel
				opCTR.DstOff = slotBOff + dataRel
				opCTR.PayloadLen = uint32(n1)
				copy(opCTR.IV[:12], nonce)
				binary.BigEndian.PutUint32(opCTR.IV[12:16], 2)

				err1 := g.dev.SubmitOne(&opCTR)
				var err2 error
				var opGCM Op
				if err1 == nil && opCTR.Status == 0 {
					if aLen > 0 {
						copy(slotBBuf[:aLen], additionalData)
						opGCM.AADOff = slotBOff
					}
					opGCM.SessID = g.sessID
					opGCM.Dir = DirEncrypt
					opGCM.Flags = OpFlagSepDst
					opGCM.TagLen = gcmTagSize
					opGCM.AADLen = uint16(aLen)
					opGCM.DataOff = slotBOff + dataRel
					opGCM.DstOff = slotAOff + dataRel
					opGCM.PayloadLen = uint32(n1)
					copy(opGCM.IV[:12], nonce)
					err2 = g.dev.SubmitOne(&opGCM)
				}

				if err1 == nil && opCTR.Status == 0 && err2 == nil && opGCM.Status == 0 {
					var t1, j0, tagMask, expectedTag [16]byte
					copy(t1[:], slotABuf[dataRel+uint32(n1):dataRel+uint32(n1)+gcmTagSize])
					g.dev.ReleaseSlot(slotAOff)

					copy(j0[:12], nonce)
					j0[15] = 1
					g.large.blk.Encrypt(tagMask[:], j0[:])
					g.large.finishTailTag(t1[:], &tagMask, aLen, n1, ciphertext[n1:pLen], pLen, &expectedTag)
					if subtle.ConstantTimeCompare(expectedTag[:], ciphertext[pLen:]) != 1 {
						g.dev.ReleaseSlot(slotBOff)
						sdkStats.aesGCM.rx.recordHW(pLen)
						return nil, true, ErrAuthFailed
					}
					ret, out := sliceForAppend(dst, pLen)
					copy(out[:n1], slotBBuf[dataRel:dataRel+uint32(n1)])
					g.dev.ReleaseSlot(slotBOff)
					g.large.swCTRTail(nonce, uint32(2+n1/16), ciphertext[n1:pLen], out[n1:pLen])
					sdkStats.aesGCM.rx.recordHW(pLen)
					return ret, true, nil
				}
				g.dev.ReleaseSlot(slotBOff)
			}
			g.dev.ReleaseSlot(slotAOff)
		}
	}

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

// openLargeFromSlot decrypts an oversized AAD-less AES-GCM frame whose first n1 bytes
// (16B-aligned) already sit in slotABuf[pos : pos+n1], with the remaining ciphertext
// tail and 16B tag in tailAndTag. Eliminates both rxStash and slotA copies for SS-2022.
func (g *hwGCM) openLargeFromSlot(
	out []byte,
	nonce []byte,
	slotAOff uint32,
	slotABuf []byte,
	pos uint32,
	n1 int,
	tailAndTag []byte,
) (bool, error) {
	if g.closed.Load() || !g.large.init(g.dev, g.rawKey) || !g.large.hasHInv {
		return false, nil
	}
	if len(tailAndTag) < gcmTagSize {
		return true, ErrAuthFailed
	}
	tailLen := len(tailAndTag) - gcmTagSize
	pLen := n1 + tailLen
	if len(out) < pLen || int(pos)+n1+gcmTagSize > len(slotABuf) {
		return false, nil
	}

	slotBOff, slotBBuf, gotB := g.dev.TryAcquireSlot()
	if !gotB {
		return false, nil
	}

	var opCTR Op
	opCTR.SessID = g.large.ctrSessID
	opCTR.Dir = DirEncrypt
	opCTR.Flags = OpFlagSepDst
	opCTR.DataOff = slotAOff + pos
	opCTR.DstOff = slotBOff
	opCTR.PayloadLen = uint32(n1)
	copy(opCTR.IV[:12], nonce)
	binary.BigEndian.PutUint32(opCTR.IV[12:16], 2)

	err1 := g.dev.SubmitOne(&opCTR)
	if err1 != nil || opCTR.Status != 0 {
		g.dev.ReleaseSlot(slotBOff)
		return false, nil
	}

	var opGCM Op
	opGCM.SessID = g.sessID
	opGCM.Dir = DirEncrypt
	opGCM.Flags = OpFlagSepDst
	opGCM.TagLen = gcmTagSize
	opGCM.DataOff = slotBOff
	opGCM.DstOff = slotAOff + pos
	opGCM.PayloadLen = uint32(n1)
	copy(opGCM.IV[:12], nonce)

	err2 := g.dev.SubmitOne(&opGCM)
	if err2 != nil || opGCM.Status != 0 {
		g.dev.ReleaseSlot(slotBOff)
		return false, nil
	}

	var t1, j0, tagMask, expectedTag [16]byte
	copy(t1[:], slotABuf[pos+uint32(n1):pos+uint32(n1)+gcmTagSize])
	copy(j0[:12], nonce)
	j0[15] = 1
	g.large.blk.Encrypt(tagMask[:], j0[:])
	g.large.finishTailTag(t1[:], &tagMask, 0, n1, tailAndTag[:tailLen], pLen, &expectedTag)
	if subtle.ConstantTimeCompare(expectedTag[:], tailAndTag[tailLen:]) != 1 {
		g.dev.ReleaseSlot(slotBOff)
		sdkStats.aesGCM.rx.recordHW(pLen)
		return true, ErrAuthFailed
	}

	copy(out[:n1], slotBBuf[:n1])
	g.dev.ReleaseSlot(slotBOff)
	if tailLen > 0 {
		g.large.swCTRTail(nonce, uint32(2+n1/16), tailAndTag[:tailLen], out[n1:pLen])
	}
	sdkStats.aesGCM.rx.recordHW(pLen)
	return true, nil
}
