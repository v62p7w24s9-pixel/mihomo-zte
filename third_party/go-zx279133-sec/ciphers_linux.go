//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"runtime"
	"sync/atomic"
)

// --- AES-128-CCM (ZX_SEC_ALG_AES_128_CCM) ---

type hwCCM struct {
	dev        *Device
	sw         cipher.AEAD
	sessID     uint32
	tagSize    int
	minHWBytes int
	closed     atomic.Bool
}

// NewAESCCM returns a cipher.AEAD (12-byte nonce, even tagSize 4..16) backed by
// /dev/zx279133-sec for AES-128-CCM payloads >= adaptive threshold.
func NewAESCCM(key []byte, tagSize int) (cipher.AEAD, error) {
	return NewAESCCMWithThreshold(key, tagSize, 0)
}

// NewAESCCMWithThreshold is like NewAESCCM with a custom byte-size threshold.
func NewAESCCMWithThreshold(key []byte, tagSize, minHWBytes int) (cipher.AEAD, error) {
	sw, err := newSoftwareAESCCM(key, tagSize)
	if err != nil {
		return nil, err
	}
	if DisabledByEnv() || len(key) != 16 {
		return sw, nil
	}
	dev, err := AcquirePoolDevice()
	if err != nil || (dev.info.AlgMask&(1<<AlgAES128CCM)) == 0 {
		return sw, nil
	}
	sid, err := dev.AllocSession(AlgAES128CCM, key)
	if err != nil {
		return sw, nil
	}
	c := &hwCCM{
		dev:        dev,
		sw:         sw,
		sessID:     sid,
		tagSize:    tagSize,
		minHWBytes: RecommendedMinHWBytes(dev.info.QueueID, minHWBytes),
	}
	runtime.SetFinalizer(c, (*hwCCM).finalize)
	return c, nil
}

func (c *hwCCM) finalize() { _ = c.Close() }

func (c *hwCCM) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(c, nil)
	return c.dev.FreeSession(c.sessID)
}

func (c *hwCCM) NonceSize() int { return ccmNonceSize }
func (c *hwCCM) Overhead() int  { return c.tagSize }

func (c *hwCCM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != ccmNonceSize {
		panic("zx279133sec: incorrect nonce length given to CCM")
	}
	pLen := len(plaintext)
	aLen := len(additionalData)
	outLen := pLen + c.tagSize
	aadPadLen := 0
	if aLen > 0 {
		aadPadLen = (aLen + 2 + 15) &^ 15
	}
	if c.closed.Load() {
		sdkStats.aesCCM.tx.recordSW(pLen, FallbackClosed)
		return c.sw.Seal(dst, nonce, plaintext, additionalData)
	}
	if pLen < c.minHWBytes || pLen == 0 {
		sdkStats.aesCCM.tx.recordSW(pLen, FallbackShortPayload)
		return c.sw.Seal(dst, nonce, plaintext, additionalData)
	}
	if aLen > ccmMaxAADLen || aadPadLen+outLen > MaxDataLen ||
		uint32(maxInlineAAD+outLen) > c.dev.info.SlotSize {
		sdkStats.aesCCM.tx.recordSW(pLen, FallbackOversize)
		return c.sw.Seal(dst, nonce, plaintext, additionalData)
	}

	ret, out := sliceForAppend(dst, outLen)
	if inexactOverlap(out, plaintext) {
		panic("zx279133sec: invalid buffer overlap")
	}
	slotOff, slotBuf, ok := c.dev.TryAcquireSlot()
	if !ok {
		sdkStats.aesCCM.tx.recordSW(pLen, FallbackSlotBusy)
		return c.sw.Seal(dst, nonce, plaintext, additionalData)
	}
	if aLen > 0 {
		copy(slotBuf[:aLen], additionalData)
	}
	copy(slotBuf[maxInlineAAD:maxInlineAAD+pLen], plaintext)

	var op Op
	op.SessID = c.sessID
	op.Dir = DirEncrypt
	op.TagLen = uint8(c.tagSize)
	op.AADLen = uint16(aLen)
	op.AADOff = slotOff
	op.DataOff = slotOff + maxInlineAAD
	op.PayloadLen = uint32(pLen)
	op.IV[0] = 15 - ccmNonceSize - 1 // L-1 = 2
	copy(op.IV[1:1+ccmNonceSize], nonce)

	err := c.dev.SubmitCoalesced(&op)
	if err != nil || op.Status != 0 {
		c.dev.ReleaseSlot(slotOff)
		sdkStats.aesCCM.tx.recordSW(pLen, FallbackIOCTLErr)
		return c.sw.Seal(dst, nonce, plaintext, additionalData)
	}
	copy(out, slotBuf[maxInlineAAD:maxInlineAAD+outLen])
	c.dev.ReleaseSlot(slotOff)
	sdkStats.aesCCM.tx.recordHW(pLen)
	return ret
}

func (c *hwCCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != ccmNonceSize {
		panic("zx279133sec: incorrect nonce length given to CCM")
	}
	if len(ciphertext) < c.tagSize {
		return nil, ErrAuthFailed
	}
	pLen := len(ciphertext) - c.tagSize
	aLen := len(additionalData)
	aadPadLen := 0
	if aLen > 0 {
		aadPadLen = (aLen + 2 + 15) &^ 15
	}
	if c.closed.Load() {
		sdkStats.aesCCM.rx.recordSW(pLen, FallbackClosed)
		return c.sw.Open(dst, nonce, ciphertext, additionalData)
	}
	if pLen < c.minHWBytes || pLen == 0 {
		sdkStats.aesCCM.rx.recordSW(pLen, FallbackShortPayload)
		return c.sw.Open(dst, nonce, ciphertext, additionalData)
	}
	if aLen > ccmMaxAADLen || aadPadLen+len(ciphertext) > MaxDataLen ||
		uint32(maxInlineAAD+len(ciphertext)) > c.dev.info.SlotSize {
		sdkStats.aesCCM.rx.recordSW(pLen, FallbackOversize)
		return c.sw.Open(dst, nonce, ciphertext, additionalData)
	}
	if total := len(dst) + pLen; cap(dst) >= total && pLen > 0 {
		if inexactOverlap(dst[:total][len(dst):], ciphertext) {
			panic("zx279133sec: invalid buffer overlap")
		}
	}
	slotOff, slotBuf, ok := c.dev.TryAcquireSlot()
	if !ok {
		sdkStats.aesCCM.rx.recordSW(pLen, FallbackSlotBusy)
		return c.sw.Open(dst, nonce, ciphertext, additionalData)
	}
	if aLen > 0 {
		copy(slotBuf[:aLen], additionalData)
	}
	copy(slotBuf[maxInlineAAD:maxInlineAAD+len(ciphertext)], ciphertext)

	var op Op
	op.SessID = c.sessID
	op.Dir = DirDecrypt
	op.TagLen = uint8(c.tagSize)
	op.AADLen = uint16(aLen)
	op.AADOff = slotOff
	op.DataOff = slotOff + maxInlineAAD
	op.PayloadLen = uint32(pLen)
	op.IV[0] = 15 - ccmNonceSize - 1
	copy(op.IV[1:1+ccmNonceSize], nonce)

	err := c.dev.SubmitCoalesced(&op)
	st := op.Status
	if err != nil {
		c.dev.ReleaseSlot(slotOff)
		sdkStats.aesCCM.rx.recordSW(pLen, FallbackIOCTLErr)
		return c.sw.Open(dst, nonce, ciphertext, additionalData)
	}
	if st != 0 {
		c.dev.ReleaseSlot(slotOff)
		sdkStats.aesCCM.rx.recordHW(pLen)
		return nil, ErrAuthFailed
	}
	ret, out := sliceForAppend(dst, pLen)
	copy(out, slotBuf[maxInlineAAD:maxInlineAAD+pLen])
	c.dev.ReleaseSlot(slotOff)
	sdkStats.aesCCM.rx.recordHW(pLen)
	return ret, nil
}

// --- AES-128/192/256-CTR (ZX_SEC_ALG_AES_*_CTR) ---

type hwCTR struct {
	dev        *Device
	block      cipher.Block
	sessID     uint32
	minHWBytes int
	ctr        [aes.BlockSize]byte
	out        [aes.BlockSize]byte
	outUsed    int
	closed     atomic.Bool
}

// NewAESCTR returns a cipher.Stream backed by /dev/zx279133-sec for AES-128/192/256-CTR.
func NewAESCTR(key, iv []byte) (cipher.Stream, error) {
	return NewAESCTRWithThreshold(key, iv, 0)
}

// NewAESCTRWithThreshold is like NewAESCTR with a custom byte-size threshold.
func NewAESCTRWithThreshold(key, iv []byte, minHWBytes int) (cipher.Stream, error) {
	if len(iv) != aes.BlockSize {
		return nil, ErrInvalidArg
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if DisabledByEnv() {
		return cipher.NewCTR(blk, iv), nil
	}
	alg, ok := AlgForAESCTRKey(len(key))
	if !ok {
		return cipher.NewCTR(blk, iv), nil
	}
	dev, err := AcquirePoolDevice()
	if err != nil || (dev.info.AlgMask&(1<<alg)) == 0 {
		return cipher.NewCTR(blk, iv), nil
	}
	sid, err := dev.AllocSession(alg, key)
	if err != nil {
		return cipher.NewCTR(blk, iv), nil
	}
	c := &hwCTR{
		dev:        dev,
		block:      blk,
		sessID:     sid,
		minHWBytes: RecommendedMinHWBytes(dev.info.QueueID, minHWBytes),
		outUsed:    aes.BlockSize,
	}
	copy(c.ctr[:], iv)
	runtime.SetFinalizer(c, (*hwCTR).finalize)
	return c, nil
}

func (c *hwCTR) finalize() { _ = c.Close() }

func (c *hwCTR) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(c, nil)
	return c.dev.FreeSession(c.sessID)
}

func (c *hwCTR) xorSoftware(dst, src []byte) {
	for len(src) > 0 {
		if c.outUsed == aes.BlockSize {
			c.block.Encrypt(c.out[:], c.ctr[:])
			addCounterBE128(&c.ctr, 1)
			c.outUsed = 0
		}
		n := len(src)
		avail := aes.BlockSize - c.outUsed
		if n > avail {
			n = avail
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ c.out[c.outUsed+i]
		}
		c.outUsed += n
		dst = dst[n:]
		src = src[n:]
	}
}

func (c *hwCTR) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("zx279133sec: output smaller than input")
	}
	if len(src) == 0 {
		return
	}
	if inexactOverlap(dst[:len(src)], src) {
		panic("zx279133sec: invalid buffer overlap")
	}

	// Drain any buffered keystream bytes from a previous non-block-aligned call.
	if c.outUsed < aes.BlockSize {
		avail := aes.BlockSize - c.outUsed
		n := len(src)
		if n > avail {
			n = avail
		}
		for i := 0; i < n; i++ {
			dst[i] = src[i] ^ c.out[c.outUsed+i]
		}
		c.outUsed += n
		dst = dst[n:]
		src = src[n:]
		if len(src) == 0 {
			sdkStats.aesCTR.tx.recordSW(n, FallbackShortPayload)
			return
		}
	}

	if c.closed.Load() {
		sdkStats.aesCTR.tx.recordSW(len(src), FallbackClosed)
		c.xorSoftware(dst, src)
		return
	}

	aligned := len(src) &^ (aes.BlockSize - 1)
	if aligned < c.minHWBytes {
		sdkStats.aesCTR.tx.recordSW(len(src), FallbackShortPayload)
		c.xorSoftware(dst, src)
		return
	}

	maxChunk := int(c.dev.info.SlotSize)
	if maxChunk > MaxDataLen {
		maxChunk = MaxDataLen
	}
	maxChunk &^= (aes.BlockSize - 1)
	if maxChunk < aes.BlockSize {
		sdkStats.aesCTR.tx.recordSW(len(src), FallbackOversize)
		c.xorSoftware(dst, src)
		return
	}

	off := 0
	for off < aligned {
		chunk := aligned - off
		if chunk > maxChunk {
			chunk = maxChunk
		}
		slotOff, slotBuf, ok := c.dev.TryAcquireSlot()
		if !ok {
			sdkStats.aesCTR.tx.recordSW(len(src)-off, FallbackSlotBusy)
			c.xorSoftware(dst[off:], src[off:])
			return
		}
		copy(slotBuf[:chunk], src[off:off+chunk])

		var op Op
		op.SessID = c.sessID
		op.Dir = DirEncrypt
		op.DataOff = slotOff
		op.PayloadLen = uint32(chunk)
		op.IV = c.ctr

		err := c.dev.SubmitCoalesced(&op)
		if err != nil || op.Status != 0 {
			c.dev.ReleaseSlot(slotOff)
			sdkStats.aesCTR.tx.recordSW(len(src)-off, FallbackIOCTLErr)
			c.xorSoftware(dst[off:], src[off:])
			return
		}
		copy(dst[off:off+chunk], slotBuf[:chunk])
		c.dev.ReleaseSlot(slotOff)
		addCounterBE128(&c.ctr, uint64(chunk/aes.BlockSize))
		sdkStats.aesCTR.tx.recordHW(chunk)
		off += chunk
	}

	// Process trailing 0..15 bytes in software to preserve exact CTR keystream state.
	if off < len(src) {
		c.xorSoftware(dst[off:], src[off:])
	}
}

// --- AES-128/192/256-CBC (ZX_SEC_ALG_AES_*_CBC) ---

type hwCBC struct {
	dev        *Device
	block      cipher.Block
	sessID     uint32
	dir        uint8
	minHWBytes int
	iv         [aes.BlockSize]byte
	closed     atomic.Bool
}

// NewAESCBCEncrypter returns a hardware-accelerated CBCMode (+ StatelessCBC + io.Closer).
func NewAESCBCEncrypter(key, iv []byte) (CBCMode, error) {
	return NewAESCBCWithThreshold(key, iv, false, 0)
}

// NewAESCBCDecrypter returns a hardware-accelerated CBCMode (+ StatelessCBC + io.Closer).
func NewAESCBCDecrypter(key, iv []byte) (CBCMode, error) {
	return NewAESCBCWithThreshold(key, iv, true, 0)
}

// NewAESCBCWithThreshold creates a hardware-accelerated AES-128/192/256-CBC cipher mode.
func NewAESCBCWithThreshold(key, iv []byte, decrypt bool, minHWBytes int) (CBCMode, error) {
	if len(iv) != aes.BlockSize {
		return nil, ErrInvalidArg
	}
	sw, err := newSoftwareCBC(key, iv, decrypt)
	if err != nil {
		return nil, err
	}
	if DisabledByEnv() {
		return sw, nil
	}
	alg, ok := AlgForAESCBCKey(len(key))
	if !ok {
		return sw, nil
	}
	dev, err := AcquirePoolDevice()
	if err != nil || (dev.info.AlgMask&(1<<alg)) == 0 {
		return sw, nil
	}
	sid, err := dev.AllocSession(alg, key)
	if err != nil {
		return sw, nil
	}
	dir := uint8(DirEncrypt)
	if decrypt {
		dir = DirDecrypt
	}
	blk, _ := aes.NewCipher(key)
	c := &hwCBC{
		dev:        dev,
		block:      blk,
		sessID:     sid,
		dir:        dir,
		minHWBytes: RecommendedMinHWBytes(dev.info.QueueID, minHWBytes),
	}
	copy(c.iv[:], iv)
	runtime.SetFinalizer(c, (*hwCBC).finalize)
	return c, nil
}

func (c *hwCBC) finalize() { _ = c.Close() }

func (c *hwCBC) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(c, nil)
	return c.dev.FreeSession(c.sessID)
}

func (c *hwCBC) BlockSize() int { return aes.BlockSize }

func (c *hwCBC) SetIV(iv []byte) {
	if len(iv) != aes.BlockSize {
		panic("zx279133sec: incorrect IV length given to CBC")
	}
	copy(c.iv[:], iv)
}

func (c *hwCBC) cryptSW(dst, src []byte, iv *[aes.BlockSize]byte) {
	var nextIV [aes.BlockSize]byte
	if c.dir == DirDecrypt {
		copy(nextIV[:], src[len(src)-aes.BlockSize:])
		cipher.NewCBCDecrypter(c.block, iv[:]).CryptBlocks(dst, src)
		*iv = nextIV
	} else {
		cipher.NewCBCEncrypter(c.block, iv[:]).CryptBlocks(dst, src)
		copy(iv[:], dst[len(src)-aes.BlockSize:len(src)])
	}
}

func (c *hwCBC) cryptWithChain(dst, src []byte, curIV *[aes.BlockSize]byte) {
	if len(src) == 0 {
		return
	}
	if len(src)%aes.BlockSize != 0 {
		panic("zx279133sec: CBC input not full blocks")
	}
	if len(dst) < len(src) {
		panic("zx279133sec: output smaller than input")
	}
	if inexactOverlap(dst[:len(src)], src) {
		panic("zx279133sec: invalid buffer overlap")
	}
	stats := sdkStats.aesCBC.dir(c.dir == DirDecrypt)

	if c.closed.Load() {
		stats.recordSW(len(src), FallbackClosed)
		c.cryptSW(dst, src, curIV)
		return
	}
	if len(src) < c.minHWBytes {
		stats.recordSW(len(src), FallbackShortPayload)
		c.cryptSW(dst, src, curIV)
		return
	}

	maxChunk := int(c.dev.info.SlotSize)
	if maxChunk > MaxDataLen {
		maxChunk = MaxDataLen
	}
	maxChunk &^= (aes.BlockSize - 1)
	if maxChunk < aes.BlockSize {
		stats.recordSW(len(src), FallbackOversize)
		c.cryptSW(dst, src, curIV)
		return
	}

	off := 0
	for off < len(src) {
		chunk := len(src) - off
		if chunk > maxChunk {
			chunk = maxChunk
		}
		var decNextIV [aes.BlockSize]byte
		if c.dir == DirDecrypt {
			copy(decNextIV[:], src[off+chunk-aes.BlockSize:off+chunk])
		}
		slotOff, slotBuf, ok := c.dev.TryAcquireSlot()
		if !ok {
			stats.recordSW(len(src)-off, FallbackSlotBusy)
			c.cryptSW(dst[off:], src[off:], curIV)
			return
		}
		copy(slotBuf[:chunk], src[off:off+chunk])

		var op Op
		op.SessID = c.sessID
		op.Dir = c.dir
		op.DataOff = slotOff
		op.PayloadLen = uint32(chunk)
		op.IV = *curIV

		err := c.dev.SubmitCoalesced(&op)
		if err != nil || op.Status != 0 {
			c.dev.ReleaseSlot(slotOff)
			stats.recordSW(len(src)-off, FallbackIOCTLErr)
			c.cryptSW(dst[off:], src[off:], curIV)
			return
		}
		copy(dst[off:off+chunk], slotBuf[:chunk])
		c.dev.ReleaseSlot(slotOff)
		if c.dir == DirDecrypt {
			*curIV = decNextIV
		} else {
			copy(curIV[:], dst[off+chunk-aes.BlockSize:off+chunk])
		}
		stats.recordHW(chunk)
		off += chunk
	}
}

func (c *hwCBC) CryptBlocks(dst, src []byte) {
	c.cryptWithChain(dst, src, &c.iv)
}

func (c *hwCBC) CryptWithIV(dst, src, iv []byte) {
	if len(iv) != aes.BlockSize {
		panic("zx279133sec: incorrect IV length given to CBC")
	}
	var localIV [aes.BlockSize]byte
	copy(localIV[:], iv)
	c.cryptWithChain(dst, src, &localIV)
}

// --- AES-128/192/256-ECB (ZX_SEC_ALG_AES_*_ECB) ---

type hwECB struct {
	dev        *Device
	sw         *swAESECB
	sessID     uint32
	minHWBytes int
	closed     atomic.Bool
}

// NewAESECB returns a hardware-accelerated multi-block AES-128/192/256-ECB processor.
func NewAESECB(key []byte) (ECBMode, error) {
	return NewAESECBWithThreshold(key, 0)
}

// NewAESECBWithThreshold is like NewAESECB with a custom byte-size threshold.
func NewAESECBWithThreshold(key []byte, minHWBytes int) (ECBMode, error) {
	sw, err := newSoftwareAESECB(key)
	if err != nil {
		return nil, err
	}
	if DisabledByEnv() {
		return sw, nil
	}
	alg, ok := AlgForAESECBKey(len(key))
	if !ok {
		return sw, nil
	}
	dev, err := AcquirePoolDevice()
	if err != nil || (dev.info.AlgMask&(1<<alg)) == 0 {
		return sw, nil
	}
	sid, err := dev.AllocSession(alg, key)
	if err != nil {
		return sw, nil
	}
	e := &hwECB{
		dev:        dev,
		sw:         sw,
		sessID:     sid,
		minHWBytes: RecommendedMinHWBytes(dev.info.QueueID, minHWBytes),
	}
	runtime.SetFinalizer(e, (*hwECB).finalize)
	return e, nil
}

func (e *hwECB) finalize()      { _ = e.Close() }
func (e *hwECB) BlockSize() int { return aes.BlockSize }

func (e *hwECB) Close() error {
	if !e.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(e, nil)
	return e.dev.FreeSession(e.sessID)
}

func (e *hwECB) crypt(dst, src []byte, dir uint8) {
	if len(src) == 0 {
		return
	}
	if len(src)%aes.BlockSize != 0 {
		panic("zx279133sec: ECB input not full blocks")
	}
	if len(dst) < len(src) {
		panic("zx279133sec: output smaller than input")
	}
	if inexactOverlap(dst[:len(src)], src) {
		panic("zx279133sec: invalid buffer overlap")
	}
	stats := sdkStats.aesECB.dir(dir == DirDecrypt)
	swFallback := func(d, s []byte) {
		if dir == DirDecrypt {
			e.sw.DecryptBlocks(d, s)
		} else {
			e.sw.EncryptBlocks(d, s)
		}
	}
	if e.closed.Load() {
		stats.recordSW(len(src), FallbackClosed)
		swFallback(dst, src)
		return
	}
	if len(src) < e.minHWBytes {
		stats.recordSW(len(src), FallbackShortPayload)
		swFallback(dst, src)
		return
	}
	maxChunk := int(e.dev.info.SlotSize)
	if maxChunk > MaxDataLen {
		maxChunk = MaxDataLen
	}
	maxChunk &^= (aes.BlockSize - 1)
	for off := 0; off < len(src); {
		chunk := len(src) - off
		if chunk > maxChunk {
			chunk = maxChunk
		}
		slotOff, slotBuf, ok := e.dev.TryAcquireSlot()
		if !ok {
			stats.recordSW(len(src)-off, FallbackSlotBusy)
			swFallback(dst[off:], src[off:])
			return
		}
		copy(slotBuf[:chunk], src[off:off+chunk])
		var op Op
		op.SessID = e.sessID
		op.Dir = dir
		op.DataOff = slotOff
		op.PayloadLen = uint32(chunk)
		err := e.dev.SubmitCoalesced(&op)
		if err != nil || op.Status != 0 {
			e.dev.ReleaseSlot(slotOff)
			stats.recordSW(len(src)-off, FallbackIOCTLErr)
			swFallback(dst[off:], src[off:])
			return
		}
		copy(dst[off:off+chunk], slotBuf[:chunk])
		e.dev.ReleaseSlot(slotOff)
		stats.recordHW(chunk)
		off += chunk
	}
}

func (e *hwECB) EncryptBlocks(dst, src []byte) { e.crypt(dst, src, DirEncrypt) }
func (e *hwECB) DecryptBlocks(dst, src []byte) { e.crypt(dst, src, DirDecrypt) }

// --- HMAC-SHA256 (ZX_SEC_ALG_HMAC_SHA256) ---

const hmacMaxHWPayload = MaxDataLen - sha256.Size

type hwHMACSHA256 struct {
	dev        *Device
	origKey    []byte
	sessID     uint32
	minHWBytes int
	buf        []byte
	spilled    hash.Hash
	closed     atomic.Bool
}

// NewHMACSHA256 returns a hash.Hash (+ io.Closer) backed by /dev/zx279133-sec
// for single-shot/buffered messages in [minHWBytes, 65248] bytes.
func NewHMACSHA256(key []byte) (hash.Hash, error) {
	return NewHMACSHA256WithThreshold(key, 0)
}

// NewHMACSHA256WithThreshold is like NewHMACSHA256 with a custom byte-size threshold.
func NewHMACSHA256WithThreshold(key []byte, minHWBytes int) (hash.Hash, error) {
	if DisabledByEnv() {
		return hmac.New(sha256.New, key), nil
	}
	dev, err := AcquirePoolDevice()
	if err != nil || (dev.info.AlgMask&(1<<AlgHMACSHA256)) == 0 {
		return hmac.New(sha256.New, key), nil
	}
	hwKey := key
	if len(hwKey) > sha256.BlockSize {
		sum := sha256.Sum256(hwKey)
		hwKey = sum[:]
	}
	if len(hwKey) == 0 {
		// BTTL SEC requires non-zero key_len; RFC 2104 pads 0-byte key with zeros.
		hwKey = make([]byte, 1)
	}
	sid, err := dev.AllocSession(AlgHMACSHA256, hwKey)
	if err != nil {
		return hmac.New(sha256.New, key), nil
	}
	copiedKey := make([]byte, len(key))
	copy(copiedKey, key)
	h := &hwHMACSHA256{
		dev:        dev,
		origKey:    copiedKey,
		sessID:     sid,
		minHWBytes: RecommendedMinHWBytes(dev.info.QueueID, minHWBytes),
	}
	runtime.SetFinalizer(h, (*hwHMACSHA256).finalize)
	return h, nil
}

func (h *hwHMACSHA256) finalize()      { _ = h.Close() }
func (h *hwHMACSHA256) Size() int      { return sha256.Size }
func (h *hwHMACSHA256) BlockSize() int { return sha256.BlockSize }

func (h *hwHMACSHA256) Close() error {
	if !h.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(h, nil)
	clear(h.origKey)
	return h.dev.FreeSession(h.sessID)
}

func (h *hwHMACSHA256) Reset() {
	h.buf = h.buf[:0]
	h.spilled = nil
}

func (h *hwHMACSHA256) Write(p []byte) (int, error) {
	if h.spilled != nil {
		return h.spilled.Write(p)
	}
	if len(h.buf)+len(p) > hmacMaxHWPayload {
		sw := hmac.New(sha256.New, h.origKey)
		if len(h.buf) > 0 {
			_, _ = sw.Write(h.buf)
			h.buf = h.buf[:0]
		}
		h.spilled = sw
		return sw.Write(p)
	}
	h.buf = append(h.buf, p...)
	return len(p), nil
}

func (h *hwHMACSHA256) Sum(b []byte) []byte {
	if h.spilled != nil {
		sdkStats.hmac.tx.recordSW(hmacMaxHWPayload+1, FallbackOversize)
		return h.spilled.Sum(b)
	}
	n := len(h.buf)
	swFallback := func(reason FallbackReason) []byte {
		sdkStats.hmac.tx.recordSW(n, reason)
		sw := hmac.New(sha256.New, h.origKey)
		if n > 0 {
			_, _ = sw.Write(h.buf)
		}
		return sw.Sum(b)
	}
	if h.closed.Load() {
		return swFallback(FallbackClosed)
	}
	if n < h.minHWBytes || n == 0 {
		return swFallback(FallbackShortPayload)
	}
	if uint32(n+sha256.Size) > h.dev.info.SlotSize {
		return swFallback(FallbackOversize)
	}
	slotOff, slotBuf, ok := h.dev.TryAcquireSlot()
	if !ok {
		return swFallback(FallbackSlotBusy)
	}
	copy(slotBuf[:n], h.buf)
	var op Op
	op.SessID = h.sessID
	op.Dir = DirEncrypt
	op.TagLen = sha256.Size
	op.DataOff = slotOff
	op.PayloadLen = uint32(n)
	err := h.dev.SubmitCoalesced(&op)
	if err != nil || op.Status != 0 {
		h.dev.ReleaseSlot(slotOff)
		return swFallback(FallbackIOCTLErr)
	}
	out := append(b, slotBuf[n:n+sha256.Size]...)
	h.dev.ReleaseSlot(slotOff)
	sdkStats.hmac.tx.recordHW(n)
	return out
}
