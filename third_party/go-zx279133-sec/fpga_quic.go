// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"runtime"
	"sync/atomic"
)

const (
	// QUIC1RTTMaxPayload is the maximum single-frame QUIC payload offloaded to Mode B.
	QUIC1RTTMaxPayload = 1760
	// QUIC1RTTMaxHeader is the maximum QUIC header length (up to 60B prefix + 4B PN).
	QUIC1RTTMaxHeader = 64
)

// QUIC1RTTTxPacket describes one outbound QUIC 1-RTT packet for batch protection.
type QUIC1RTTTxPacket struct {
	Dst            []byte // Output buffer receiving [ProtectedHeader || Ciphertext || 16B Tag]
	UnprotectedHdr []byte // Clear QUIC header INCLUDING clear 1..4B truncated PN at [PNOffset:]
	Plaintext      []byte // QUIC frame payload (pnLen + len(Plaintext) >= 4 per RFC 9001 §5.4.2)
	PNOffset       int    // Offset of truncated PN inside UnprotectedHdr (1..60)
	PacketNumber   uint64 // Full 62-bit packet number
}

// QUIC1RTTRxPacket describes one inbound QUIC 1-RTT packet for batch unprotection.
type QUIC1RTTRxPacket struct {
	RawPacket      []byte // Wire [ProtectedHeader || Ciphertext || 16B Tag]
	PNOffset       int    // Offset of masked PN inside RawPacket (1..60)
	ExpectedPN     uint64 // Largest received 62-bit PN + 1 (RFC 9000 Appendix A.3)
	Dst            []byte // Optional backing slice for OutHdr + OutPayload
	OutHdr         []byte // Populated on Err == nil: clear QUIC header (with unmasked PN)
	OutPayload     []byte // Populated on Err == nil: authenticated plaintext
	PacketNumber   uint64 // Populated on Err == nil: reconstructed 62-bit PN
	Err            error
}

// FPGAQUIC1RTTContext manages an adjacent (2k, 2k+1) Artix-7 BRAM key-slot pair
// for RFC 9001 §5.4 single-pass Header Protection + AEAD payload offload, with
// transparent zero-drop software fallback.
type FPGAQUIC1RTTContext struct {
	eng      *FPGAEngine
	evenSlot uint16
	alg      uint8
	baseIV   [12]byte
	hasHW    bool
	swAEAD   cipher.AEAD
	swHPBlk  cipher.Block
	hpKey    [32]byte
	closed   atomic.Bool
}

// DecodeQUICPacketNumber implements RFC 9000 Appendix A.3 62-bit PN reconstruction.
func DecodeQUICPacketNumber(expectedPN uint64, truncPN uint64, pnLen int) uint64 {
	pnNBits := uint(pnLen * 8)
	pnWin := uint64(1) << pnNBits
	pnHWin := pnWin >> 1
	pnMask := pnWin - 1

	cand := (expectedPN &^ pnMask) | (truncPN & pnMask)
	if cand+pnHWin <= expectedPN && cand+(uint64(1)<<62) > pnWin && cand < (uint64(1)<<62)-pnWin {
		return cand + pnWin
	}
	if cand > expectedPN+pnHWin && cand >= pnWin {
		return cand - pnWin
	}
	return cand
}

// QUICCanOffloadPNWindow reports whether expectedPN is safely away from a 2^32
// boundary so 32-bit hardware PN windowing is 100% bit-identical to 62-bit A.3.
func QUICCanOffloadPNWindow(expectedPN uint64) bool {
	if expectedPN < (uint64(1) << 32) {
		return true
	}
	low32 := uint32(expectedPN)
	return low32 >= 0x10000 && low32 < 0xffff0000
}

func makeQUICNonce(baseIV [12]byte, pn uint64) [12]byte {
	n := baseIV
	v := binary.BigEndian.Uint64(n[4:12]) ^ pn
	binary.BigEndian.PutUint64(n[4:12], v)
	return n
}

// NewQUIC1RTTContext initializes a QUIC 1-RTT hardware offload context (and software
// fallback) for AES-128-GCM, AES-256-GCM, or ChaCha20-Poly1305.
func NewQUIC1RTTContext(alg uint8, aeadKey, hpKey, baseIV []byte) (*FPGAQUIC1RTTContext, error) {
	if len(baseIV) != 12 {
		return nil, ErrInvalidArg
	}
	var (
		swAEAD cipher.AEAD
		swHP   cipher.Block
		err    error
	)
	switch alg {
	case FPGAAlgAES128GCM:
		if len(aeadKey) != 16 || len(hpKey) != 16 {
			return nil, ErrInvalidArg
		}
		blk, bErr := aes.NewCipher(aeadKey)
		if bErr != nil {
			return nil, bErr
		}
		swAEAD, err = cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		swHP, err = aes.NewCipher(hpKey)
		if err != nil {
			return nil, err
		}
	case FPGAAlgAES256GCM:
		if len(aeadKey) != 32 || len(hpKey) != 32 {
			return nil, ErrInvalidArg
		}
		blk, bErr := aes.NewCipher(aeadKey)
		if bErr != nil {
			return nil, bErr
		}
		swAEAD, err = cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
		swHP, err = aes.NewCipher(hpKey)
		if err != nil {
			return nil, err
		}
	case FPGAAlgChaCha20Poly1305:
		if len(aeadKey) != 32 || len(hpKey) != 32 {
			return nil, ErrInvalidArg
		}
		swAEAD, err = NewSoftwareChaCha20Poly1305(aeadKey)
		if err != nil {
			return nil, err
		}
	default:
		return nil, ErrInvalidArg
	}

	ctx := &FPGAQUIC1RTTContext{
		alg:     alg,
		swAEAD:  swAEAD,
		swHPBlk: swHP,
	}
	copy(ctx.baseIV[:], baseIV)
	copy(ctx.hpKey[:], hpKey)

	if eng, eErr := DefaultFPGAEngine(); eErr == nil && eng != nil && (eng.cryptoCap&FPGACapQUICHP) != 0 {
		if slot, sErr := eng.allocSlotPair(alg, aeadKey, hpKey); sErr == nil {
			ctx.eng = eng
			ctx.evenSlot = slot
			ctx.hasHW = true
			runtime.SetFinalizer(ctx, (*FPGAQUIC1RTTContext).finalize)
		}
	}
	return ctx, nil
}

func (c *FPGAQUIC1RTTContext) finalize() {
	_ = c.Close()
}

// HasHardware reports whether this QUIC 1-RTT context owns an active FPGA BRAM slot pair.
func (c *FPGAQUIC1RTTContext) HasHardware() bool {
	return c != nil && c.hasHW && !c.closed.Load()
}

// Close releases the (2k, 2k+1) FPGA BRAM key-slot pair.
func (c *FPGAQUIC1RTTContext) Close() error {
	if c == nil || !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(c, nil)
	clear(c.hpKey[:])
	if c.hasHW && c.eng != nil {
		c.eng.freeSlotPair(c.evenSlot)
	}
	return nil
}

func (c *FPGAQUIC1RTTContext) swHPMask(sample []byte) [5]byte {
	var mask [5]byte
	if len(sample) < 16 {
		return mask
	}
	if c.alg == FPGAAlgChaCha20Poly1305 {
		ctr := binary.LittleEndian.Uint32(sample[0:4])
		var block [64]byte
		chacha20Block(&c.hpKey, ctr, sample[4:16], &block)
		copy(mask[:], block[0:5])
		return mask
	}
	var out [16]byte
	c.swHPBlk.Encrypt(out[:], sample[:16])
	copy(mask[:], out[0:5])
	return mask
}

func (c *FPGAQUIC1RTTContext) protectSW(dst, hdr, pt []byte, pnOff int, pn uint64) ([]byte, error) {
	if pnOff < 1 || pnOff >= len(hdr) {
		return nil, ErrInvalidArg
	}
	pnLen := int(hdr[0]&0x03) + 1
	if pnOff+pnLen != len(hdr) || pnLen+len(pt) < 4 {
		return nil, ErrInvalidArg
	}
	total := len(hdr) + len(pt) + FPGATagLen
	ret, out := sliceForAppend(dst, total)
	copy(out[:len(hdr)], hdr)
	nonce := makeQUICNonce(c.baseIV, pn)
	c.swAEAD.Seal(out[len(hdr):len(hdr)], nonce[:], pt, hdr)

	sampStart := pnOff + 4
	mask := c.swHPMask(out[sampStart : sampStart+16])
	if (out[0] & 0x80) != 0 {
		out[0] ^= mask[0] & 0x0f
	} else {
		out[0] ^= mask[0] & 0x1f
	}
	for i := 0; i < pnLen; i++ {
		out[pnOff+i] ^= mask[1+i]
	}
	fpgaStats.quic1RTTSWFB.Add(1)
	return ret, nil
}

func (c *FPGAQUIC1RTTContext) unprotectSW(dst, raw []byte, pnOff int, expPN uint64) ([]byte, []byte, uint64, error) {
	if pnOff < 1 || len(raw) < pnOff+4+16 {
		return nil, nil, 0, ErrAuthFailed
	}
	sampStart := pnOff + 4
	mask := c.swHPMask(raw[sampStart : sampStart+16])
	b0 := raw[0]
	if (b0 & 0x80) != 0 {
		b0 ^= mask[0] & 0x0f
	} else {
		b0 ^= mask[0] & 0x1f
	}
	pnLen := int(b0&0x03) + 1
	hdrLen := pnOff + pnLen
	if len(raw) < hdrLen+FPGATagLen {
		return nil, nil, 0, ErrAuthFailed
	}

	plainCap := len(raw) - FPGATagLen
	_, work := sliceForAppend(dst, plainCap)
	copy(work[:hdrLen], raw[:hdrLen])
	work[0] = b0
	var truncPN uint64
	for i := 0; i < pnLen; i++ {
		ub := raw[pnOff+i] ^ mask[1+i]
		work[pnOff+i] = ub
		truncPN = (truncPN << 8) | uint64(ub)
	}
	recPN := DecodeQUICPacketNumber(expPN, truncPN, pnLen)
	nonce := makeQUICNonce(c.baseIV, recPN)
	pt, err := c.swAEAD.Open(work[hdrLen:hdrLen], nonce[:], raw[hdrLen:], work[:hdrLen])
	if err != nil {
		clear(work)
		return nil, nil, 0, ErrAuthFailed
	}
	fpgaStats.quic1RTTSWFB.Add(1)
	return work[:hdrLen], pt, recPN, nil
}

func (c *FPGAQUIC1RTTContext) canHWProtect(hdr, pt []byte, pnOff int, batchMode bool) bool {
	if !c.HasHardware() || c.eng.inCooldown() {
		return false
	}
	if pnOff < 1 || pnOff > 60 || len(hdr) > QUIC1RTTMaxHeader || len(pt) > QUIC1RTTMaxPayload {
		return false
	}
	pnLen := int(hdr[0]&0x03) + 1
	if pnOff+pnLen != len(hdr) || pnLen+len(pt) < 4 {
		return false
	}
	// Tier 0 (< 192B single packet when ring idle): inline L1 CPU compute avoids syscall
	if !batchMode && c.eng.arena != nil && len(pt) < 192 && c.eng.arenaBusy.Load() == 0 {
		return false
	}
	return true
}

func (c *FPGAQUIC1RTTContext) canHWUnprotect(raw []byte, pnOff int, expPN uint64, batchMode bool) bool {
	if !c.HasHardware() || c.eng.inCooldown() || !QUICCanOffloadPNWindow(expPN) {
		return false
	}
	if pnOff < 1 || pnOff > 60 || len(raw) < pnOff+20 {
		return false
	}
	ctPlusPN := len(raw) - pnOff - FPGATagLen
	if ctPlusPN < 4 || ctPlusPN > QUIC1RTTMaxPayload+4 || pnOff+ctPlusPN > 1840 {
		return false
	}
	if !batchMode && c.eng.arena != nil && ctPlusPN < 192 && c.eng.arenaBusy.Load() == 0 {
		return false
	}
	return true
}

// ProtectPacket encrypts and applies RFC 9001 §5.4 header protection in one pass.
func (c *FPGAQUIC1RTTContext) ProtectPacket(dst, unprotectedHdr, plaintext []byte, pnOffset int, packetNumber uint64) ([]byte, error) {
	if !c.canHWProtect(unprotectedHdr, plaintext, pnOffset, false) {
		return c.protectSW(dst, unprotectedHdr, plaintext, pnOffset, packetNumber)
	}
	total := len(unprotectedHdr) + len(plaintext) + FPGATagLen
	ret, out := sliceForAppend(dst, total)
	inHdr := unprotectedHdr
	inPt := plaintext
	if anyOverlap(out, unprotectedHdr) {
		cp := make([]byte, len(unprotectedHdr))
		copy(cp, unprotectedHdr)
		inHdr = cp
	}
	if len(plaintext) > 0 && anyOverlap(out, plaintext) {
		cp := make([]byte, len(plaintext))
		copy(cp, plaintext)
		inPt = cp
	}

	jf := uint8(FPGAJobFlagQUIC1RTT)
	if len(inPt) <= FPGAVIPMaxBytes {
		jf |= FPGAJobFlagVIP
	}
	jb := FPGAJob{
		KeyID:     c.evenSlot,
		Alg:       c.alg,
		Decrypt:   false,
		JobFlags:  jf,
		PNOffset:  uint8(pnOffset),
		Nonce:     makeQUICNonce(c.baseIV, packetNumber),
		AAD:       inHdr,
		Data:      inPt,
		OutHeader: out[:len(inHdr)],
		OutData:   out[len(inHdr) : len(inHdr)+len(inPt)],
	}
	startGen := c.eng.reprogramGen.Load()
	var err error
	if c.eng.arena != nil {
		err = c.eng.submitArenaCoalesced(&jb)
	} else {
		jobs := [1]FPGAJob{jb}
		err = c.eng.SubmitJobs(jobs[:])
		jb = jobs[0]
	}
	if err == nil && jb.Status == 0 {
		copy(out[len(inHdr)+len(inPt):], jb.OutTag[:])
		fpgaStats.quic1RTTHWPkts.Add(1)
		fpgaStats.quic1RTTHWBytes.Add(uint64(len(inHdr) + len(inPt)))
		return ret, nil
	}
	_ = c.eng.recoverOnJobStatusFail(startGen, true)
	return c.protectSW(dst, inHdr, inPt, pnOffset, packetNumber)
}

// UnprotectPacket removes RFC 9001 §5.4 header protection, reconstructs the 62-bit
// packet number, and authenticates/decrypts the QUIC 1-RTT payload in one pass.
func (c *FPGAQUIC1RTTContext) UnprotectPacket(dst, rawPacket []byte, pnOffset int, expectedPN uint64) ([]byte, []byte, uint64, error) {
	if !c.canHWUnprotect(rawPacket, pnOffset, expectedPN, false) {
		return c.unprotectSW(dst, rawPacket, pnOffset, expectedPN)
	}
	bodyLen := len(rawPacket) - FPGATagLen
	inRaw := rawPacket
	_, work := sliceForAppend(dst, bodyLen)
	if anyOverlap(work, rawPacket) {
		cp := make([]byte, len(rawPacket))
		copy(cp, rawPacket)
		inRaw = cp
	}

	ctPlusPN := bodyLen - pnOffset
	jf := uint8(FPGAJobFlagQUIC1RTT)
	if ctPlusPN <= FPGAVIPMaxBytes {
		jf |= FPGAJobFlagVIP
	}
	jb := FPGAJob{
		KeyID:      c.evenSlot,
		Alg:        c.alg,
		Decrypt:    true,
		JobFlags:   jf,
		PNOffset:   uint8(pnOffset),
		ExpectedPN: uint32(expectedPN),
		Nonce:      c.baseIV,
		AAD:        inRaw[:pnOffset],
		Data:       inRaw[pnOffset:bodyLen],
		OutHeader:  work[:pnOffset],
		OutData:    work[pnOffset:bodyLen],
	}
	copy(jb.Tag[:], inRaw[bodyLen:])

	startGen := c.eng.reprogramGen.Load()
	var err error
	if c.eng.arena != nil {
		err = c.eng.submitArenaCoalesced(&jb)
	} else {
		jobs := [1]FPGAJob{jb}
		err = c.eng.SubmitJobs(jobs[:])
		jb = jobs[0]
	}
	if err == nil {
		if jb.Status == 0 {
			pnLen := int(work[0]&0x03) + 1
			hdrLen := pnOffset + pnLen
			if hdrLen > bodyLen {
				clear(work)
				return nil, nil, 0, ErrAuthFailed
			}
			var truncPN uint64
			for i := 0; i < pnLen; i++ {
				truncPN = (truncPN << 8) | uint64(work[pnOffset+i])
			}
			recPN := DecodeQUICPacketNumber(expectedPN, truncPN, pnLen)
			fpgaStats.quic1RTTHWPkts.Add(1)
			fpgaStats.quic1RTTHWBytes.Add(uint64(bodyLen))
			return work[:hdrLen], work[hdrLen:bodyLen], recPN, nil
		}
		if jb.Status == 0x01 && !c.eng.recoverOnJobStatusFail(startGen, false) {
			clear(work)
			return nil, nil, 0, ErrAuthFailed
		}
	}
	return c.unprotectSW(dst, inRaw, pnOffset, expectedPN)
}

// ProtectBatch pipelines 1..N outbound QUIC 1-RTT packets across the Lockless SQ/CQ Ring.
func (c *FPGAQUIC1RTTContext) ProtectBatch(pkts []QUIC1RTTTxPacket) error {
	if len(pkts) == 0 {
		return nil
	}
	jobs := make([]FPGAJob, 0, len(pkts))
	jobMap := make([]int, 0, len(pkts))
	savedHdr := make([][]byte, len(pkts))
	savedPt := make([][]byte, len(pkts))

	for i := range pkts {
		p := &pkts[i]
		if !c.canHWProtect(p.UnprotectedHdr, p.Plaintext, p.PNOffset, true) {
			out, err := c.protectSW(p.Dst[:0], p.UnprotectedHdr, p.Plaintext, p.PNOffset, p.PacketNumber)
			if err != nil {
				return err
			}
			p.Dst = out
			continue
		}
		hLen := len(p.UnprotectedHdr)
		dLen := len(p.Plaintext)
		total := hLen + dLen + FPGATagLen
		out := ensureBatchOutSlice(p.Dst, total)
		inHdr := p.UnprotectedHdr
		inPt := p.Plaintext
		if anyOverlap(out, inHdr) {
			cp := make([]byte, hLen)
			copy(cp, inHdr)
			inHdr = cp
		}
		if dLen > 0 && anyOverlap(out, inPt) {
			cp := make([]byte, dLen)
			copy(cp, inPt)
			inPt = cp
		}
		p.Dst = out
		savedHdr[i] = inHdr
		savedPt[i] = inPt

		jf := uint8(FPGAJobFlagQUIC1RTT)
		if dLen <= FPGAVIPMaxBytes {
			jf |= FPGAJobFlagVIP
		}
		jobs = append(jobs, FPGAJob{
			KeyID:     c.evenSlot,
			Alg:       c.alg,
			Decrypt:   false,
			JobFlags:  jf,
			PNOffset:  uint8(p.PNOffset),
			Nonce:     makeQUICNonce(c.baseIV, p.PacketNumber),
			AAD:       inHdr,
			Data:      inPt,
			OutHeader: out[:hLen],
			OutData:   out[hLen : hLen+dLen],
		})
		jobMap = append(jobMap, i)
	}
	if len(jobs) == 0 {
		return nil
	}

	startGen := c.eng.reprogramGen.Load()
	err := c.eng.SubmitJobs(jobs)
	hasFail := err != nil
	if !hasFail {
		for k := range jobs {
			if jobs[k].Status != 0 {
				hasFail = true
				break
			}
		}
	}
	if hasFail {
		_ = c.eng.recoverOnJobStatusFail(startGen, true)
	}
	for k, idx := range jobMap {
		p := &pkts[idx]
		hLen := len(savedHdr[idx])
		dLen := len(savedPt[idx])
		if err == nil && jobs[k].Status == 0 {
			copy(p.Dst[hLen+dLen:], jobs[k].OutTag[:])
			fpgaStats.quic1RTTHWPkts.Add(1)
			fpgaStats.quic1RTTHWBytes.Add(uint64(hLen + dLen))
		} else {
			out, swErr := c.protectSW(p.Dst[:0], savedHdr[idx], savedPt[idx], p.PNOffset, p.PacketNumber)
			if swErr != nil {
				return swErr
			}
			p.Dst = out
		}
	}
	return nil
}

// UnprotectBatch pipelines 1..N inbound QUIC 1-RTT packets across the Lockless SQ/CQ Ring.
func (c *FPGAQUIC1RTTContext) UnprotectBatch(pkts []QUIC1RTTRxPacket) error {
	if len(pkts) == 0 {
		return nil
	}
	jobs := make([]FPGAJob, 0, len(pkts))
	jobMap := make([]int, 0, len(pkts))
	savedRaw := make([][]byte, len(pkts))
	works := make([][]byte, len(pkts))

	for i := range pkts {
		p := &pkts[i]
		if !c.canHWUnprotect(p.RawPacket, p.PNOffset, p.ExpectedPN, true) {
			p.OutHdr, p.OutPayload, p.PacketNumber, p.Err =
				c.unprotectSW(p.Dst[:0], p.RawPacket, p.PNOffset, p.ExpectedPN)
			continue
		}
		bodyLen := len(p.RawPacket) - FPGATagLen
		work := ensureBatchOutSlice(p.Dst, bodyLen)
		inRaw := p.RawPacket
		if anyOverlap(work, inRaw) {
			cp := make([]byte, len(inRaw))
			copy(cp, inRaw)
			inRaw = cp
		}
		p.Dst = work
		savedRaw[i] = inRaw
		works[i] = work

		ctPlusPN := bodyLen - p.PNOffset
		jf := uint8(FPGAJobFlagQUIC1RTT)
		if ctPlusPN <= FPGAVIPMaxBytes {
			jf |= FPGAJobFlagVIP
		}
		jb := FPGAJob{
			KeyID:      c.evenSlot,
			Alg:        c.alg,
			Decrypt:    true,
			JobFlags:   jf,
			PNOffset:   uint8(p.PNOffset),
			ExpectedPN: uint32(p.ExpectedPN),
			Nonce:      c.baseIV,
			AAD:        inRaw[:p.PNOffset],
			Data:       inRaw[p.PNOffset:bodyLen],
			OutHeader:  work[:p.PNOffset],
			OutData:    work[p.PNOffset:bodyLen],
		}
		copy(jb.Tag[:], inRaw[bodyLen:])
		jobs = append(jobs, jb)
		jobMap = append(jobMap, i)
	}
	if len(jobs) == 0 {
		return nil
	}

	startGen := c.eng.reprogramGen.Load()
	err := c.eng.SubmitJobs(jobs)
	reprog := false
	if err != nil {
		reprog = c.eng.recoverOnJobStatusFail(startGen, false)
	}
	for k, idx := range jobMap {
		p := &pkts[idx]
		work := works[idx]
		bodyLen := len(work)
		if err == nil && jobs[k].Status == 0 {
			pnLen := int(work[0]&0x03) + 1
			hdrLen := p.PNOffset + pnLen
			if hdrLen > bodyLen {
				clear(work)
				p.Err = ErrAuthFailed
				continue
			}
			var truncPN uint64
			for i := 0; i < pnLen; i++ {
				truncPN = (truncPN << 8) | uint64(work[p.PNOffset+i])
			}
			p.OutHdr = work[:hdrLen]
			p.OutPayload = work[hdrLen:bodyLen]
			p.PacketNumber = DecodeQUICPacketNumber(p.ExpectedPN, truncPN, pnLen)
			p.Err = nil
			fpgaStats.quic1RTTHWPkts.Add(1)
			fpgaStats.quic1RTTHWBytes.Add(uint64(bodyLen))
		} else if err == nil && jobs[k].Status == 0x01 && !c.eng.recoverOnJobStatusFail(startGen, false) {
			clear(work)
			p.Err = ErrAuthFailed
		} else {
			_ = reprog
			p.OutHdr, p.OutPayload, p.PacketNumber, p.Err =
				c.unprotectSW(p.Dst[:0], savedRaw[idx], p.PNOffset, p.ExpectedPN)
		}
	}
	return nil
}
