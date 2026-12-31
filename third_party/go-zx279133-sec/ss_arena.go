// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/cipher"
	"encoding/binary"
	"io"
	"syscall"
	"unsafe"
)

const (
	// ssMaxTxBatchChunks is the maximum number of Shadowsocks chunks packed into
	// a single 64 KiB Arena slot TX batch (3 * 16383 = 49149 B -> 6 HW ops).
	ssMaxTxBatchChunks = 3
	// ssOpRegionBytes reserves 6 * 64 = 384 B (6 cachelines) at slot offset 0
	// for packed Op descriptors (ZX_SEC_BATCH_F_ARENA_OPS).
	ssOpRegionBytes = ssMaxTxBatchChunks * 2 * 64
	// ssRxScratchOff is a dedicated 64B cacheline for isolated 18B length-header
	// decryption in RX SUBMIT_BATCH(2) so header & payload never alias cachelines.
	ssRxScratchOff = 128
	// ssRxDataBase is the 64B-aligned start of raw ciphertext stream in an RX slot.
	ssRxDataBase = 192
	// ssHdrLen is 2B big-endian payload length + 16B GCM authentication tag.
	ssHdrLen = 2 + gcmTagSize
)

// SSIncreaseNonce increments a Shadowsocks 12-byte little-endian nonce in place.
func SSIncreaseNonce(nonce []byte) {
	for i := range nonce {
		nonce[i]++
		if nonce[i] != 0 {
			return
		}
	}
}

func align64(v uint32) uint32 {
	return (v + 63) &^ 63
}

// SSArenaWriter encrypts post-handshake Shadowsocks / Shadowsocks-2022 chunks
// inside a single borrowed 64 KiB Arena slot using SUBMIT_BATCH(2*k) (eliminating
// software AES-GCM on 2B length headers) and writes directly from the Arena to
// the underlying socket via non-blocking writev (eliminating the Arena->buf copy).
type SSArenaWriter struct {
	aead     cipher.AEAD
	maxChunk int
	overflow []byte
}

// NewSSArenaWriter creates an Arena-backed Shadowsocks chunk writer.
func NewSSArenaWriter(aead cipher.AEAD, maxChunk int) *SSArenaWriter {
	if maxChunk <= 0 || maxChunk > 0xFFFF {
		maxChunk = 0x3FFF
	}
	return &SSArenaWriter{
		aead:     aead,
		maxChunk: maxChunk,
	}
}

// WriteChunks encrypts src into one or more Shadowsocks AEAD chunks and writes
// them to dst. nonce must be a 12-byte slice (mutated in place). dstRaw may be
// nil if dst is not a syscall.Conn.
func (w *SSArenaWriter) WriteChunks(nonce []byte, src []byte, dst io.Writer, dstRaw syscall.RawConn) (int, error) {
	if len(src) == 0 {
		return 0, nil
	}
	if len(nonce) != gcmStandardNonceSz || w.aead == nil {
		return 0, ErrInvalidArg
	}
	if fpga := unwrapFPGAAEAD(w.aead); fpga != nil && !fpga.closed.Load() {
		if fpga.eng != nil && fpga.eng.arena != nil {
			return w.writeChunksPlatform(nonce, src, dst, dstRaw)
		}
		return w.writeChunksFPGA(fpga, nonce, src, dst)
	}
	return w.writeChunksPlatform(nonce, src, dst, dstRaw)
}


const fpgaSSMaxChunk = 1800

func (w *SSArenaWriter) writeChunksFPGA(fpga *fpgaAEAD, nonce []byte, src []byte, dst io.Writer) (int, error) {
	if fpga.eng == nil || fpga.eng.inCooldown() {
		return w.writeChunksSoftware(nonce, src, dst)
	}
	maxC := w.maxChunk
	if maxC <= 0 || maxC > fpgaSSMaxChunk {
		maxC = fpgaSSMaxChunk
	}
	written := 0
	var jobs [FPGARingWindow]FPGAJob
	var jobPayOff [FPGARingWindow]int
	var jobPayLen [FPGARingWindow]int

	for len(src) > 0 {
		var curNonce [12]byte
		copy(curNonce[:], nonce)

		rem := src
		nChunks := 0
		totalWire := 0
		for nChunks < FPGARingWindow && len(rem) > 0 {
			n := len(rem)
			if n > maxC {
				n = maxC
			}
			totalWire += ssHdrLen + n + FPGATagLen
			rem = rem[n:]
			nChunks++
		}
		if cap(w.overflow) < totalWire {
			w.overflow = make([]byte, totalWire)
		}
		outBuf := w.overflow[:totalWire]

		rem = src
		off := 0
		hwCnt := 0
		consumed := 0
		for cIdx := 0; cIdx < nChunks; cIdx++ {
			n := len(rem)
			if n > maxC {
				n = maxC
			}
			chunk := rem[:n]
			rem = rem[n:]
			consumed += n

			// 2B big-endian length header (<128B -> zero-syscall software AEAD)
			var lenHdr [2]byte
			binary.BigEndian.PutUint16(lenHdr[:], uint16(n))
			fpga.soft.Seal(outBuf[off:off], curNonce[:], lenHdr[:], nil)
			fpga.statsBucket().tx.recordSW(2, FallbackShortPayload)
			SSIncreaseNonce(curNonce[:])
			off += ssHdrLen

			if n >= fpga.minBytes {
				jb := &jobs[hwCnt]
				*jb = FPGAJob{
					KeyID:   fpga.slot,
					Alg:     fpga.alg,
					Decrypt: false,
					Data:    chunk,
					OutData: outBuf[off : off+n],
				}
				copy(jb.Nonce[:], curNonce[:])
				jobPayOff[hwCnt] = off
				jobPayLen[hwCnt] = n
				hwCnt++
			} else {
				fpga.soft.Seal(outBuf[off:off], curNonce[:], chunk, nil)
				fpga.statsBucket().tx.recordSW(n, FallbackShortPayload)
			}
			SSIncreaseNonce(curNonce[:])
			off += n + FPGATagLen
		}

		if hwCnt > 0 {
			if err := fpga.eng.SubmitJobs(jobs[:hwCnt]); err != nil {
				// Nonce was not mutated yet; complete remaining tail cleanly via fallback.
				nSw, swErr := w.writeChunksSoftware(nonce, src, dst)
				return written + nSw, swErr
			}
			for k := 0; k < hwCnt; k++ {
				if jobs[k].Status != 0 {
					nSw, swErr := w.writeChunksSoftware(nonce, src, dst)
					return written + nSw, swErr
				}
				tagPos := jobPayOff[k] + jobPayLen[k]
				copy(outBuf[tagPos:tagPos+FPGATagLen], jobs[k].OutTag[:])
				fpga.statsBucket().tx.recordHW(jobPayLen[k])
			}
		}

		copy(nonce, curNonce[:])
		if _, err := dst.Write(outBuf); err != nil {
			return written, err
		}
		written += consumed
		src = src[consumed:]
	}
	return written, nil
}

func (w *SSArenaWriter) writeChunksSoftware(nonce []byte, src []byte, dst io.Writer) (int, error) {
	written := 0
	for len(src) > 0 {
		n := len(src)
		if n > w.maxChunk {
			n = w.maxChunk
		}
		chunk := src[:n]
		src = src[n:]

		frameLen := ssHdrLen + n + gcmTagSize
		if cap(w.overflow) < frameLen {
			w.overflow = make([]byte, frameLen)
		}
		buf := w.overflow[:frameLen]
		binary.BigEndian.PutUint16(buf[:2], uint16(n))
		w.aead.Seal(buf[:0], nonce, buf[:2], nil)
		SSIncreaseNonce(nonce)
		w.aead.Seal(buf[ssHdrLen:ssHdrLen], nonce, chunk, nil)
		SSIncreaseNonce(nonce)

		if _, err := dst.Write(buf); err != nil {
			return written, err
		}
		written += n
	}
	return written, nil
}

// ssWriteSlotBatch packs up to ssMaxTxBatchChunks chunks from src into slotBuf,
// submits one SUBMIT_BATCH(2*k) ioctl, packs each 18B encrypted header directly
// ahead of its ciphertext payload, and returns the contiguous frame slices plus
// the number of plaintext bytes consumed from src.
//
// Caller's nonce is ONLY advanced on success. Each op resides on disjoint 64B
// cachelines so cached-arena DMA syncs never alias across ops.
func ssWriteSlotBatch(
	sessID uint32,
	nonce []byte,
	maxChunk int,
	src []byte,
	slotOff uint32,
	slotBuf []byte,
	submit arenaBatchSubmitFn,
	recordTelemetry bool,
	framesOut *[ssMaxTxBatchChunks][]byte,
) (consumed int, nFrames int, err error) {
	slotSize := uint32(len(slotBuf))
	if slotSize <= ssOpRegionBytes+256 || (slotOff&7) != 0 {
		return 0, 0, ErrInvalidArg
	}

	ops := unsafe.Slice((*Op)(unsafe.Pointer(&slotBuf[0])), ssMaxTxBatchChunks*2)
	var hOffs [ssMaxTxBatchChunks]uint32
	var pOffs [ssMaxTxBatchChunks]uint32
	var pLens [ssMaxTxBatchChunks]int

	var curNonce [gcmStandardNonceSz]byte
	copy(curNonce[:], nonce)

	cursor := uint32(ssOpRegionBytes)
	rem := src
	nChunks := 0

	for len(rem) > 0 && nChunks < ssMaxTxBatchChunks {
		pLen := len(rem)
		if pLen > maxChunk {
			pLen = maxChunk
		}
		if pLen > MaxDataLen-gcmTagSize {
			break
		}
		hOff := align64(cursor)
		// Place payload on the next 64B cacheline after the 18B header so:
		// 1. Header [hOff..hOff+18) and payload [pOff..pOff+pLen+16) never share a 64B line.
		// 2. After HW completes, copying 18B from [hOff:hOff+18] to [pOff-18:pOff]
		//    (hOff+46..hOff+64) is non-overlapping and makes the entire frame contiguous.
		pOff := hOff + 64
		nextCursor := align64(pOff + uint32(pLen+gcmTagSize))
		if nextCursor > slotSize {
			break
		}

		binary.BigEndian.PutUint16(slotBuf[hOff:hOff+2], uint16(pLen))
		copy(slotBuf[pOff:pOff+uint32(pLen)], rem[:pLen])

		opHdr := &ops[2*nChunks]
		*opHdr = Op{
			SessID:     sessID,
			Dir:        DirEncrypt,
			TagLen:     gcmTagSize,
			DataOff:    slotOff + hOff,
			PayloadLen: 2,
		}
		copy(opHdr.IV[:12], curNonce[:])
		SSIncreaseNonce(curNonce[:])

		opPay := &ops[2*nChunks+1]
		*opPay = Op{
			SessID:     sessID,
			Dir:        DirEncrypt,
			TagLen:     gcmTagSize,
			DataOff:    slotOff + pOff,
			PayloadLen: uint32(pLen),
		}
		copy(opPay.IV[:12], curNonce[:])
		SSIncreaseNonce(curNonce[:])

		hOffs[nChunks] = hOff
		pOffs[nChunks] = pOff
		pLens[nChunks] = pLen
		cursor = nextCursor
		rem = rem[pLen:]
		consumed += pLen
		nChunks++
	}

	if nChunks == 0 {
		return 0, 0, ErrInvalidArg
	}

	if err := submit(slotOff, slotBuf, nChunks*2); err != nil {
		return 0, 0, err
	}
	for i := 0; i < nChunks*2; i++ {
		if ops[i].Status != 0 {
			return 0, 0, ErrAuthFailed
		}
	}

	if recordTelemetry {
		sdkStats.batch.recordSubmit(nChunks * 2)
		for k := 0; k < nChunks; k++ {
			sdkStats.aesGCM.tx.recordHW(2)
			sdkStats.aesGCM.tx.recordHW(pLens[k])
		}
	}

	for k := 0; k < nChunks; k++ {
		hOff := hOffs[k]
		pOff := pOffs[k]
		copy(slotBuf[pOff-ssHdrLen:pOff], slotBuf[hOff:hOff+ssHdrLen])
		framesOut[k] = slotBuf[pOff-ssHdrLen : pOff+uint32(pLens[k]+gcmTagSize)]
	}
	copy(nonce, curNonce[:])
	return consumed, nChunks, nil
}

// SSArenaReader decrypts post-handshake Shadowsocks / Shadowsocks-2022 streams
// directly inside a borrowed 64 KiB Arena slot with pipelined SUBMIT_BATCH(2)
// (decrypting frame k's payload together with frame k+1's 2B length header in
// one ioctl, eliminating both inBuf->Arena copies and SW AES-GCM on headers).
//
// Idle connections hold 0 Arena slots: slots are acquired inside RawConn.Read
// only after netpoll reports the socket readable, and released before returning.
type SSArenaReader struct {
	aead          cipher.AEAD
	maxChunk      int
	rxStash       []byte
	plainStash    []byte
	hasPendingLen bool
	pendingLen    int
	swBuf         []byte
	directSWBuf   []byte
	pendingErr    error
	asyncRX       *fpgaAsyncRXSlot
	heldOutDev    *fpgaArenaDevice
	heldOutOff    uint32
	hasHeldOut    bool
}

// NewSSArenaReader creates an Arena-backed Shadowsocks chunk reader.
func NewSSArenaReader(aead cipher.AEAD, maxChunk int) *SSArenaReader {
	if maxChunk <= 0 || maxChunk > 0xFFFF {
		maxChunk = 0xFFFF
	}
	return &SSArenaReader{
		aead:     aead,
		maxChunk: maxChunk,
	}
}

// ReadInto reads and decrypts one or more Shadowsocks chunks into dst.
// nonce must be a 12-byte slice (mutated in place). srcRaw may be nil.
func (r *SSArenaReader) ReleaseHeldOutSlot() {
	if r.hasHeldOut {
		r.hasHeldOut = false
		if r.heldOutDev != nil {
			r.heldOutDev.ReleaseSlot(r.heldOutOff)
			r.heldOutDev = nil
		}
	}
}

func (r *SSArenaReader) Close() {
	if r != nil {
		r.closePlatform()
	}
}

func (r *SSArenaReader) ReadDirectSlice(nonce []byte, src io.Reader, srcRaw syscall.RawConn) ([]byte, bool, error) {
	r.ReleaseHeldOutSlot()
	if len(nonce) != gcmStandardNonceSz || r.aead == nil {
		return nil, false, ErrInvalidArg
	}
	if len(r.plainStash) > 0 {
		if cap(r.directSWBuf) < len(r.plainStash) {
			r.directSWBuf = make([]byte, len(r.plainStash))
		}
		n := copy(r.directSWBuf[:len(r.plainStash)], r.plainStash)
		r.plainStash = r.plainStash[:0]
		return r.directSWBuf[:n], false, nil
	}
	return r.readDirectPlatform(nonce, src, srcRaw)
}

func (r *SSArenaReader) ReadInto(nonce []byte, dst []byte, src io.Reader, srcRaw syscall.RawConn) (int, error) {
	r.ReleaseHeldOutSlot()
	if len(dst) == 0 {
		return 0, nil
	}
	if len(nonce) != gcmStandardNonceSz || r.aead == nil {
		return 0, ErrInvalidArg
	}
	if len(r.plainStash) > 0 {
		n := copy(dst, r.plainStash)
		if n == len(r.plainStash) {
			r.plainStash = r.plainStash[:0]
		} else {
			copy(r.plainStash, r.plainStash[n:])
			r.plainStash = r.plainStash[:len(r.plainStash)-n]
		}
		return n, nil
	}
	return r.readIntoPlatform(nonce, dst, src, srcRaw)
}

func (r *SSArenaReader) computeReadTarget(dstLen int, slotCap int) int {
	if slotCap <= 0 {
		return 0
	}
	if r.hasPendingLen && r.pendingLen > 0 {
		pLen := r.pendingLen
		firstNeed := pLen + gcmTagSize
		frameSize := ssHdrLen + pLen + gcmTagSize
		if firstNeed >= slotCap {
			return slotCap
		}
		maxByDst := dstLen / pLen
		if maxByDst < 1 {
			maxByDst = 1
		}
		maxBySlot := 1 + (slotCap-firstNeed-ssHdrLen)/frameSize
		if maxBySlot < 1 {
			maxBySlot = 1
		}
		k := maxByDst
		if maxBySlot < k {
			k = maxBySlot
		}
		want := firstNeed + (k-1)*frameSize + ssHdrLen
		if want > slotCap {
			want = firstNeed + (k-1)*frameSize
		}
		if want > slotCap {
			want = slotCap
		}
		return want
	}
	// First read before knowing remote chunk size: aim to hold 2*16K chunks + next hdr.
	want := dstLen + 128
	if want < 16435 {
		want = 16435
	}
	if dstLen >= 32768 && want < 32852 {
		want = 32852
	}
	if want > slotCap {
		want = slotCap
	}
	return want
}

func (r *SSArenaReader) hasCompleteWork() bool {
	if r.hasPendingLen {
		return len(r.rxStash) >= r.pendingLen+gcmTagSize
	}
	return len(r.rxStash) >= ssHdrLen
}

func (r *SSArenaReader) saveRxStash(rem []byte) {
	if len(rem) == 0 {
		r.rxStash = r.rxStash[:0]
		return
	}
	if cap(r.rxStash) < len(rem) {
		r.rxStash = make([]byte, len(rem))
	} else {
		r.rxStash = r.rxStash[:len(rem)]
	}
	copy(r.rxStash, rem)
}

func (r *SSArenaReader) savePlainStash(rem []byte) {
	if len(rem) == 0 {
		return
	}
	if cap(r.plainStash) < len(rem) {
		r.plainStash = make([]byte, len(rem))
	} else {
		r.plainStash = r.plainStash[:len(rem)]
	}
	copy(r.plainStash, rem)
}

// decodeSlotFrames decrypts as many complete Shadowsocks chunks as fit from
// slotBuf[ssRxDataBase : ssRxDataBase+total] directly into dst, using pipelined
// SUBMIT_BATCH(2) to decrypt frame k's payload + frame k+1's 18B header together.
// Any leftover undecoded bytes are saved into r.rxStash.
func (r *SSArenaReader) decodeSlotFrames(
	sessID uint32,
	sw cipher.AEAD,
	nonce []byte,
	dst []byte,
	slotOff uint32,
	slotBuf []byte,
	total int,
	submit arenaBatchSubmitFn,
	recordTelemetry bool,
	largeFn func(pos, end uint32) (int, bool, error),
) (outN int, err error) {
	ops := unsafe.Slice((*Op)(unsafe.Pointer(&slotBuf[0])), 2)
	pos := uint32(ssRxDataBase)
	end := uint32(ssRxDataBase + total)

	for {
		if !r.hasPendingLen {
			if end-pos < ssHdrLen {
				break
			}
			// Isolated 18B length header decrypt at dedicated cacheline ssRxScratchOff (128).
			copy(slotBuf[ssRxScratchOff:ssRxScratchOff+ssHdrLen], slotBuf[pos:pos+ssHdrLen])
			ops[0] = Op{
				SessID:     sessID,
				Dir:        DirDecrypt,
				TagLen:     gcmTagSize,
				DataOff:    slotOff + ssRxScratchOff,
				PayloadLen: 2,
			}
			copy(ops[0].IV[:12], nonce)
			if subErr := submit(slotOff, slotBuf, 1); subErr != nil {
				if _, swErr := sw.Open(slotBuf[ssRxScratchOff:ssRxScratchOff], nonce, slotBuf[ssRxScratchOff:ssRxScratchOff+ssHdrLen], nil); swErr != nil {
					return outN, ErrAuthFailed
				}
				if recordTelemetry {
					sdkStats.aesGCM.rx.recordSW(2, FallbackIOCTLErr)
				}
			} else {
				if ops[0].Status != 0 {
					return outN, ErrAuthFailed
				}
				if recordTelemetry {
					sdkStats.aesGCM.rx.recordHW(2)
				}
			}
			SSIncreaseNonce(nonce)
			pLen := int(binary.BigEndian.Uint16(slotBuf[ssRxScratchOff : ssRxScratchOff+2]))
			if pLen > r.maxChunk {
				return outN, ErrInvalidArg
			}
			pos += ssHdrLen
			r.pendingLen = pLen
			r.hasPendingLen = true
		}

		pLen := r.pendingLen
		need := uint32(pLen + gcmTagSize)
		if end-pos < need {
			if outN == 0 && largeFn != nil && need > uint32(len(slotBuf)-ssRxDataBase) {
				if ln, handled, lerr := largeFn(pos, end); handled {
					return ln, lerr
				}
			}
			break
		}
		// Avoid overflowing dst into plainStash once we already produced >= 1 frame.
		if outN > 0 && len(dst)-outN < pLen {
			break
		}

		nextPos := pos + need
		if pLen == 0 {
			// 0-byte GMAC-only payload must run in software.
			if _, swErr := sw.Open(nil, nonce, slotBuf[pos:nextPos], nil); swErr != nil {
				return outN, ErrAuthFailed
			}
			if recordTelemetry {
				sdkStats.aesGCM.rx.recordSW(0, FallbackShortPayload)
			}
			SSIncreaseNonce(nonce)
			pos = nextPos
			r.hasPendingLen = false
			continue
		}

		// Pipeline next frame's 18B header in SUBMIT_BATCH(2) whenever it is already in slotBuf.
		pipeNextHdr := (end - nextPos) >= ssHdrLen
		var n0, n1 [gcmStandardNonceSz]byte
		copy(n0[:], nonce)
		ops[0] = Op{
			SessID:     sessID,
			Dir:        DirDecrypt,
			TagLen:     gcmTagSize,
			DataOff:    slotOff + pos,
			PayloadLen: uint32(pLen),
		}
		copy(ops[0].IV[:12], n0[:])

		opCount := 1
		if pipeNextHdr {
			copy(n1[:], n0[:])
			SSIncreaseNonce(n1[:])
			copy(slotBuf[ssRxScratchOff:ssRxScratchOff+ssHdrLen], slotBuf[nextPos:nextPos+ssHdrLen])
			ops[1] = Op{
				SessID:     sessID,
				Dir:        DirDecrypt,
				TagLen:     gcmTagSize,
				DataOff:    slotOff + ssRxScratchOff,
				PayloadLen: 2,
			}
			copy(ops[1].IV[:12], n1[:])
			opCount = 2
		}

		if subErr := submit(slotOff, slotBuf, opCount); subErr != nil {
			// Software fallback on transient ioctl error.
			if _, swErr := sw.Open(slotBuf[pos:pos], n0[:], slotBuf[pos:nextPos], nil); swErr != nil {
				return outN, ErrAuthFailed
			}
			if recordTelemetry {
				sdkStats.aesGCM.rx.recordSW(pLen, FallbackIOCTLErr)
			}
			pipeNextHdr = false
		} else {
			if ops[0].Status != 0 {
				return outN, ErrAuthFailed
			}
			if recordTelemetry {
				if opCount == 2 {
					sdkStats.batch.recordSubmit(2)
				}
				sdkStats.aesGCM.rx.recordHW(pLen)
			}
			if pipeNextHdr {
				if ops[1].Status != 0 {
					return outN, ErrAuthFailed
				}
				if recordTelemetry {
					sdkStats.aesGCM.rx.recordHW(2)
				}
			}
		}

		// Copy decrypted plaintext straight from Arena into caller dst.
		copied := copy(dst[outN:], slotBuf[pos:pos+uint32(pLen)])
		outN += copied
		if copied < pLen {
			r.savePlainStash(slotBuf[pos+uint32(copied) : pos+uint32(pLen)])
		}

		SSIncreaseNonce(nonce)
		if pipeNextHdr {
			SSIncreaseNonce(nonce)
			nextLen := int(binary.BigEndian.Uint16(slotBuf[ssRxScratchOff : ssRxScratchOff+2]))
			if nextLen > r.maxChunk {
				r.hasPendingLen = false
				return outN, ErrInvalidArg
			}
			pos = nextPos + ssHdrLen
			r.pendingLen = nextLen
			r.hasPendingLen = true
		} else {
			pos = nextPos
			r.hasPendingLen = false
		}

		if outN >= len(dst) {
			break
		}
	}

	r.saveRxStash(slotBuf[pos:end])
	return outN, nil
}

func (r *SSArenaReader) readIntoSoftware(nonce []byte, dst []byte, src io.Reader) (int, error) {
	readExact := func(need int) ([]byte, error) {
		if len(r.rxStash) < need {
			if cap(r.rxStash) < need {
				nb := make([]byte, len(r.rxStash), need)
				copy(nb, r.rxStash)
				r.rxStash = nb
			}
			oldLen := len(r.rxStash)
			r.rxStash = r.rxStash[:need]
			n, err := io.ReadFull(src, r.rxStash[oldLen:need])
			if err != nil {
				r.rxStash = r.rxStash[:oldLen+n]
				return nil, err
			}
		}
		out := r.rxStash[:need]
		return out, nil
	}
	consumeStash := func(n int) {
		rem := len(r.rxStash) - n
		if rem > 0 {
			copy(r.rxStash[:rem], r.rxStash[n:])
		}
		r.rxStash = r.rxStash[:rem]
	}

	for {
		if !r.hasPendingLen {
			hdr, err := readExact(ssHdrLen)
			if err != nil {
				return 0, err
			}
			var dec [2]byte
			if _, err := r.aead.Open(dec[:0], nonce, hdr, nil); err != nil {
				return 0, ErrAuthFailed
			}
			SSIncreaseNonce(nonce)
			consumeStash(ssHdrLen)
			pLen := int(binary.BigEndian.Uint16(dec[:]))
			if pLen > r.maxChunk {
				return 0, ErrInvalidArg
			}
			r.pendingLen = pLen
			r.hasPendingLen = true
		}

		pLen := r.pendingLen
		need := pLen + gcmTagSize
		ct, err := readExact(need)
		if err != nil {
			return 0, err
		}
		if pLen == 0 {
			if _, err := r.aead.Open(nil, nonce, ct, nil); err != nil {
				return 0, ErrAuthFailed
			}
			SSIncreaseNonce(nonce)
			consumeStash(need)
			r.hasPendingLen = false
			continue
		}
		if len(dst) >= pLen {
			plain, err := r.aead.Open(dst[:0], nonce, ct, nil)
			if err != nil {
				return 0, ErrAuthFailed
			}
			SSIncreaseNonce(nonce)
			consumeStash(need)
			r.hasPendingLen = false
			return len(plain), nil
		}
		if cap(r.swBuf) < pLen {
			r.swBuf = make([]byte, pLen)
		}
		plain, err := r.aead.Open(r.swBuf[:0], nonce, ct, nil)
		if err != nil {
			return 0, ErrAuthFailed
		}
		SSIncreaseNonce(nonce)
		consumeStash(need)
		r.hasPendingLen = false
		n := copy(dst, plain)
		if n < len(plain) {
			r.savePlainStash(plain[n:])
		}
		return n, nil
	}
}

// IsFPGA reports whether this reader is bound to an active Artix-7 FPGA AEAD.
func (r *SSArenaReader) IsFPGA() bool {
	if r == nil || r.aead == nil {
		return false
	}
	fpga := unwrapFPGAAEAD(r.aead)
	return fpga != nil && !fpga.closed.Load()
}
