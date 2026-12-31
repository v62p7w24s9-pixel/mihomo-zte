// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"encoding/binary"
	"io"
	"sync"
)

const (
	fpgaArenaSmallBypassBytes = 256
	fpgaArenaMinHWBytes       = 64
	fpgaArenaMaxSSChunks      = 64
)

type fpgaCoalItem struct {
	job  FPGAJob
	err  error
	done chan struct{}
}

var fpgaCoalPool = sync.Pool{
	New: func() any {
		return &fpgaCoalItem{done: make(chan struct{}, 1)}
	},
}

func (e *FPGAEngine) submitArenaCoalesced(job *FPGAJob) error {
	if e == nil || e.arena == nil {
		return ErrUnavailable
	}
	if e.inCooldown() {
		return ErrUnavailable
	}

	e.coalMu.Lock()
	if e.coalLeader {
		it := fpgaCoalPool.Get().(*fpgaCoalItem)
		it.job = *job
		it.err = nil
		e.coalQueue = append(e.coalQueue, it)
		e.coalMu.Unlock()

		<-it.done
		*job = it.job
		err := it.err
		it.job = FPGAJob{}
		fpgaCoalPool.Put(it)
		return err
	}
	e.coalLeader = true
	e.arenaBusy.Add(1)
	e.coalMu.Unlock()

	defer func() {
		e.arenaBusy.Add(-1)
	}()

	leadErr := e.runArenaLeaderBatch(job)

	for {
		e.coalMu.Lock()
		if len(e.coalQueue) == 0 {
			e.coalLeader = false
			e.coalMu.Unlock()
			return leadErr
		}
		nextLead := e.coalQueue[0]
		copy(e.coalQueue, e.coalQueue[1:])
		e.coalQueue[len(e.coalQueue)-1] = nil
		e.coalQueue = e.coalQueue[:len(e.coalQueue)-1]
		e.coalMu.Unlock()

		nextLead.err = e.runArenaLeaderBatch(&nextLead.job)
		nextLead.done <- struct{}{}
	}
}

func (e *FPGAEngine) runArenaLeaderBatch(first *FPGAJob) error {
	slotOff, slotBuf, ok := e.arena.TryAcquireSlot()
	if !ok {
		return ErrUnavailable
	}
	defer e.arena.ReleaseSlot(slotOff)

	slotCap := len(slotBuf)
	need0 := len(first.AAD) + len(first.Data)
	if need0 > slotCap {
		return ErrInvalidArg
	}

	var batch [32]*fpgaCoalItem
	var descs [32]fpgaKernelJobDesc
	var dataOffs [32]int

	off := 0
	aadOff0 := uint32(0)
	if len(first.AAD) > 0 {
		aadOff0 = slotOff + uint32(off)
		copy(slotBuf[off:off+len(first.AAD)], first.AAD)
		off += len(first.AAD)
	}
	inOff0 := slotOff + uint32(off)
	dataOffs[0] = off
	if len(first.Data) > 0 {
		copy(slotBuf[off:off+len(first.Data)], first.Data)
		off += len(first.Data)
	}
	descs[0] = fpgaKernelJobDesc{
		AADOff:  aadOff0,
		InOff:   inOff0,
		OutOff:  inOff0,
		KeyID:   first.KeyID,
		AADLen:  uint16(len(first.AAD)),
		DataLen: uint16(len(first.Data)),
		Alg:     first.Alg,
	}
	if first.Decrypt {
		descs[0].Decrypt = 1
		descs[0].Tag = first.Tag
	}
	copy(descs[0].Nonce[:], first.Nonce[:])

	cnt := 1
	e.coalMu.Lock()
	for len(e.coalQueue) > 0 && cnt < len(descs) {
		cand := e.coalQueue[0]
		cNeed := len(cand.job.AAD) + len(cand.job.Data)
		if off+cNeed > slotCap {
			break
		}
		e.coalQueue = e.coalQueue[1:]
		batch[cnt] = cand

		var aOff uint32
		if len(cand.job.AAD) > 0 {
			aOff = slotOff + uint32(off)
			copy(slotBuf[off:off+len(cand.job.AAD)], cand.job.AAD)
			off += len(cand.job.AAD)
		}
		dOff := slotOff + uint32(off)
		dataOffs[cnt] = off
		if len(cand.job.Data) > 0 {
			copy(slotBuf[off:off+len(cand.job.Data)], cand.job.Data)
			off += len(cand.job.Data)
		}
		descs[cnt] = fpgaKernelJobDesc{
			AADOff:  aOff,
			InOff:   dOff,
			OutOff:  dOff,
			KeyID:   cand.job.KeyID,
			AADLen:  uint16(len(cand.job.AAD)),
			DataLen: uint16(len(cand.job.Data)),
			Alg:     cand.job.Alg,
		}
		if cand.job.Decrypt {
			descs[cnt].Decrypt = 1
			descs[cnt].Tag = cand.job.Tag
		}
		copy(descs[cnt].Nonce[:], cand.job.Nonce[:])
		cnt++
	}
	e.coalMu.Unlock()

	err := e.arena.SubmitDescs(descs[:cnt])
	if err != nil {
		e.recordWindowError()
		for i := 1; i < cnt; i++ {
			batch[i].err = err
			batch[i].done <- struct{}{}
		}
		return err
	}

	e.recordWindowSuccess(1, cnt, cnt)

	first.Status = descs[0].Status
	if first.Status == 0 {
		if len(first.Data) > 0 && len(first.OutData) >= len(first.Data) {
			copy(first.OutData[:len(first.Data)], slotBuf[dataOffs[0]:dataOffs[0]+len(first.Data)])
		}
		if !first.Decrypt {
			first.OutTag = descs[0].Tag
		}
	}

	for i := 1; i < cnt; i++ {
		it := batch[i]
		it.job.Status = descs[i].Status
		if it.job.Status == 0 {
			dLen := len(it.job.Data)
			if dLen > 0 && len(it.job.OutData) >= dLen {
				copy(it.job.OutData[:dLen], slotBuf[dataOffs[i]:dataOffs[i]+dLen])
			}
			if !it.job.Decrypt {
				it.job.OutTag = descs[i].Tag
			}
		}
		it.err = nil
		it.done <- struct{}{}
	}
	return nil
}

func (e *FPGAEngine) submitJobsViaArena(jobs []FPGAJob) error {
	slotOff, slotBuf, ok := e.arena.TryAcquireSlot()
	if !ok {
		return ErrUnavailable
	}
	defer e.arena.ReleaseSlot(slotOff)

	slotCap := len(slotBuf)
	var descs [fpgaArenaMaxSSChunks]fpgaKernelJobDesc
	var dataOffs [fpgaArenaMaxSSChunks]int

	idx := 0
	for idx < len(jobs) {
		off := 0
		cnt := 0
		start := idx
		for idx < len(jobs) && cnt < len(descs) {
			j := &jobs[idx]
			need := len(j.AAD) + len(j.Data)
			if need > slotCap {
				return ErrInvalidArg
			}
			if cnt > 0 && off+need > slotCap {
				break
			}
			var aOff uint32
			if len(j.AAD) > 0 {
				aOff = slotOff + uint32(off)
				copy(slotBuf[off:off+len(j.AAD)], j.AAD)
				off += len(j.AAD)
			}
			dOff := slotOff + uint32(off)
			dataOffs[cnt] = off
			if len(j.Data) > 0 {
				copy(slotBuf[off:off+len(j.Data)], j.Data)
				off += len(j.Data)
			}
			descs[cnt] = fpgaKernelJobDesc{
				AADOff:  aOff,
				InOff:   dOff,
				OutOff:  dOff,
				KeyID:   j.KeyID,
				AADLen:  uint16(len(j.AAD)),
				DataLen: uint16(len(j.Data)),
				Alg:     j.Alg,
			}
			if j.Decrypt {
				descs[cnt].Decrypt = 1
				descs[cnt].Tag = j.Tag
			}
			copy(descs[cnt].Nonce[:], j.Nonce[:])
			cnt++
			idx++
		}
		if err := e.arena.SubmitDescs(descs[:cnt]); err != nil {
			e.recordWindowError()
			return err
		}
		e.recordWindowSuccess(1, cnt, cnt)
		for k := 0; k < cnt; k++ {
			j := &jobs[start+k]
			j.Status = descs[k].Status
			if j.Status == 0 {
				if len(j.Data) > 0 && len(j.OutData) >= len(j.Data) {
					copy(j.OutData[:len(j.Data)], slotBuf[dataOffs[k]:dataOffs[k]+len(j.Data)])
				}
				if !j.Decrypt {
					j.OutTag = descs[k].Tag
				}
			}
		}
	}
	return nil
}

// encodeFPGASlotChunks encrypts 1..64 Shadowsocks chunks (each up to 16,383B)
// contiguously inside a borrowed 64 KiB Arena slot in ONE SubmitDescs ioctl.
func encodeFPGASlotChunks(
	fpga *fpgaAEAD,
	nonce []byte,
	maxChunk int,
	src []byte,
	slotOff uint32,
	slotBuf []byte,
) (consumed int, wireBytes int, err error) {
	maxHW := fpga.eng.maxJobDataLen()
	if maxChunk <= 0 || maxChunk > 0x3fff {
		maxChunk = 0x3fff
	}
	if maxChunk > maxHW {
		maxChunk = maxHW
	}

	var curNonce [12]byte
	copy(curNonce[:], nonce)

	var descs [fpgaArenaMaxSSChunks]fpgaKernelJobDesc
	var tagPos [fpgaArenaMaxSSChunks]int
	var payLens [fpgaArenaMaxSSChunks]int
	hwCnt := 0

	slotCap := len(slotBuf)
	off := 0
	rem := src
	nChunks := 0

	for len(rem) > 0 && nChunks < fpgaArenaMaxSSChunks {
		n := len(rem)
		if n > maxChunk {
			n = maxChunk
		}
		wireNeed := ssHdrLen + n + FPGATagLen
		if off+wireNeed > slotCap {
			break
		}
		chunk := rem[:n]
		rem = rem[n:]
		consumed += n
		nChunks++

		var lenHdr [2]byte
		binary.BigEndian.PutUint16(lenHdr[:], uint16(n))
		fpga.soft.Seal(slotBuf[off:off], curNonce[:], lenHdr[:], nil)
		fpga.statsBucket().tx.recordSW(2, FallbackShortPayload)
		SSIncreaseNonce(curNonce[:])
		off += ssHdrLen

		if n >= fpgaArenaMinHWBytes {
			copy(slotBuf[off:off+n], chunk)
			pOff := slotOff + uint32(off)
			descs[hwCnt] = fpgaKernelJobDesc{
				InOff:   pOff,
				OutOff:  pOff,
				KeyID:   fpga.slot,
				DataLen: uint16(n),
				Alg:     fpga.alg,
				Decrypt: 0,
			}
			copy(descs[hwCnt].Nonce[:], curNonce[:])
			tagPos[hwCnt] = off + n
			payLens[hwCnt] = n
			hwCnt++
		} else {
			fpga.soft.Seal(slotBuf[off:off], curNonce[:], chunk, nil)
			fpga.statsBucket().tx.recordSW(n, FallbackShortPayload)
		}
		SSIncreaseNonce(curNonce[:])
		off += n + FPGATagLen
	}

	if nChunks == 0 {
		return 0, 0, ErrInvalidArg
	}

	if hwCnt > 0 {
		startGen := fpga.eng.reprogramGen.Load()
		fpga.eng.arenaBusy.Add(1)
		subErr := fpga.eng.arena.SubmitDescs(descs[:hwCnt])
		fpga.eng.arenaBusy.Add(-1)
		if subErr != nil {
			fpga.eng.recordWindowError()
			return 0, 0, subErr
		}
		fpga.eng.recordWindowSuccess(1, hwCnt, hwCnt)
		for k := 0; k < hwCnt; k++ {
			if descs[k].Status != 0 {
				_ = fpga.eng.recoverOnJobStatusFail(startGen, true)
				return 0, 0, ErrUnavailable
			}
			tp := tagPos[k]
			copy(slotBuf[tp:tp+FPGATagLen], descs[k].Tag[:])
			fpga.statsBucket().tx.recordHW(payLens[k])
		}
	}

	copy(nonce, curNonce[:])
	return consumed, off, nil
}

type fpgaPlannedSSChunk struct {
	pos   int
	pLen  int
	nonce [12]byte
}

// decodeFPGASlotFrames performs 18B length-header lookahead across all complete
// Shadowsocks chunks in slotBuf[:total] (from 64x small chunks up to 3x 16,383B
// chunks) and decrypts ALL payloads in ONE single SubmitDescs ioctl.
func (r *SSArenaReader) decodeFPGASlotFrames(
	fpga *fpgaAEAD,
	nonce []byte,
	dst []byte,
	slotOff uint32,
	slotBuf []byte,
	total int,
) (int, error) {
	maxHW := fpga.eng.maxJobDataLen()

	var scanNonce [12]byte
	copy(scanNonce[:], nonce)
	pos := 0
	hasPend := r.hasPendingLen
	pendLen := r.pendingLen

	finalNonce := scanNonce
	finalPos := 0
	finalHasPend := hasPend
	finalPendLen := pendLen

	var chunks [fpgaArenaMaxSSChunks]fpgaPlannedSSChunk
	nChunks := 0
	plannedPlain := 0

	for nChunks < fpgaArenaMaxSSChunks {
		if !hasPend {
			if total-pos < ssHdrLen {
				break
			}
			var hdrDec [2]byte
			if _, err := fpga.soft.Open(hdrDec[:0], scanNonce[:], slotBuf[pos:pos+ssHdrLen], nil); err != nil {
				if nChunks == 0 {
					return 0, ErrAuthFailed
				}
				break
			}
			pLen := int(binary.BigEndian.Uint16(hdrDec[:]))
			if pLen > r.maxChunk || pLen > maxHW {
				if nChunks == 0 {
					if pLen > r.maxChunk {
						return 0, ErrInvalidArg
					}
					break
				}
				break
			}
			fpga.statsBucket().rx.recordSW(2, FallbackShortPayload)
			SSIncreaseNonce(scanNonce[:])
			pos += ssHdrLen
			hasPend = true
			pendLen = pLen
			finalNonce = scanNonce
			finalPos = pos
			finalHasPend = true
			finalPendLen = pendLen
		}

		need := pendLen + FPGATagLen
		if total-pos < need {
			break
		}
		if nChunks > 0 && len(dst)-plannedPlain < pendLen {
			break
		}

		chunks[nChunks] = fpgaPlannedSSChunk{
			pos:   pos,
			pLen:  pendLen,
			nonce: scanNonce,
		}
		SSIncreaseNonce(scanNonce[:])
		pos += need
		plannedPlain += pendLen
		hasPend = false

		finalNonce = scanNonce
		finalPos = pos
		finalHasPend = false
		finalPendLen = 0
		nChunks++

		if plannedPlain >= len(dst) {
			break
		}
	}

	if nChunks == 0 {
		copy(nonce, finalNonce[:])
		r.hasPendingLen = finalHasPend
		r.pendingLen = finalPendLen
		r.saveRxStash(slotBuf[finalPos:total])
		return 0, nil
	}

	// Adaptive fast-bypass: single isolated small packet (<256B) when FPGA queue is idle
	// executes inline in L1 cache (~1.0us, zero ioctl syscall!).
	useSWBypass := (nChunks == 1 && chunks[0].pLen < fpgaArenaSmallBypassBytes &&
		fpga.eng.arenaBusy.Load() == 0)
	var failedMask [fpgaArenaMaxSSChunks]bool

	if !useSWBypass {
		var descs [fpgaArenaMaxSSChunks]fpgaKernelJobDesc
		var descChunkIdx [fpgaArenaMaxSSChunks]int
		hwCnt := 0

		for i := 0; i < nChunks; i++ {
			c := &chunks[i]
			if c.pLen == 0 {
				continue
			}
			pOff := slotOff + uint32(c.pos)
			descs[hwCnt] = fpgaKernelJobDesc{
				InOff:   pOff,
				OutOff:  pOff,
				KeyID:   fpga.slot,
				DataLen: uint16(c.pLen),
				Alg:     fpga.alg,
				Decrypt: 1,
				Nonce:   c.nonce,
			}
			copy(descs[hwCnt].Tag[:], slotBuf[c.pos+c.pLen:c.pos+c.pLen+FPGATagLen])
			descChunkIdx[hwCnt] = i
			hwCnt++
		}

		if hwCnt > 0 {
			startGen := fpga.eng.reprogramGen.Load()
			fpga.eng.arenaBusy.Add(1)
			subErr := fpga.eng.arena.SubmitDescs(descs[:hwCnt])
			fpga.eng.arenaBusy.Add(-1)
			if subErr != nil {
				fpga.eng.recordWindowError()
				return 0, subErr
			}
			fpga.eng.recordWindowSuccess(1, hwCnt, hwCnt)
			anyFail := false
			for k := 0; k < hwCnt; k++ {
				if descs[k].Status != 0 {
					failedMask[descChunkIdx[k]] = true
					anyFail = true
				} else {
					fpga.statsBucket().rx.recordHW(chunks[descChunkIdx[k]].pLen)
				}
			}
			if anyFail && !fpga.eng.recoverOnJobStatusFail(startGen, false) {
				return 0, ErrAuthFailed
			}
		}
	}

	outN := 0
	for i := 0; i < nChunks; i++ {
		c := &chunks[i]
		if c.pLen == 0 {
			if _, err := fpga.soft.Open(nil, c.nonce[:], slotBuf[c.pos:c.pos+FPGATagLen], nil); err != nil {
				return outN, ErrAuthFailed
			}
			fpga.statsBucket().rx.recordSW(0, FallbackShortPayload)
			continue
		}
		var plain []byte
		if useSWBypass || failedMask[i] {
			var err error
			plain, err = fpga.soft.Open(slotBuf[c.pos:c.pos], c.nonce[:], slotBuf[c.pos:c.pos+c.pLen+FPGATagLen], nil)
			if err != nil {
				return outN, ErrAuthFailed
			}
			fpga.statsBucket().rx.recordSW(c.pLen, FallbackShortPayload)
		} else {
			plain = slotBuf[c.pos : c.pos+c.pLen]
		}

		copied := copy(dst[outN:], plain)
		outN += copied
		if copied < len(plain) {
			r.savePlainStash(plain[copied:])
		}
	}

	copy(nonce, finalNonce[:])
	r.hasPendingLen = finalHasPend
	r.pendingLen = finalPendLen
	r.saveRxStash(slotBuf[finalPos:total])
	return outN, nil
}

// readIntoFPGATransport provides multi-chunk header-lookahead batching even when
// running over the fallback AF_PACKET transport (e.g. mock transport unit tests).
func (r *SSArenaReader) readIntoFPGATransport(fpga *fpgaAEAD, nonce []byte, dst []byte, src io.Reader) (int, error) {
	if fpga.eng == nil || fpga.eng.inCooldown() {
		return r.readIntoSoftware(nonce, dst, src)
	}
	maxHW := fpga.eng.maxJobDataLen()
	for !r.hasCompleteWork() {
		if cap(r.swBuf) < 32768 {
			r.swBuf = make([]byte, 32768)
		}
		n, err := src.Read(r.swBuf[:32768])
		if n > 0 {
			r.rxStash = append(r.rxStash, r.swBuf[:n]...)
			if !r.hasPendingLen && len(r.rxStash) >= ssHdrLen {
				break
			}
		}
		if err != nil {
			if len(r.rxStash) > 0 && r.hasCompleteWork() {
				break
			}
			if err == io.EOF && (len(r.rxStash) > 0 || r.hasPendingLen) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
	}
	if r.hasPendingLen && r.pendingLen > maxHW {
		return r.readIntoSoftware(nonce, dst, src)
	}

	buf := r.rxStash
	total := len(buf)

	var scanNonce [12]byte
	copy(scanNonce[:], nonce)
	pos := 0
	hasPend := r.hasPendingLen
	pendLen := r.pendingLen
	finalNonce := scanNonce
	finalPos := 0
	finalHasPend := hasPend
	finalPendLen := pendLen

	var chunks [16]fpgaPlannedSSChunk
	nChunks := 0
	plannedPlain := 0

	for nChunks < len(chunks) {
		if !hasPend {
			if total-pos < ssHdrLen {
				break
			}
			var hdrDec [2]byte
			if _, err := fpga.soft.Open(hdrDec[:0], scanNonce[:], buf[pos:pos+ssHdrLen], nil); err != nil {
				if nChunks == 0 {
					return 0, ErrAuthFailed
				}
				break
			}
			pLen := int(binary.BigEndian.Uint16(hdrDec[:]))
			if pLen > r.maxChunk {
				if nChunks == 0 {
					return 0, ErrInvalidArg
				}
				break
			}
			if pLen > maxHW {
				break
			}
			fpga.statsBucket().rx.recordSW(2, FallbackShortPayload)
			SSIncreaseNonce(scanNonce[:])
			pos += ssHdrLen
			hasPend = true
			pendLen = pLen
			finalNonce = scanNonce
			finalPos = pos
			finalHasPend = true
			finalPendLen = pendLen
		}
		need := pendLen + FPGATagLen
		if total-pos < need {
			break
		}
		if nChunks > 0 && len(dst)-plannedPlain < pendLen {
			break
		}
		chunks[nChunks] = fpgaPlannedSSChunk{pos: pos, pLen: pendLen, nonce: scanNonce}
		SSIncreaseNonce(scanNonce[:])
		pos += need
		plannedPlain += pendLen
		hasPend = false
		finalNonce = scanNonce
		finalPos = pos
		finalHasPend = false
		finalPendLen = 0
		nChunks++
		if plannedPlain >= len(dst) {
			break
		}
	}

	if nChunks == 0 {
		copy(nonce, finalNonce[:])
		r.hasPendingLen = finalHasPend
		r.pendingLen = finalPendLen
		if finalPos > 0 {
			rem := total - finalPos
			copy(r.rxStash[:rem], r.rxStash[finalPos:total])
			r.rxStash = r.rxStash[:rem]
		}
		return r.readIntoSoftware(nonce, dst, src)
	}

	var jobs [16]FPGAJob
	var jobChunk [16]int
	hwCnt := 0
	for i := 0; i < nChunks; i++ {
		c := &chunks[i]
		if c.pLen >= fpga.minBytes {
			jobs[hwCnt] = FPGAJob{
				KeyID:   fpga.slot,
				Alg:     fpga.alg,
				Decrypt: true,
				Nonce:   c.nonce,
				Data:    buf[c.pos : c.pos+c.pLen],
				OutData: buf[c.pos : c.pos+c.pLen],
			}
			copy(jobs[hwCnt].Tag[:], buf[c.pos+c.pLen:c.pos+c.pLen+FPGATagLen])
			jobChunk[hwCnt] = i
			hwCnt++
		}
	}
	var trFailed [16]bool
	if hwCnt > 0 {
		startGen := fpga.eng.reprogramGen.Load()
		if err := fpga.eng.SubmitJobs(jobs[:hwCnt]); err != nil {
			return r.readIntoSoftware(nonce, dst, src)
		}
		anyFail := false
		for k := 0; k < hwCnt; k++ {
			if jobs[k].Status != 0 {
				trFailed[jobChunk[k]] = true
				anyFail = true
			} else {
				fpga.statsBucket().rx.recordHW(chunks[jobChunk[k]].pLen)
			}
		}
		if anyFail && !fpga.eng.recoverOnJobStatusFail(startGen, false) {
			return 0, ErrAuthFailed
		}
	}

	outN := 0
	for i := 0; i < nChunks; i++ {
		c := &chunks[i]
		var plain []byte
		if c.pLen < fpga.minBytes || trFailed[i] {
			var err error
			plain, err = fpga.soft.Open(buf[c.pos:c.pos], c.nonce[:], buf[c.pos:c.pos+c.pLen+FPGATagLen], nil)
			if err != nil {
				return outN, ErrAuthFailed
			}
			fpga.statsBucket().rx.recordSW(c.pLen, FallbackShortPayload)
		} else {
			plain = buf[c.pos : c.pos+c.pLen]
		}
		copied := copy(dst[outN:], plain)
		outN += copied
		if copied < len(plain) {
			r.savePlainStash(plain[copied:])
		}
	}

	copy(nonce, finalNonce[:])
	r.hasPendingLen = finalHasPend
	r.pendingLen = finalPendLen
	rem := total - finalPos
	if rem > 0 {
		copy(r.rxStash[:rem], r.rxStash[finalPos:total])
	}
	r.rxStash = r.rxStash[:rem]
	return outN, nil
}
