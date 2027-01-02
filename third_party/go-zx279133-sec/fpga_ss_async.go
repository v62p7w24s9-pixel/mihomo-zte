//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"encoding/binary"
	"io"
	"math/bits"
	"runtime"
	"syscall"
	"unsafe"
)

const fpgaAsyncMaxChunks = 32

func (d *fpgaArenaDevice) FreeSlotCount() int {
	if d == nil {
		return 0
	}
	return bits.OnesCount32(d.freeMask.Load())
}

type fpgaAsyncTXSlot struct {
	slotOff   uint32
	slotBuf   []byte
	consumed  int
	wireBytes int
	hwCnt     int
	cookie    uint32
	startGen  uint64
	isAsync   bool
	curNonce  [12]byte
	descs     [fpgaAsyncMaxChunks]fpgaKernelJobDesc
	tagPos    [fpgaAsyncMaxChunks]int
	payLens   [fpgaAsyncMaxChunks]int
}

func stageAsyncTXSlot(fpga *fpgaAEAD, startNonce []byte, maxChunk int, src []byte) (*fpgaAsyncTXSlot, bool, error) {
	slotOff, slotBuf, ok := fpga.eng.arena.TryAcquireSlot()
	if !ok {
		return nil, false, nil
	}
	s := &fpgaAsyncTXSlot{slotOff: slotOff, slotBuf: slotBuf}
	copy(s.curNonce[:], startNonce)

	maxHW := fpga.eng.maxJobDataLen()
	if maxChunk <= 0 || maxChunk > 0x3fff {
		maxChunk = 0x3fff
	}
	if maxChunk > maxHW {
		maxChunk = maxHW
	}
	slotCap := len(slotBuf)
	off := 0
	rem := src
	nChunks := 0
	totalFrags := 0
	hasOOO := (fpga.eng.arena.CryptoCap() & fpgaCapRing16OOO) != 0
	txMaxFrags := 32
	if hasOOO && fpga.eng.arena.submitHook == nil {
		if maxChunk > 1840 {
			maxChunk = 1840
		}
		txMaxFrags = 16
	}

	for len(rem) > 0 && nChunks < fpgaAsyncMaxChunks {
		n := len(rem)
		if n > maxChunk {
			n = maxChunk
		}
		frags := 1
		if n > 1840 {
			frags = 1 + (n-1792+1791)/1792
		}
		if hasOOO && nChunks > 0 && totalFrags+frags > txMaxFrags {
			break
		}
		if off+ssHdrLen+n+FPGATagLen > slotCap {
			break
		}
		totalFrags += frags
		chunk := rem[:n]
		rem = rem[n:]
		s.consumed += n
		nChunks++

		var lenHdr [2]byte
		binary.BigEndian.PutUint16(lenHdr[:], uint16(n))
		fpga.soft.Seal(slotBuf[off:off], s.curNonce[:], lenHdr[:], nil)
		fpga.statsBucket().tx.recordSW(2, FallbackShortPayload)
		SSIncreaseNonce(s.curNonce[:])
		off += ssHdrLen

		if n >= fpgaArenaMinHWBytes {
			copy(slotBuf[off:off+n], chunk)
			pOff := slotOff + uint32(off)
			s.descs[s.hwCnt] = fpgaKernelJobDesc{
				InOff: pOff, OutOff: pOff, KeyID: fpga.slot,
				DataLen: uint16(n), Alg: fpga.alg, Decrypt: 0, Nonce: s.curNonce,
			}
			s.tagPos[s.hwCnt] = off + n
			s.payLens[s.hwCnt] = n
			s.hwCnt++
		} else {
			fpga.soft.Seal(slotBuf[off:off], s.curNonce[:], chunk, nil)
			fpga.statsBucket().tx.recordSW(n, FallbackShortPayload)
		}
		SSIncreaseNonce(s.curNonce[:])
		off += n + FPGATagLen
	}
	s.wireBytes = off
	if nChunks == 0 {
		fpga.eng.arena.ReleaseSlot(slotOff)
		return nil, false, ErrInvalidArg
	}
	if s.hwCnt > 0 {
		s.startGen = fpga.eng.reprogramGen.Load()
		fpga.eng.arenaBusy.Add(1)
		cookie, isAsync, err := fpga.eng.arena.SubmitDescsAsync(s.descs[:s.hwCnt])
		if !isAsync {
			fpga.eng.arenaBusy.Add(-1)
		}
		if err != nil {
			fpga.eng.recordWindowError()
			fpga.eng.arena.ReleaseSlot(slotOff)
			return nil, false, err
		}
		s.cookie = cookie
		s.isAsync = isAsync
	}
	return s, true, nil
}

func finishAsyncTXSlot(fpga *fpgaAEAD, s *fpgaAsyncTXSlot) error {
	if s.hwCnt == 0 {
		return nil
	}
	if s.isAsync {
		err := fpga.eng.arena.ReapDescsAsync(s.cookie, s.descs[:s.hwCnt])
		fpga.eng.arenaBusy.Add(-1)
		s.isAsync = false
		if err != nil {
			fpga.eng.recordWindowError()
			return err
		}
	}
	fpga.eng.recordWindowSuccess(1, s.hwCnt, s.hwCnt)
	for k := 0; k < s.hwCnt; k++ {
		if s.descs[k].Status != 0 {
			_ = fpga.eng.recoverOnJobStatusFail(s.startGen, true)
			return ErrUnavailable
		}
		tp := s.tagPos[k]
		copy(s.slotBuf[tp:tp+FPGATagLen], s.descs[k].Tag[:])
		fpga.statsBucket().tx.recordHW(s.payLens[k])
	}
	return nil
}

func cleanupAsyncTXSlot(fpga *fpgaAEAD, s *fpgaAsyncTXSlot) {
	if s == nil {
		return
	}
	if s.isAsync {
		_ = fpga.eng.arena.ReapDescsAsync(s.cookie, s.descs[:s.hwCnt])
		fpga.eng.arenaBusy.Add(-1)
		s.isAsync = false
	}
	fpga.eng.arena.ReleaseSlot(s.slotOff)
}

func (w *SSArenaWriter) writeChunksFPGAArenaAsync(fpga *fpgaAEAD, nonce []byte, src []byte, dst io.Writer, dstRaw syscall.RawConn) (int, error) {
	if fpga.eng == nil || fpga.eng.arena == nil || fpga.eng.inCooldown() {
		return w.writeChunksSoftware(nonce, src, dst)
	}
	written := 0
	var frames [1][]byte
	cur, ok, err := stageAsyncTXSlot(fpga, nonce, w.maxChunk, src)
	if err != nil || !ok {
		return w.writeChunksSoftware(nonce, src, dst)
	}

	for cur != nil {
		remSrc := src[cur.consumed:]
		var next *fpgaAsyncTXSlot
		if len(remSrc) > 0 && fpga.eng.arena.FreeSlotCount() >= 4 {
			if ns, nok, nerr := stageAsyncTXSlot(fpga, cur.curNonce[:], w.maxChunk, remSrc); nerr == nil && nok {
				next = ns
			}
		}
		if ferr := finishAsyncTXSlot(fpga, cur); ferr != nil {
			cleanupAsyncTXSlot(fpga, cur)
			cleanupAsyncTXSlot(fpga, next)
			n, swErr := w.writeChunksSoftware(nonce, src, dst)
			return written + n, swErr
		}
		released := false
		curOff := cur.slotOff
		release := func() {
			if !released {
				released = true
				fpga.eng.arena.ReleaseSlot(curOff)
			}
		}
		copy(nonce, cur.curNonce[:])
		frames[0] = cur.slotBuf[:cur.wireBytes]
		if werr := w.writeFramesFromArena(dst, dstRaw, frames[:1], release); werr != nil {
			release()
			cleanupAsyncTXSlot(fpga, next)
			return written, werr
		}
		release()
		written += cur.consumed
		src = remSrc
		if next != nil {
			cur = next
		} else if len(src) > 0 {
			ns, nok, nerr := stageAsyncTXSlot(fpga, nonce, w.maxChunk, src)
			if nerr != nil || !nok {
				n, swErr := w.writeChunksSoftware(nonce, src, dst)
				return written + n, swErr
			}
			cur = ns
		} else {
			cur = nil
		}
	}
	return written, nil
}

type fpgaAsyncRXSlot struct {
	fpga    *fpgaAEAD
	slotOff uint32
	slotBuf []byte
	cookie   uint32
	startGen uint64
	isAsync  bool
	useSW   bool
	nChunks int
	hwCnt   int
	chunks  [fpgaAsyncMaxChunks]fpgaPlannedSSChunk
	descs   [fpgaAsyncMaxChunks]fpgaKernelJobDesc
	descIdx [fpgaAsyncMaxChunks]int
}

func (r *SSArenaReader) launchAsyncRXSlot(
	fpga *fpgaAEAD, nonce []byte, maxPlain int, slotOff uint32, slotBuf []byte, total int,
) (*fpgaAsyncRXSlot, error) {
	maxHW := fpga.eng.maxJobDataLen()
	var scanNonce [12]byte
	copy(scanNonce[:], nonce)
	pos, hasPend, pendLen := 0, r.hasPendingLen, r.pendingLen
	finalNonce, finalPos, finalHasPend, finalPendLen := scanNonce, 0, hasPend, pendLen

	s := &fpgaAsyncRXSlot{fpga: fpga, slotOff: slotOff, slotBuf: slotBuf}
	plannedPlain := 0
	totalFrags := 0
	hasOOO := (fpga.eng.arena.CryptoCap() & fpgaCapRing16OOO) != 0

	for s.nChunks < fpgaAsyncMaxChunks {
		if !hasPend {
			if total-pos < ssHdrLen {
				break
			}
			var hdrDec [2]byte
			if _, err := fpga.soft.Open(hdrDec[:0], scanNonce[:], slotBuf[pos:pos+ssHdrLen], nil); err != nil {
				if s.nChunks == 0 {
					fpga.eng.arena.ReleaseSlot(slotOff)
					return nil, ErrAuthFailed
				}
				break
			}
			pLen := int(binary.BigEndian.Uint16(hdrDec[:]))
			if pLen > r.maxChunk || pLen > maxHW {
				if s.nChunks == 0 && pLen > r.maxChunk {
					fpga.eng.arena.ReleaseSlot(slotOff)
					return nil, ErrInvalidArg
				}
				break
			}
			frags := 1
			if pLen > 1840 {
				frags = 1 + (pLen-1792+1791)/1792
			}
			if hasOOO && s.nChunks > 0 && totalFrags+frags > 32 {
				break
			}
			fpga.statsBucket().rx.recordSW(2, FallbackShortPayload)
			SSIncreaseNonce(scanNonce[:])
			pos += ssHdrLen
			hasPend, pendLen = true, pLen
			finalNonce, finalPos, finalHasPend, finalPendLen = scanNonce, pos, true, pendLen
		} else {
			frags := 1
			if pendLen > 1840 {
				frags = 1 + (pendLen-1792+1791)/1792
			}
			if hasOOO && s.nChunks > 0 && totalFrags+frags > 32 {
				break
			}
		}
		need := pendLen + FPGATagLen
		if total-pos < need || (s.nChunks > 0 && maxPlain-plannedPlain < pendLen) {
			break
		}
		if pendLen > 1840 {
			totalFrags += 1 + (pendLen-1792+1791)/1792
		} else {
			totalFrags++
		}
		s.chunks[s.nChunks] = fpgaPlannedSSChunk{pos: pos, pLen: pendLen, nonce: scanNonce}
		SSIncreaseNonce(scanNonce[:])
		pos += need
		plannedPlain += pendLen
		hasPend = false
		finalNonce, finalPos, finalHasPend, finalPendLen = scanNonce, pos, false, 0
		s.nChunks++
		if plannedPlain >= maxPlain {
			break
		}
	}

	copy(nonce, finalNonce[:])
	r.hasPendingLen = finalHasPend
	r.pendingLen = finalPendLen
	r.saveRxStash(slotBuf[finalPos:total])

	if s.nChunks == 0 {
		fpga.eng.arena.ReleaseSlot(slotOff)
		return nil, nil
	}
	s.useSW = (s.nChunks == 1 && s.chunks[0].pLen < fpgaArenaSmallBypassBytes && fpga.eng.arenaBusy.Load() == 0)
	if !s.useSW {
		for i := 0; i < s.nChunks; i++ {
			c := &s.chunks[i]
			if c.pLen == 0 {
				continue
			}
			pOff := slotOff + uint32(c.pos)
			s.descs[s.hwCnt] = fpgaKernelJobDesc{
				InOff: pOff, OutOff: pOff, KeyID: fpga.slot,
				DataLen: uint16(c.pLen), Alg: fpga.alg, Decrypt: 1, Nonce: c.nonce,
			}
			copy(s.descs[s.hwCnt].Tag[:], slotBuf[c.pos+c.pLen:c.pos+c.pLen+FPGATagLen])
			s.descIdx[s.hwCnt] = i
			s.hwCnt++
		}
		if s.hwCnt > 0 {
			s.startGen = fpga.eng.reprogramGen.Load()
			fpga.eng.arenaBusy.Add(1)
			cookie, isAsync, err := fpga.eng.arena.SubmitDescsAsync(s.descs[:s.hwCnt])
			if !isAsync {
				fpga.eng.arenaBusy.Add(-1)
			}
			if err != nil {
				fpga.eng.recordWindowError()
				s.useSW = true // Ciphertext+tag untouched in slotBuf; SW fallback succeeds cleanly!
			} else {
				s.cookie = cookie
				s.isAsync = isAsync
			}
		}
	}
	return s, nil
}

func finishAsyncRXSlot(s *fpgaAsyncRXSlot) ([]byte, error) {
	fpga := s.fpga
	var failedMask [fpgaAsyncMaxChunks]bool
	if !s.useSW && s.hwCnt > 0 {
		var reapErr error
		if s.isAsync {
			reapErr = fpga.eng.arena.ReapDescsAsync(s.cookie, s.descs[:s.hwCnt])
			fpga.eng.arenaBusy.Add(-1)
			s.isAsync = false
			if reapErr != nil {
				fpga.eng.recordWindowError()
			}
		}
		if reapErr == nil {
			fpga.eng.recordWindowSuccess(1, s.hwCnt, s.hwCnt)
		}
		anyFail := false
		for k := 0; k < s.hwCnt; k++ {
			if s.descs[k].Status != 0 {
				failedMask[s.descIdx[k]] = true
				anyFail = true
			} else {
				fpga.statsBucket().rx.recordHW(s.chunks[s.descIdx[k]].pLen)
			}
		}
		if anyFail && reapErr == nil {
			if !fpga.eng.recoverOnJobStatusFail(s.startGen, false) {
				fpga.eng.needReprobe.Store(true)
			}
		}
	}

	base := s.chunks[0].pos
	outN := 0
	for i := 0; i < s.nChunks; i++ {
		c := &s.chunks[i]
		if c.pLen == 0 {
			if _, err := fpga.soft.Open(nil, c.nonce[:], s.slotBuf[c.pos:c.pos+FPGATagLen], nil); err != nil {
				return nil, ErrAuthFailed
			}
			fpga.statsBucket().rx.recordSW(0, FallbackShortPayload)
			continue
		}
		var plain []byte
		if s.useSW || failedMask[i] {
			var err error
			plain, err = fpga.soft.Open(s.slotBuf[c.pos:c.pos], c.nonce[:], s.slotBuf[c.pos:c.pos+c.pLen+FPGATagLen], nil)
			if err != nil {
				return nil, ErrAuthFailed
			}
			fpga.statsBucket().rx.recordSW(c.pLen, FallbackShortPayload)
		} else {
			plain = s.slotBuf[c.pos : c.pos+c.pLen]
		}
		if base+outN != c.pos {
			copy(s.slotBuf[base+outN:base+outN+len(plain)], plain)
		}
		outN += len(plain)
	}
	return s.slotBuf[base : base+outN], nil
}

func cleanupAsyncRXSlot(s *fpgaAsyncRXSlot) {
	if s == nil || s.fpga == nil || s.fpga.eng == nil || s.fpga.eng.arena == nil {
		return
	}
	if s.isAsync {
		_ = s.fpga.eng.arena.ReapDescsAsync(s.cookie, s.descs[:s.hwCnt])
		s.fpga.eng.arenaBusy.Add(-1)
		s.isAsync = false
	}
	s.fpga.eng.arena.ReleaseSlot(s.slotOff)
}

func (r *SSArenaReader) tryNonblockFillRXSlot(fpga *fpgaAEAD, want int, srcRaw syscall.RawConn) (uint32, []byte, int, bool) {
	if fpga.eng.arena.FreeSlotCount() < 4 {
		return 0, nil, 0, false
	}
	if !r.hasCompleteWork() && srcRaw == nil {
		return 0, nil, 0, false
	}
	slotOff, slotBuf, ok := fpga.eng.arena.TryAcquireSlot()
	if !ok {
		return 0, nil, 0, false
	}
	total := copy(slotBuf, r.rxStash)
	if srcRaw != nil && total < want {
		topMax := want - total
		_ = srcRaw.Control(func(fd uintptr) {
			for {
				r1, _, errno := syscall.Syscall(syscall.SYS_READ, fd,
					uintptr(unsafe.Pointer(&slotBuf[total])), uintptr(topMax))
				if errno == syscall.EINTR {
					continue
				}
				if errno == 0 && r1 > 0 {
					total += int(r1)
				}
				return
			}
		})
		runtime.KeepAlive(slotBuf)
	}
	if total == len(r.rxStash) && !r.hasCompleteWork() {
		fpga.eng.arena.ReleaseSlot(slotOff)
		return 0, nil, 0, false
	}
	r.rxStash = r.rxStash[:0]
	return slotOff, slotBuf, total, true
}

func (r *SSArenaReader) readCoreFPGAArena(
	fpga *fpgaAEAD, nonce []byte, maxPlain int, holdOut bool, dst []byte, src io.Reader, srcRaw syscall.RawConn,
) ([]byte, int, bool, error) {
	if holdOut && len(dst) == 0 {
		if cap(r.directSWBuf) < 32768 {
			r.directSWBuf = make([]byte, 32768)
		}
		dst = r.directSWBuf[:32768]
	}
	if fpga.eng == nil || fpga.eng.arena == nil {
		n, err := r.readIntoSoftware(nonce, dst, src)
		return dst[:n], n, false, err
	}
	slotCap := int(fpga.eng.arena.info.SlotSize)
	maxHW := fpga.eng.maxJobDataLen()
	if slotCap <= ssHdrLen+gcmTagSize {
		n, err := r.readIntoSoftware(nonce, dst, src)
		return dst[:n], n, false, err
	}
	if maxPlain <= 0 || maxPlain > slotCap {
		maxPlain = slotCap
	}

	for {
		want := r.computeReadTarget(maxPlain, slotCap)
		if r.hasPendingLen && want < r.pendingLen+gcmTagSize {
			want = r.pendingLen + gcmTagSize
		}

		if r.asyncRX != nil {
			cur := r.asyncRX
			r.asyncRX = nil

			var nextOff uint32
			var nextBuf []byte
			var nextTotal int
			var gotNext bool
			if r.pendingErr == nil && !(r.hasPendingLen && (r.pendingLen > maxHW || r.pendingLen+gcmTagSize > slotCap)) {
				nextOff, nextBuf, nextTotal, gotNext = r.tryNonblockFillRXSlot(fpga, want, srcRaw)
			}

			plain, err := finishAsyncRXSlot(cur)
			if err != nil {
				fpga.eng.arena.ReleaseSlot(cur.slotOff)
				if gotNext {
					fpga.eng.arena.ReleaseSlot(nextOff)
				}
				return nil, 0, false, err
			}
			if gotNext {
				ns, nerr := r.launchAsyncRXSlot(fpga, nonce, maxPlain, nextOff, nextBuf, nextTotal)
				if nerr != nil {
					r.pendingErr = nerr
				} else {
					r.asyncRX = ns
				}
			}
			if len(plain) == 0 {
				fpga.eng.arena.ReleaseSlot(cur.slotOff)
				continue
			}
			if holdOut {
				r.heldOutDev = fpga.eng.arena
				r.heldOutOff = cur.slotOff
				r.hasHeldOut = true
				return plain, len(plain), true, nil
			}
			copied := copy(dst, plain)
			if copied < len(plain) {
				r.savePlainStash(plain[copied:])
			}
			fpga.eng.arena.ReleaseSlot(cur.slotOff)
			return dst[:copied], copied, false, nil
		}

		if r.pendingErr != nil {
			err := r.pendingErr
			r.pendingErr = nil
			return nil, 0, false, err
		}
		if fpga.eng.inCooldown() || (r.hasPendingLen && (r.pendingLen > maxHW || r.pendingLen+gcmTagSize > slotCap)) {
			n, err := r.readIntoSoftware(nonce, dst, src)
			return dst[:n], n, false, err
		}

		if r.hasCompleteWork() {
			slotOff, slotBuf, ok := fpga.eng.arena.TryAcquireSlot()
			if !ok {
				n, err := r.readIntoSoftware(nonce, dst, src)
				return dst[:n], n, false, err
			}
			total := copy(slotBuf, r.rxStash)
			r.rxStash = r.rxStash[:0]
			if srcRaw != nil && total < want {
				topMax := want - total
				_ = srcRaw.Control(func(fd uintptr) {
					for {
						r1, _, errno := syscall.Syscall(syscall.SYS_READ, fd,
							uintptr(unsafe.Pointer(&slotBuf[total])), uintptr(topMax))
						if errno == syscall.EINTR {
							continue
						}
						if errno == 0 && r1 > 0 {
							total += int(r1)
						}
						return
					}
				})
				runtime.KeepAlive(slotBuf)
			}
			cur, err := r.launchAsyncRXSlot(fpga, nonce, maxPlain, slotOff, slotBuf, total)
			if err != nil {
				return nil, 0, false, err
			}
			if cur != nil {
				r.asyncRX = cur
			}
			continue
		}

		if srcRaw != nil {
			stashLen := len(r.rxStash)
			maxRead := want - stashLen
			if maxRead < 1 {
				maxRead = slotCap - stashLen
			}
			if maxRead < 1 {
				n, err := r.readIntoSoftware(nonce, dst, src)
				return dst[:n], n, false, err
			}
			var slotOff uint32
			var slotBuf []byte
			var total int
			var readErr error
			var slotBusy bool

			rcErr := srcRaw.Read(func(fd uintptr) bool {
				sOff, sBuf, ok := fpga.eng.arena.TryAcquireSlot()
				if !ok {
					slotBusy = true
					return true
				}
				if stashLen > 0 {
					copy(sBuf[:stashLen], r.rxStash)
				}
				for {
					r1, _, errno := syscall.Syscall(syscall.SYS_READ, fd,
						uintptr(unsafe.Pointer(&sBuf[stashLen])), uintptr(maxRead))
					if errno == syscall.EINTR {
						continue
					}
					if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
						fpga.eng.arena.ReleaseSlot(sOff)
						return false
					}
					if errno != 0 {
						fpga.eng.arena.ReleaseSlot(sOff)
						readErr = errno
						return true
					}
					if r1 == 0 {
						fpga.eng.arena.ReleaseSlot(sOff)
						if stashLen > 0 || r.hasPendingLen {
							readErr = io.ErrUnexpectedEOF
						} else {
							readErr = io.EOF
						}
						return true
					}
					slotOff, slotBuf, total = sOff, sBuf, stashLen+int(r1)
					return true
				}
			})
			if slotBusy {
				n, err := r.readIntoSoftware(nonce, dst, src)
				return dst[:n], n, false, err
			}
			if rcErr != nil {
				return nil, 0, false, rcErr
			}
			if readErr != nil {
				return nil, 0, false, readErr
			}
			r.rxStash = r.rxStash[:0]
			cur, err := r.launchAsyncRXSlot(fpga, nonce, maxPlain, slotOff, slotBuf, total)
			if err != nil {
				return nil, 0, false, err
			}
			if cur != nil {
				r.asyncRX = cur
			}
			continue
		}

		stashLen := len(r.rxStash)
		maxRead := want - stashLen
		if maxRead < 1 {
			maxRead = slotCap - stashLen
		}
		if cap(r.swBuf) < maxRead {
			r.swBuf = make([]byte, maxRead)
		}
		n, rerr := src.Read(r.swBuf[:maxRead])
		if n == 0 {
			if rerr == io.EOF && (stashLen > 0 || r.hasPendingLen) {
				return nil, 0, false, io.ErrUnexpectedEOF
			}
			return nil, 0, false, rerr
		}
		slotOff, slotBuf, ok := fpga.eng.arena.TryAcquireSlot()
		if !ok {
			r.rxStash = append(r.rxStash, r.swBuf[:n]...)
			sn, serr := r.readIntoSoftware(nonce, dst, src)
			return dst[:sn], sn, false, serr
		}
		total := copy(slotBuf, r.rxStash)
		total += copy(slotBuf[total:], r.swBuf[:n])
		r.rxStash = r.rxStash[:0]
		cur, err := r.launchAsyncRXSlot(fpga, nonce, maxPlain, slotOff, slotBuf, total)
		if err != nil {
			return nil, 0, false, err
		}
		if cur != nil {
			r.asyncRX = cur
			continue
		}
		if rerr != nil {
			if rerr == io.EOF && (len(r.rxStash) > 0 || r.hasPendingLen) {
				return nil, 0, false, io.ErrUnexpectedEOF
			}
			return nil, 0, false, rerr
		}
	}
}


func (r *SSArenaReader) readDirectPlatform(nonce []byte, src io.Reader, srcRaw syscall.RawConn) ([]byte, bool, error) {
	if fpga := unwrapFPGAAEAD(r.aead); fpga != nil && !fpga.closed.Load() && fpga.eng != nil && fpga.eng.arena != nil {
		sl, _, zc, err := r.readCoreFPGAArena(fpga, nonce, 0, true, nil, src, srcRaw)
		return sl, zc, err
	}
	if cap(r.directSWBuf) < 32768 {
		r.directSWBuf = make([]byte, 32768)
	}
	buf := r.directSWBuf[:32768]
	n, err := r.readIntoPlatform(nonce, buf, src, srcRaw)
	return buf[:n], false, err
}

func (r *SSArenaReader) closePlatform() {
	r.ReleaseHeldOutSlot()
	if r.asyncRX != nil {
		cleanupAsyncRXSlot(r.asyncRX)
		r.asyncRX = nil
	}
}
