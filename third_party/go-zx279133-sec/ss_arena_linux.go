//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/cipher"
	"io"
	"runtime"
	"syscall"
	"unsafe"
)

func unwrapHWGCM(a cipher.AEAD) *hwGCM {
	for i := 0; i < 4 && a != nil; i++ {
		if hw, ok := a.(*hwGCM); ok {
			return hw
		}
		if u, ok := a.(interface{ UnwrapAEAD() cipher.AEAD }); ok {
			next := u.UnwrapAEAD()
			if next == a {
				break
			}
			a = next
			continue
		}
		break
	}
	return nil
}

func (w *SSArenaWriter) writeChunksFPGAArena(fpga *fpgaAEAD, nonce []byte, src []byte, dst io.Writer, dstRaw syscall.RawConn) (int, error) {
	if fpga.eng == nil || fpga.eng.arena == nil || fpga.eng.inCooldown() {
		return w.writeChunksSoftware(nonce, src, dst)
	}
	written := 0
	var frames [1][]byte
	for len(src) > 0 {
		slotOff, slotBuf, ok := fpga.eng.arena.TryAcquireSlot()
		if !ok {
			n, err := w.writeChunksSoftware(nonce, src, dst)
			return written + n, err
		}
		released := false
		release := func() {
			if !released {
				released = true
				fpga.eng.arena.ReleaseSlot(slotOff)
			}
		}
		consumed, wireBytes, err := encodeFPGASlotChunks(fpga, nonce, w.maxChunk, src, slotOff, slotBuf)
		if err != nil {
			release()
			n, swErr := w.writeChunksSoftware(nonce, src, dst)
			return written + n, swErr
		}
		frames[0] = slotBuf[:wireBytes]
		if err := w.writeFramesFromArena(dst, dstRaw, frames[:1], release); err != nil {
			release()
			return written, err
		}
		release()
		written += consumed
		src = src[consumed:]
	}
	return written, nil
}

func (r *SSArenaReader) readIntoFPGAArena(fpga *fpgaAEAD, nonce []byte, dst []byte, src io.Reader, srcRaw syscall.RawConn) (int, error) {
	if fpga.eng == nil || fpga.eng.arena == nil || fpga.eng.inCooldown() {
		return r.readIntoSoftware(nonce, dst, src)
	}
	slotCap := int(fpga.eng.arena.info.SlotSize)
	maxHW := fpga.eng.maxJobDataLen()
	if slotCap <= ssHdrLen+gcmTagSize {
		return r.readIntoSoftware(nonce, dst, src)
	}

	for {
		if r.hasPendingLen && (r.pendingLen > maxHW || r.pendingLen+gcmTagSize > slotCap) {
			return r.readIntoSoftware(nonce, dst, src)
		}
		want := r.computeReadTarget(len(dst), slotCap)
		if r.hasPendingLen && want < r.pendingLen+gcmTagSize {
			want = r.pendingLen + gcmTagSize
		}

		if r.hasCompleteWork() {
			slotOff, slotBuf, ok := fpga.eng.arena.TryAcquireSlot()
			if !ok {
				return r.readIntoSoftware(nonce, dst, src)
			}
			total := copy(slotBuf, r.rxStash)
			r.rxStash = r.rxStash[:0]
			if srcRaw != nil && total < want {
				topMax := want - total
				_ = srcRaw.Control(func(fd uintptr) {
					for {
						r1, _, errno := syscall.Syscall(
							syscall.SYS_READ,
							fd,
							uintptr(unsafe.Pointer(&slotBuf[total])),
							uintptr(topMax),
						)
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
			outN, err := r.decodeFPGASlotFrames(fpga, nonce, dst, slotOff, slotBuf, total)
			fpga.eng.arena.ReleaseSlot(slotOff)
			if outN > 0 || err != nil {
				return outN, err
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
				return r.readIntoSoftware(nonce, dst, src)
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
					r1, _, errno := syscall.Syscall(
						syscall.SYS_READ,
						fd,
						uintptr(unsafe.Pointer(&sBuf[stashLen])),
						uintptr(maxRead),
					)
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
					slotOff = sOff
					slotBuf = sBuf
					total = stashLen + int(r1)
					return true
				}
			})
			if slotBusy {
				return r.readIntoSoftware(nonce, dst, src)
			}
			if rcErr != nil {
				return 0, rcErr
			}
			if readErr != nil {
				return 0, readErr
			}
			r.rxStash = r.rxStash[:0]
			outN, err := r.decodeFPGASlotFrames(fpga, nonce, dst, slotOff, slotBuf, total)
			fpga.eng.arena.ReleaseSlot(slotOff)
			if outN > 0 || err != nil {
				return outN, err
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
				return 0, io.ErrUnexpectedEOF
			}
			return 0, rerr
		}
		slotOff, slotBuf, ok := fpga.eng.arena.TryAcquireSlot()
		if !ok {
			r.rxStash = append(r.rxStash, r.swBuf[:n]...)
			return r.readIntoSoftware(nonce, dst, src)
		}
		total := copy(slotBuf, r.rxStash)
		total += copy(slotBuf[total:], r.swBuf[:n])
		r.rxStash = r.rxStash[:0]
		outN, err := r.decodeFPGASlotFrames(fpga, nonce, dst, slotOff, slotBuf, total)
		fpga.eng.arena.ReleaseSlot(slotOff)
		if outN > 0 || err != nil {
			return outN, err
		}
		if rerr != nil {
			if rerr == io.EOF && (len(r.rxStash) > 0 || r.hasPendingLen) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, rerr
		}
	}
}

func (w *SSArenaWriter) writeChunksPlatform(nonce []byte, src []byte, dst io.Writer, dstRaw syscall.RawConn) (int, error) {
	if fpga := unwrapFPGAAEAD(w.aead); fpga != nil && !fpga.closed.Load() {
		return w.writeChunksFPGAArenaAsync(fpga, nonce, src, dst, dstRaw)
	}
	hw := unwrapHWGCM(w.aead)
	if hw == nil || hw.closed.Load() || hw.dev == nil {
		return w.writeChunksSoftware(nonce, src, dst)
	}

	written := 0
	var frames [ssMaxTxBatchChunks][]byte

	for len(src) > 0 {
		slotOff, slotBuf, acquired := hw.dev.TryAcquireSlot()
		if !acquired {
			n, err := w.writeChunksSoftware(nonce, src, dst)
			return written + n, err
		}

		released := false
		release := func() {
			if !released {
				released = true
				hw.dev.ReleaseSlot(slotOff)
			}
		}

		consumed, nFrames, err := ssWriteSlotBatch(
			hw.sessID,
			nonce,
			w.maxChunk,
			src,
			slotOff,
			slotBuf,
			func(off uint32, _ []byte, count int) error {
				_, subErr := hw.dev.SubmitArenaBatch(off, uint32(count))
				return subErr
			},
			true,
			&frames,
		)
		if err != nil {
			release()
			// Nonce was untouched by ssWriteSlotBatch on failure; seamlessly fall back.
			n, swErr := w.writeChunksSoftware(nonce, src, dst)
			return written + n, swErr
		}

		if err := w.writeFramesFromArena(dst, dstRaw, frames[:nFrames], release); err != nil {
			release()
			return written, err
		}
		release()
		written += consumed
		src = src[consumed:]
	}
	return written, nil
}

// writeFramesFromArena writes 1..3 encrypted frames directly from the Arena via
// non-blocking writev on dstRaw. If the peer socket is backpressured (EAGAIN or
// short write), it copies only the unsent remainder out and releases the Arena
// slot immediately before performing a blocking dst.Write.
func (w *SSArenaWriter) writeFramesFromArena(dst io.Writer, dstRaw syscall.RawConn, frames [][]byte, release func()) error {
	if dstRaw == nil {
		for _, f := range frames {
			if _, err := dst.Write(f); err != nil {
				return err
			}
		}
		return nil
	}

	var iovs [ssMaxTxBatchChunks]syscall.Iovec
	total := 0
	for i, f := range frames {
		if len(f) == 0 {
			continue
		}
		iovs[i].Base = &f[0]
		iovs[i].Len = uint64(len(f))
		total += len(f)
	}
	if total == 0 {
		return nil
	}

	var sent int
	var werr error
	ctrlErr := dstRaw.Control(func(fd uintptr) {
		for {
			r1, _, errno := syscall.Syscall(
				syscall.SYS_WRITEV,
				fd,
				uintptr(unsafe.Pointer(&iovs[0])),
				uintptr(len(frames)),
			)
			if errno == syscall.EINTR {
				continue
			}
			if errno == 0 {
				sent = int(r1)
			} else if errno != syscall.EAGAIN && errno != syscall.EWOULDBLOCK {
				werr = errno
			}
			return
		}
	})
	runtime.KeepAlive(frames)
	runtime.KeepAlive(&iovs)

	if ctrlErr != nil {
		return ctrlErr
	}
	if werr != nil {
		return werr
	}
	if sent >= total {
		return nil
	}

	// Partial write or EAGAIN: copy unsent tail out and release Arena slot immediately.
	remLen := total - sent
	if cap(w.overflow) < remLen {
		w.overflow = make([]byte, remLen)
	}
	tail := w.overflow[:0]
	skip := sent
	for _, f := range frames {
		if skip >= len(f) {
			skip -= len(f)
			continue
		}
		tail = append(tail, f[skip:]...)
		skip = 0
	}
	release()
	_, err := dst.Write(tail)
	return err
}

func (r *SSArenaReader) readIntoPlatform(nonce []byte, dst []byte, src io.Reader, srcRaw syscall.RawConn) (int, error) {
	if fpga := unwrapFPGAAEAD(r.aead); fpga != nil && !fpga.closed.Load() {
		if fpga.eng != nil && fpga.eng.arena != nil {
			_, n, _, err := r.readCoreFPGAArena(fpga, nonce, len(dst), false, dst, src, srcRaw)
			return n, err
		}
		return r.readIntoFPGATransport(fpga, nonce, dst, src)
	}
	hw := unwrapHWGCM(r.aead)
	if hw == nil || hw.closed.Load() || hw.dev == nil {
		return r.readIntoSoftware(nonce, dst, src)
	}

	slotCap := int(hw.dev.info.SlotSize) - ssRxDataBase
	if slotCap <= ssHdrLen+gcmTagSize {
		return r.readIntoSoftware(nonce, dst, src)
	}

	submitFn := func(off uint32, _ []byte, count int) error {
		_, err := hw.dev.SubmitArenaBatch(off, uint32(count))
		return err
	}

	makeLargeFn := func(slotOff uint32, slotBuf []byte) func(pos, end uint32) (int, bool, error) {
		return func(pos, end uint32) (int, bool, error) {
			pLen := r.pendingLen
			need := pLen + gcmTagSize
			if len(dst) < pLen || pLen > r.maxChunk || hw.closed.Load() || !hw.large.init(hw.dev, hw.rawKey) || !hw.large.hasHInv {
				return 0, false, nil
			}
			maxByHW := (int(MaxDataLen) - gcmTagSize) &^ 15
			maxBySlot := (len(slotBuf) - int(pos) - gcmTagSize) &^ 15
			n1 := maxByHW
			if maxBySlot < n1 {
				n1 = maxBySlot
			}
			if n1 < 32768 || pLen <= n1 || pLen-n1 > 4096 {
				return 0, false, nil
			}
			c1End := int(pos) + n1
			if int(end) < c1End {
				n, rerr := io.ReadFull(src, slotBuf[end:c1End])
				end += uint32(n)
				if rerr != nil {
					if rerr == io.EOF {
						rerr = io.ErrUnexpectedEOF
					}
					return 0, true, rerr
				}
			}
			remNeed := need - n1
			var tailBuf [4096 + gcmTagSize]byte
			already := int(end) - c1End
			var trailing []byte
			if already >= remNeed {
				copy(tailBuf[:remNeed], slotBuf[c1End:c1End+remNeed])
				if already > remNeed {
					trailing = slotBuf[c1End+remNeed : end]
				}
			} else {
				if already > 0 {
					copy(tailBuf[:already], slotBuf[c1End:end])
				}
				if _, rerr := io.ReadFull(src, tailBuf[already:remNeed]); rerr != nil {
					if rerr == io.EOF {
						rerr = io.ErrUnexpectedEOF
					}
					return 0, true, rerr
				}
			}
			handled, derr := hw.openLargeFromSlot(dst[:pLen], nonce, slotOff, slotBuf, pos, n1, tailBuf[:remNeed])
			if !handled {
				// Never drop bytes already read from src: fallback to SW/standard Open on assembled ciphertext.
				if cap(r.swBuf) < need {
					r.swBuf = make([]byte, need)
				}
				copy(r.swBuf[:n1], slotBuf[pos:c1End])
				copy(r.swBuf[n1:need], tailBuf[:remNeed])
				if len(trailing) > 0 {
					r.saveRxStash(trailing)
				}
				plain, swErr := hw.sw.Open(dst[:0], nonce, r.swBuf[:need], nil)
				if swErr != nil {
					return 0, true, ErrAuthFailed
				}
				sdkStats.aesGCM.rx.recordSW(pLen, FallbackSlotBusy)
				SSIncreaseNonce(nonce)
				r.hasPendingLen = false
				return len(plain), true, nil
			}
			if len(trailing) > 0 {
				r.saveRxStash(trailing)
			}
			if derr != nil {
				return 0, true, derr
			}
			SSIncreaseNonce(nonce)
			r.hasPendingLen = false
			return pLen, true, nil
		}
	}

	for {
		// If next frame exceeds hardware MaxDataLen or single 64 KiB Arena slot, use standard/large path.
		if r.hasPendingLen && (r.pendingLen+gcmTagSize > MaxDataLen || r.pendingLen+gcmTagSize > slotCap) {
			return r.readIntoSoftware(nonce, dst, src)
		}

		want := r.computeReadTarget(len(dst), slotCap)
		if r.hasPendingLen && want < r.pendingLen+gcmTagSize {
			want = r.pendingLen + gcmTagSize
		}

		// Case 1: rxStash already holds enough data for at least one header/frame.
		if r.hasCompleteWork() {
			slotOff, slotBuf, acquired := hw.dev.TryAcquireSlot()
			if !acquired {
				return r.readIntoSoftware(nonce, dst, src)
			}
			total := copy(slotBuf[ssRxDataBase:], r.rxStash)
			r.rxStash = r.rxStash[:0]

			// Opportunistically top-up already-ready socket bytes without blocking.
			if srcRaw != nil && total < want {
				topMax := want - total
				_ = srcRaw.Control(func(fd uintptr) {
					for {
						r1, _, errno := syscall.Syscall(
							syscall.SYS_READ,
							fd,
							uintptr(unsafe.Pointer(&slotBuf[ssRxDataBase+total])),
							uintptr(topMax),
						)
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

			outN, err := r.decodeSlotFrames(hw.sessID, hw.sw, nonce, dst, slotOff, slotBuf, total, submitFn, true, makeLargeFn(slotOff, slotBuf))
			hw.dev.ReleaseSlot(slotOff)
			if outN > 0 || err != nil {
				return outN, err
			}
			continue
		}

		// Case 2: Need more bytes from the network. Never hold an Arena slot while parked.
		if srcRaw != nil {
			stashLen := len(r.rxStash)
			maxRead := want - stashLen
			if maxRead < 1 {
				maxRead = slotCap - stashLen
			}
			if maxRead < 1 {
				return r.readIntoSoftware(nonce, dst, src)
			}

			var slotOff uint32
			var slotBuf []byte
			var total int
			var readErr error
			var slotBusy bool

			rcErr := srcRaw.Read(func(fd uintptr) bool {
				sOff, sBuf, acquired := hw.dev.TryAcquireSlot()
				if !acquired {
					slotBusy = true
					return true
				}
				if stashLen > 0 {
					copy(sBuf[ssRxDataBase:ssRxDataBase+stashLen], r.rxStash)
				}
				for {
					r1, _, errno := syscall.Syscall(
						syscall.SYS_READ,
						fd,
						uintptr(unsafe.Pointer(&sBuf[ssRxDataBase+stashLen])),
						uintptr(maxRead),
					)
					if errno == syscall.EINTR {
						continue
					}
					if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
						hw.dev.ReleaseSlot(sOff)
						return false
					}
					if errno != 0 {
						hw.dev.ReleaseSlot(sOff)
						readErr = errno
						return true
					}
					if r1 == 0 {
						hw.dev.ReleaseSlot(sOff)
						if stashLen > 0 || r.hasPendingLen {
							readErr = io.ErrUnexpectedEOF
						} else {
							readErr = io.EOF
						}
						return true
					}
					slotOff = sOff
					slotBuf = sBuf
					total = stashLen + int(r1)
					return true
				}
			})

			if slotBusy {
				return r.readIntoSoftware(nonce, dst, src)
			}
			if rcErr != nil {
				return 0, rcErr
			}
			if readErr != nil {
				return 0, readErr
			}

			r.rxStash = r.rxStash[:0]
			outN, err := r.decodeSlotFrames(hw.sessID, hw.sw, nonce, dst, slotOff, slotBuf, total, submitFn, true, makeLargeFn(slotOff, slotBuf))
			hw.dev.ReleaseSlot(slotOff)
			if outN > 0 || err != nil {
				return outN, err
			}
			continue
		}

		// Case 3: src is not a syscall.Conn (e.g. non-TCP wrapper): read outside slot first.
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
				return 0, io.ErrUnexpectedEOF
			}
			return 0, rerr
		}
		slotOff, slotBuf, acquired := hw.dev.TryAcquireSlot()
		if !acquired {
			r.rxStash = append(r.rxStash, r.swBuf[:n]...)
			return r.readIntoSoftware(nonce, dst, src)
		}
		total := copy(slotBuf[ssRxDataBase:], r.rxStash)
		total += copy(slotBuf[ssRxDataBase+total:], r.swBuf[:n])
		r.rxStash = r.rxStash[:0]
		outN, err := r.decodeSlotFrames(hw.sessID, hw.sw, nonce, dst, slotOff, slotBuf, total, submitFn, true, makeLargeFn(slotOff, slotBuf))
		hw.dev.ReleaseSlot(slotOff)
		if outN > 0 || err != nil {
			return outN, err
		}
		if rerr != nil {
			if rerr == io.EOF && (len(r.rxStash) > 0 || r.hasPendingLen) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, rerr
		}
	}
}
