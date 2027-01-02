//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	fpgaRingCtrlOff        = 0x1e0000
	fpgaRingCtrlMinArena   = 0x200000
	fpgaRingMagic          = 0x5a545233 // "ZTR3"
	fpgaRingVer            = 3
	fpgaRingEntries        = 64
	fpgaRingMask           = fpgaRingEntries - 1
	fpgaRingJobsPerSQE     = 32
	fpgaRingTotalJobs      = fpgaRingEntries * fpgaRingJobsPerSQE
	fpgaRingFlagNeedWakeup = 1 << 0
	fpgaRingKickWaitOne    = 1 << 0
	fpgaRingKickNonblock   = 1 << 1
	fpgaRingKickVIPSpin    = 1 << 2
	fpgaRingMaxBurstSQEs   = 16
)

type fpgaKernelSQE struct {
	UserCookie uint32
	JobBaseIdx uint16
	NumJobs    uint16
	Flags      uint32
	Reserved   uint32
}

type fpgaKernelCQE struct {
	UserCookie uint32
	Res        int16
	NumJobs    uint16
}

// fpgaKernelRingHdr mirrors struct zte_fpga_ring_hdr at mmap offset 0x1E0000.
type fpgaKernelRingHdr struct {
	RingMagic    uint32
	RingVer      uint32
	SQEntries    uint32
	CQEntries    uint32
	XADCTempRaw  uint32
	XADCVolt1Raw uint32
	XADCVolt2Raw uint32
	VIPOpsRaw    uint32
	QUICOpsRaw   uint32
	ReservedMeta [7]uint32

	SQTail    uint32
	PadSQTail [60]byte

	SQHead    uint32
	RingFlags uint32
	PadSQHead [56]byte

	CQTail    uint32
	PadCQTail [60]byte

	CQHead    uint32
	PadCQHead [60]byte

	CQE [fpgaRingEntries]fpgaKernelCQE
	SQE [fpgaRingEntries]fpgaKernelSQE

	PadJobs [0x1000 - 0x740]byte
	Jobs    [fpgaRingTotalJobs]fpgaKernelJobDesc
}

var (
	_ [16 - unsafe.Sizeof(fpgaKernelSQE{})]byte
	_ [unsafe.Sizeof(fpgaKernelSQE{}) - 16]byte
	_ [8 - unsafe.Sizeof(fpgaKernelCQE{})]byte
	_ [unsafe.Sizeof(fpgaKernelCQE{}) - 8]byte
	_ [0x040 - unsafe.Offsetof(fpgaKernelRingHdr{}.SQTail)]byte
	_ [unsafe.Offsetof(fpgaKernelRingHdr{}.SQTail) - 0x040]byte
	_ [0x080 - unsafe.Offsetof(fpgaKernelRingHdr{}.SQHead)]byte
	_ [unsafe.Offsetof(fpgaKernelRingHdr{}.SQHead) - 0x080]byte
	_ [0x0c0 - unsafe.Offsetof(fpgaKernelRingHdr{}.CQTail)]byte
	_ [unsafe.Offsetof(fpgaKernelRingHdr{}.CQTail) - 0x0c0]byte
	_ [0x100 - unsafe.Offsetof(fpgaKernelRingHdr{}.CQHead)]byte
	_ [unsafe.Offsetof(fpgaKernelRingHdr{}.CQHead) - 0x100]byte
	_ [0x140 - unsafe.Offsetof(fpgaKernelRingHdr{}.CQE)]byte
	_ [unsafe.Offsetof(fpgaKernelRingHdr{}.CQE) - 0x140]byte
	_ [0x340 - unsafe.Offsetof(fpgaKernelRingHdr{}.SQE)]byte
	_ [unsafe.Offsetof(fpgaKernelRingHdr{}.SQE) - 0x340]byte
	_ [0x1000 - unsafe.Offsetof(fpgaKernelRingHdr{}.Jobs)]byte
	_ [unsafe.Offsetof(fpgaKernelRingHdr{}.Jobs) - 0x1000]byte
)

type fpgaRingWaiter struct {
	cookie uint32
	done   uint32
	res    int32
}

type fpgaShmRing struct {
	dev      *fpgaArenaDevice
	hdr      *fpgaKernelRingHdr
	bankFree atomic.Uint64
	cookieGn atomic.Uint32
	sqMu     sync.Mutex
	cqMu     sync.Mutex
	waiters  [fpgaRingEntries]fpgaRingWaiter
	kickHook func(flags uint32) error
}

func (d *fpgaArenaDevice) initShmRing() {
	if d == nil || len(d.arena) < fpgaRingCtrlMinArena {
		return
	}
	hdr := (*fpgaKernelRingHdr)(unsafe.Pointer(&d.arena[fpgaRingCtrlOff]))
	if atomic.LoadUint32(&hdr.RingMagic) != fpgaRingMagic ||
		atomic.LoadUint32(&hdr.RingVer) != fpgaRingVer ||
		atomic.LoadUint32(&hdr.SQEntries) != fpgaRingEntries {
		return
	}
	r := &fpgaShmRing{
		dev: d,
		hdr: hdr,
	}
	r.bankFree.Store(^uint64(0))
	d.ring = r
}

func (d *fpgaArenaDevice) RingActive() bool {
	return d != nil && d.ring != nil
}

func (d *fpgaArenaDevice) ReadCachedXADC() (tempRaw, volt1Raw, volt2Raw, vipOps, quicOps uint32, ok bool) {
	if d == nil || d.ring == nil || d.ring.hdr == nil {
		return 0, 0, 0, 0, 0, false
	}
	h := d.ring.hdr
	t := atomic.LoadUint32(&h.XADCTempRaw)
	v1 := atomic.LoadUint32(&h.XADCVolt1Raw)
	v2 := atomic.LoadUint32(&h.XADCVolt2Raw)
	vip := atomic.LoadUint32(&h.VIPOpsRaw)
	qop := atomic.LoadUint32(&h.QUICOpsRaw)
	if (t & 0xfff) == 0 {
		return 0, 0, 0, vip, qop, false
	}
	return t, v1, v2, vip, qop, true
}

func (r *fpgaShmRing) tryAcquireBank(vip bool) (uint32, bool) {
	for {
		cur := r.bankFree.Load()
		if vip {
			if cur == 0 {
				return 0, false
			}
			idx := uint32(63 - bits.LeadingZeros64(cur))
			bit := uint64(1) << idx
			if r.bankFree.CompareAndSwap(cur, cur&^bit) {
				return idx, true
			}
			continue
		}
		cand := cur & 0x0fffffffffffffff
		if cand == 0 {
			return 0, false
		}
		idx := uint32(bits.TrailingZeros64(cand))
		bit := uint64(1) << idx
		if r.bankFree.CompareAndSwap(cur, cur&^bit) {
			return idx, true
		}
	}
}

func (r *fpgaShmRing) releaseBank(idx uint32) {
	if idx >= fpgaRingEntries {
		return
	}
	bit := uint64(1) << idx
	for {
		cur := r.bankFree.Load()
		if cur&bit != 0 {
			return
		}
		if r.bankFree.CompareAndSwap(cur, cur|bit) {
			return
		}
	}
}

func (r *fpgaShmRing) kickVIPSpin() error {
	if r.kickHook != nil {
		return r.kickHook(fpgaRingKickVIPSpin)
	}
	if r.dev == nil || r.dev.file == nil {
		return ErrUnavailable
	}
	fl := uint32(fpgaRingKickVIPSpin)
	_, _, errno := syscall.RawSyscall(
		syscall.SYS_IOCTL,
		r.dev.fd,
		fpgaIocRingKick,
		uintptr(unsafe.Pointer(&fl)),
	)
	runtime.KeepAlive(&fl)
	if errno != 0 {
		return errno
	}
	return nil
}

func (r *fpgaShmRing) kickNonblock() error {
	if r.kickHook != nil {
		return r.kickHook(fpgaRingKickNonblock)
	}
	if r.dev == nil || r.dev.file == nil {
		return ErrUnavailable
	}
	fl := uint32(fpgaRingKickNonblock)
	_, _, errno := syscall.RawSyscall(
		syscall.SYS_IOCTL,
		r.dev.fd,
		fpgaIocRingKick,
		uintptr(unsafe.Pointer(&fl)),
	)
	runtime.KeepAlive(&fl)
	if errno != 0 {
		return errno
	}
	return nil
}

func (r *fpgaShmRing) kick(flags uint32) error {
	if r.kickHook != nil {
		return r.kickHook(flags)
	}
	if r.dev == nil || r.dev.file == nil {
		return ErrUnavailable
	}
	fl := flags
	for {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			r.dev.fd,
			fpgaIocRingKick,
			uintptr(unsafe.Pointer(&fl)),
		)
		runtime.KeepAlive(&fl)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

func (r *fpgaShmRing) reapCQ() int {
	r.cqMu.Lock()
	cqh := r.hdr.CQHead
	cqt := atomic.LoadUint32(&r.hdr.CQTail)
	reaped := 0
	for cqh != cqt {
		cqe := r.hdr.CQE[cqh&fpgaRingMask]
		bIdx := cqe.UserCookie & fpgaRingMask
		w := &r.waiters[bIdx]
		if atomic.LoadUint32(&w.cookie) == cqe.UserCookie {
			atomic.StoreInt32(&w.res, int32(cqe.Res))
			atomic.StoreUint32(&w.done, 1)
		}
		cqh++
		reaped++
	}
	if reaped > 0 {
		atomic.StoreUint32(&r.hdr.CQHead, cqh)
	}
	r.cqMu.Unlock()
	return reaped
}

type fpgaRingFrameSpan struct {
	start int
	count int
	flags uint32
	bank  uint32
	cook  uint32
}

// SubmitDescs pipelines 1..128 single-frame-compatible descriptors across the
// lockless SQ/CQ shared-memory ring at arena+0x1E0000 with zero copy_from_user.
// Oversized (>1840B continuation) jobs return used=false to run on 0xa000.
func (r *fpgaShmRing) SubmitDescs(descs []fpgaKernelJobDesc) (used bool, err error) {
	if r == nil || r.hdr == nil || len(descs) == 0 {
		return false, nil
	}
	for i := range descs {
		j := &descs[i]
		if j.AADLen > 1800 || j.DataLen > 1840 || int(j.AADLen)+int(j.DataLen) > 1880 {
			return false, nil
		}
	}

	idx := 0
	for idx < len(descs) {
		var spans [fpgaRingMaxBurstSQEs]fpgaRingFrameSpan
		nSpans := 0

		for idx < len(descs) && nSpans < fpgaRingMaxBurstSQEs {
			wantVIP := (descs[idx].JobFlags&FPGAJobFlagVIP) != 0 && (FPGABatchHeaderLen+fpgaJobWireSize(int(descs[idx].AADLen), int(descs[idx].DataLen))) <= 576
			bank, ok := r.tryAcquireBank(wantVIP)
			if !ok {
				if nSpans == 0 {
					return false, nil
				}
				break
			}
			start := idx
			wireOff := FPGABatchHeaderLen
			anyVIP := false
			for idx < len(descs) && (idx-start) < fpgaRingJobsPerSQE {
				j := &descs[idx]
				wlen := fpgaJobWireSize(int(j.AADLen), int(j.DataLen))
				if idx > start && wireOff+wlen > FPGAMaxFrameLen {
					break
				}
				if wireOff+wlen > FPGAMaxFrameLen {
					for k := 0; k < nSpans; k++ {
						r.releaseBank(spans[k].bank)
					}
					r.releaseBank(bank)
					return false, nil
				}
				if (j.JobFlags & FPGAJobFlagVIP) != 0 {
					anyVIP = true
				}
				wireOff += wlen
				idx++
			}
			cnt := idx - start
			var fl uint32
			_ = anyVIP
			if wireOff <= 576 {
				fl = uint32(FPGABatchFlagVIP)
			}
			gen := r.cookieGn.Add(1)
			if gen == 0 {
				gen = r.cookieGn.Add(1)
			}
			cook := (gen << 6) | (bank & fpgaRingMask)
			w := &r.waiters[bank]
			atomic.StoreUint32(&w.done, 0)
			atomic.StoreInt32(&w.res, 0)
			atomic.StoreUint32(&w.cookie, cook)

			jBase := int(bank) * fpgaRingJobsPerSQE
			copy(r.hdr.Jobs[jBase:jBase+cnt], descs[start:start+cnt])

			spans[nSpans] = fpgaRingFrameSpan{
				start: start,
				count: cnt,
				flags: fl,
				bank:  bank,
				cook:  cook,
			}
			nSpans++
		}

		r.sqMu.Lock()
		sqt := r.hdr.SQTail
		for k := 0; k < nSpans; k++ {
			sp := &spans[k]
			r.hdr.SQE[(sqt+uint32(k))&fpgaRingMask] = fpgaKernelSQE{
				UserCookie: sp.cook,
				JobBaseIdx: uint16(sp.bank * fpgaRingJobsPerSQE),
				NumJobs:    uint16(sp.count),
				Flags:      sp.flags,
			}
		}
		atomic.StoreUint32(&r.hdr.SQTail, sqt+uint32(nSpans))
		r.sqMu.Unlock()

		if nSpans > 1 {
			fpgaStats.ringZeroSyscall.Add(uint64(nSpans - 1))
		}

		allDone := func() bool {
			for k := 0; k < nSpans; k++ {
				if atomic.LoadUint32(&r.waiters[spans[k].bank].done) == 0 {
					return false
				}
			}
			return true
		}

		r.reapCQ()
		if !allDone() && nSpans == 1 && (spans[0].flags&uint32(FPGABatchFlagVIP)) != 0 {
			_ = r.kickVIPSpin()
			r.reapCQ()
		}

		var kickErr error
		if !allDone() {
			deadline := time.Now().Add(250 * time.Millisecond)
			for !allDone() {
				r.reapCQ()
				if allDone() {
					break
				}
				if time.Now().After(deadline) {
					kickErr = syscall.ETIMEDOUT
					break
				}
				if kErr := r.kick(fpgaRingKickWaitOne); kErr != nil {
					kickErr = kErr
					break
				}
				r.reapCQ()
			}
		}

		var firstRes int32
		for k := 0; k < nSpans; k++ {
			sp := &spans[k]
			w := &r.waiters[sp.bank]
			if atomic.LoadUint32(&w.done) != 0 {
				if res := atomic.LoadInt32(&w.res); res < 0 && firstRes == 0 {
					firstRes = res
				} else if res >= 0 {
					jBase := int(sp.bank) * fpgaRingJobsPerSQE
					for m := 0; m < sp.count; m++ {
						src := &r.hdr.Jobs[jBase+m]
						dst := &descs[sp.start+m]
						dst.Status = src.Status
						if dst.Decrypt == 0 {
							dst.Tag = src.Tag
						}
					}
				}
			}
			atomic.StoreUint32(&w.cookie, 0)
			r.releaseBank(sp.bank)
		}

		if kickErr != nil {
			return true, kickErr
		}
		if firstRes < 0 {
			return true, syscall.Errno(-firstRes)
		}
	}
	return true, nil
}
