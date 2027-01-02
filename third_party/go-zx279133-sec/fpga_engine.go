// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"errors"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type fpgaShadowSlot struct {
	inUse  bool
	alg    uint8
	keyLen uint8
	key    [32]byte
}

type fpgaPendingReq struct {
	job  FPGAJob
	done chan error
}

// FPGAEngine manages Artix-7 XC7A100T Mode B key slots (0..499) and zero-delay
// micro-batched 0x88B5 packet offload across the 4-slot FPGA ring.
type FPGAEngine struct {
	tr        FPGATransport
	arena     *fpgaArenaDevice
	magicVer  uint32
	cryptoCap uint32

	coalMu     sync.Mutex
	coalQueue  []*fpgaCoalItem
	vipMu      sync.Mutex
	vipActive  int
	vipQueue   []*fpgaCoalItem
	coalActive int
	arenaBusy   atomic.Int32
	largeActive atomic.Int32

	slotMu    sync.Mutex
	slots     [FPGAModeBMaxKeySlots]fpgaShadowSlot
	nextHint  int
	keyProgMu sync.Mutex

	reqCh       chan *fpgaPendingReq
	stopCh      chan struct{}
	stopOnce    sync.Once
	wg          sync.WaitGroup
	nextBatchID atomic.Uint32

	consecTimeouts atomic.Uint32
	cooldownUntil  atomic.Int64
	needReprobe    atomic.Bool
	everSentData   atomic.Bool
	recoverMu      sync.Mutex
	scratchStamped atomic.Bool
	reprogramGen   atomic.Uint64
}

var (
	fpgaGlobalMu     sync.Mutex
	fpgaGlobalEngine *FPGAEngine
	fpgaProbeFailed  int64 // unix nano of last failed probe (2s retry backoff)
	fpgaCustomOpener func() (FPGATransport, error)

	fpgaStats struct {
		activeSlots      atomic.Int64
		totalAllocated   atomic.Uint64
		totalReleased    atomic.Uint64
		slotFullFallback atomic.Uint64
		keyReprograms    atomic.Uint64
		txFrames         atomic.Uint64
		rxFrames         atomic.Uint64
		coalescedFrames  atomic.Uint64
		coalescedJobs    atomic.Uint64
		maxBatchJobs     atomic.Uint64
		timeouts         atomic.Uint64
		ringZeroSyscall  atomic.Uint64
		vipShortOps      atomic.Uint64
		quic1RTTHWPkts   atomic.Uint64
		quic1RTTHWBytes  atomic.Uint64
		quic1RTTSWFB     atomic.Uint64
		aesGCM           atomicAlgStats
		chacha20         atomicAlgStats
	}
)

func resetFPGATelemetryCounters() {
	fpgaStats.totalAllocated.Store(0)
	fpgaStats.totalReleased.Store(0)
	fpgaStats.slotFullFallback.Store(0)
	fpgaStats.keyReprograms.Store(0)
	fpgaStats.txFrames.Store(0)
	fpgaStats.rxFrames.Store(0)
	fpgaStats.coalescedFrames.Store(0)
	fpgaStats.coalescedJobs.Store(0)
	fpgaStats.maxBatchJobs.Store(0)
	fpgaStats.timeouts.Store(0)
	fpgaStats.ringZeroSyscall.Store(0)
	fpgaStats.vipShortOps.Store(0)
	fpgaStats.quic1RTTHWPkts.Store(0)
	fpgaStats.quic1RTTHWBytes.Store(0)
	fpgaStats.quic1RTTSWFB.Store(0)
	fpgaStats.aesGCM.reset()
	fpgaStats.chacha20.reset()
}

// SetFPGATransportForTest installs a custom/mock FPGATransport (or nil to reset)
// and returns a cleanup function for unit and race tests.
func SetFPGATransportForTest(tr FPGATransport) func() {
	fpgaGlobalMu.Lock()
	prevEngine := fpgaGlobalEngine
	fpgaGlobalEngine = nil
	fpgaProbeFailed = 0
	if tr != nil {
		fpgaCustomOpener = func() (FPGATransport, error) { return tr, nil }
	} else {
		fpgaCustomOpener = nil
	}
	fpgaGlobalMu.Unlock()

	if prevEngine != nil {
		_ = prevEngine.Close()
	}
	fpgaStats.activeSlots.Store(0)
	resetFPGATelemetryCounters()

	return func() {
		fpgaGlobalMu.Lock()
		cur := fpgaGlobalEngine
		fpgaGlobalEngine = nil
		fpgaCustomOpener = nil
		fpgaProbeFailed = 0
		fpgaGlobalMu.Unlock()
		if cur != nil {
			_ = cur.Close()
		}
		fpgaStats.activeSlots.Store(0)
		resetFPGATelemetryCounters()
	}
}

func isSupportedFPGAMagicVer(ver uint32) bool {
	return ver == FPGAMagicVerM3 || ver == FPGAMagicVerM4 || ver == FPGAMagicVerM5
}

// DefaultFPGAEngine probes and returns the singleton Mode B FPGAEngine when
// enabled by policy and reachable over fpga0 (0x88B6 REG_MAGIC_VER check).
func DefaultFPGAEngine() (*FPGAEngine, error) {
	if !FPGAOffloadEnabled() {
		return nil, ErrUnavailable
	}
	fpgaGlobalMu.Lock()
	defer fpgaGlobalMu.Unlock()

	if fpgaGlobalEngine != nil {
		return fpgaGlobalEngine, nil
	}
	now := time.Now().UnixNano()
	if fpgaCustomOpener == nil && fpgaProbeFailed > 0 && now-fpgaProbeFailed < int64(2*time.Second) {
		return nil, ErrUnavailable
	}

	if fpgaCustomOpener == nil {
		if arenaDev, aErr := openFPGAArenaDevice(); aErr == nil && arenaDev != nil {
			eng := &FPGAEngine{
				arena:     arenaDev,
				magicVer:  arenaDev.MagicVer(),
				cryptoCap: arenaDev.CryptoCap(),
				stopCh:    make(chan struct{}),
			}
			fpgaGlobalEngine = eng
			fpgaProbeFailed = 0
			return eng, nil
		} else if errors.Is(aErr, syscall.EBUSY) || errors.Is(aErr, syscall.EAGAIN) {
			fpgaProbeFailed = now
			return nil, ErrUnavailable
		}
	}

	var (
		tr  FPGATransport
		err error
	)
	if fpgaCustomOpener != nil {
		tr, err = fpgaCustomOpener()
	} else {
		tr, err = openDefaultFPGATransport(resolveFPGAIface(), resolveFPGADstMAC())
	}
	if err != nil || tr == nil {
		fpgaProbeFailed = now
		return nil, ErrUnavailable
	}

	ver, vErr := tr.CtrlRead(FPGARegMagicVer)
	if vErr != nil || !isSupportedFPGAMagicVer(ver) {
		if fpgaCustomOpener == nil {
			_ = tr.Close()
		}
		fpgaProbeFailed = now
		return nil, ErrUnavailable
	}
	capVal, cErr := tr.CtrlRead(FPGARegCryptoCap)
	if cErr != nil || capVal == 0 {
		if fpgaCustomOpener == nil {
			_ = tr.Close()
		}
		fpgaProbeFailed = now
		return nil, ErrUnavailable
	}

	eng := &FPGAEngine{
		tr:        tr,
		magicVer:  ver,
		cryptoCap: capVal,
		reqCh:     make(chan *fpgaPendingReq, 256),
		stopCh:    make(chan struct{}),
	}
	eng.stampScratchBestEffort()
	eng.wg.Add(1)
	go eng.workerLoop()
	fpgaGlobalEngine = eng
	fpgaProbeFailed = 0
	return eng, nil
}

// FPGAAvailable reports whether the Artix-7 Mode B engine is enabled and online.
func FPGAAvailable() bool {
	eng, err := DefaultFPGAEngine()
	return err == nil && eng != nil
}

// FPGAChaCha20Available reports whether ChaCha20-Poly1305 hardware offload is active.
func FPGAChaCha20Available() bool {
	eng, err := DefaultFPGAEngine()
	if err != nil || eng == nil {
		return false
	}
	return (eng.cryptoCap & (1 << 2)) != 0
}

// Close stops the background batch worker and closes the underlying sockets.
func (e *FPGAEngine) Close() error {
	if e == nil {
		return nil
	}
	e.stopOnce.Do(func() {
		close(e.stopCh)
		e.wg.Wait()
		if e.arena != nil {
			_ = e.arena.Close()
		}
		if fpgaCustomOpener == nil && e.tr != nil {
			_ = e.tr.Close()
		}
	})
	return nil
}

func (e *FPGAEngine) inCooldown() bool {
	until := e.cooldownUntil.Load()
	if until == 0 {
		return false
	}
	if time.Now().UnixNano() < until {
		return true
	}
	e.cooldownUntil.CompareAndSwap(until, 0)
	return false
}

func (e *FPGAEngine) recordWindowError() {
	fpgaStats.timeouts.Add(1)
	e.needReprobe.Store(true)
	if e.consecTimeouts.Add(1) >= 3 {
		e.cooldownUntil.Store(time.Now().Add(3 * time.Second).UnixNano())
	}
}

func (e *FPGAEngine) recordWindowSuccess(framesSent, totalJobs, maxJobsInFrame int) {
	e.consecTimeouts.Store(0)
	e.everSentData.Store(true)
	fpgaStats.txFrames.Add(uint64(framesSent))
	fpgaStats.rxFrames.Add(uint64(framesSent))
	if totalJobs > framesSent {
		fpgaStats.coalescedFrames.Add(uint64(framesSent))
		fpgaStats.coalescedJobs.Add(uint64(totalJobs))
	}
	for {
		cur := fpgaStats.maxBatchJobs.Load()
		if uint64(maxJobsInFrame) <= cur || fpgaStats.maxBatchJobs.CompareAndSwap(cur, uint64(maxJobsInFrame)) {
			break
		}
	}
}

func (e *FPGAEngine) maxJobDataLen() int {
	if e != nil && e.arena != nil {
		return e.arena.MaxRecordBytes()
	}
	return FPGAMaxSingleJobData
}

func (e *FPGAEngine) ctrlRead(addr uint16) (uint32, error) {
	if e.arena != nil {
		return e.arena.CtrlRead(addr)
	}
	return e.tr.CtrlRead(addr)
}

func (e *FPGAEngine) ctrlWrite(addr uint16, val uint32) error {
	if e.arena != nil {
		return e.arena.CtrlWrite(addr, val)
	}
	return e.tr.CtrlWrite(addr, val)
}

func (e *FPGAEngine) writeKeyEntryHardware(slot uint16, alg uint8, valid bool, key []byte) error {
	e.keyProgMu.Lock()
	defer e.keyProgMu.Unlock()

	if e.arena != nil {
		return e.arena.SetKey(slot, alg, valid, key)
	}

	var kbuf [32]byte
	copy(kbuf[:], key)
	if valid {
		for i := 0; i < 8; i++ {
			w := uint32(kbuf[i*4])<<24 |
				uint32(kbuf[i*4+1])<<16 |
				uint32(kbuf[i*4+2])<<8 |
				uint32(kbuf[i*4+3])
			if err := e.tr.CtrlWrite(FPGARegKeyDataBase+uint16(i*4), w); err != nil {
				return err
			}
		}
	}
	meta := uint32(0x80000000) | (uint32(alg&0x7) << 9) | uint32(slot&0x1ff)
	if valid {
		meta |= 1 << 12
	}
	return e.tr.CtrlWrite(FPGARegKeyMeta, meta)
}

func (e *FPGAEngine) stampScratchBestEffort() {
	if e == nil {
		return
	}
	if err := e.ctrlWrite(FPGARegScratch, fpgaScratchMagic); err == nil {
		e.scratchStamped.Store(true)
	}
}

func (e *FPGAEngine) hasActiveSlots() bool {
	e.slotMu.Lock()
	defer e.slotMu.Unlock()
	for i := 0; i < FPGAModeBMaxKeySlots; i++ {
		if e.slots[i].inUse {
			return true
		}
	}
	return false
}

func (e *FPGAEngine) reprogramAllShadowSlotsLocked() error {
	type activeEntry struct {
		slot uint16
		alg  uint8
		key  [32]byte
		klen uint8
	}
	var list []activeEntry
	e.slotMu.Lock()
	for i := 0; i < FPGAModeBMaxKeySlots; i++ {
		if e.slots[i].inUse {
			list = append(list, activeEntry{
				slot: uint16(i),
				alg:  e.slots[i].alg,
				key:  e.slots[i].key,
				klen: e.slots[i].keyLen,
			})
		}
	}
	e.slotMu.Unlock()
	for idx := range list {
		it := &list[idx]
		if wErr := e.writeKeyEntryHardware(it.slot, it.alg, true, it.key[:it.klen]); wErr != nil {
			return wErr
		}
	}
	e.stampScratchBestEffort()
	if len(list) > 0 {
		e.reprogramGen.Add(1)
		fpgaStats.keyReprograms.Add(1)
	}
	return nil
}

func (e *FPGAEngine) maybeRecoverAfterReset() error {
	if !e.needReprobe.Load() {
		return nil
	}
	e.recoverMu.Lock()
	defer e.recoverMu.Unlock()
	if !e.needReprobe.Load() {
		return nil
	}
	ver, err := e.ctrlRead(FPGARegMagicVer)
	if err != nil || !isSupportedFPGAMagicVer(ver) {
		return ErrUnavailable
	}
	needReprog := false
	if e.scratchStamped.Load() {
		if sc, sErr := e.ctrlRead(FPGARegScratch); sErr == nil && sc != fpgaScratchMagic {
			needReprog = true
		}
	}
	if !needReprog && e.everSentData.Load() {
		rxCnt, rErr := e.ctrlRead(FPGARegRxDataCount)
		if rErr != nil {
			return rErr
		}
		if rxCnt == 0 {
			needReprog = true
		}
	}
	if needReprog {
		if err := e.reprogramAllShadowSlotsLocked(); err != nil {
			return err
		}
	}
	e.needReprobe.Store(false)
	return nil
}

func (e *FPGAEngine) recoverOnJobStatusFail(startGen uint64, hasEncryptFail bool) bool {
	if e == nil || !e.hasActiveSlots() {
		return false
	}
	if e.reprogramGen.Load() != startGen {
		return true
	}
	e.recoverMu.Lock()
	defer e.recoverMu.Unlock()
	if e.reprogramGen.Load() != startGen {
		return true
	}
	ver, err := e.ctrlRead(FPGARegMagicVer)
	if err != nil || !isSupportedFPGAMagicVer(ver) {
		return false
	}
	needReprog := false
	if e.scratchStamped.Load() {
		if sc, sErr := e.ctrlRead(FPGARegScratch); sErr == nil && sc != fpgaScratchMagic {
			needReprog = true
		}
	} else if hasEncryptFail {
		needReprog = true
	}
	if !needReprog {
		return false
	}
	if err := e.reprogramAllShadowSlotsLocked(); err != nil {
		return false
	}
	e.needReprobe.Store(false)
	return true
}

func (e *FPGAEngine) allocSlot(alg uint8, key []byte) (uint16, error) {
	if e.inCooldown() {
		return 0, ErrUnavailable
	}
	_ = e.maybeRecoverAfterReset()

	e.slotMu.Lock()
	chosen := -1
	for off := 0; off < FPGAModeBMaxKeySlots; off++ {
		idx := (e.nextHint + off) % FPGAModeBMaxKeySlots
		if !e.slots[idx].inUse {
			chosen = idx
			e.slots[idx].inUse = true
			e.slots[idx].alg = alg
			e.slots[idx].keyLen = uint8(len(key))
			clear(e.slots[idx].key[:])
			copy(e.slots[idx].key[:], key)
			e.nextHint = (idx + 1) % FPGAModeBMaxKeySlots
			break
		}
	}
	e.slotMu.Unlock()

	if chosen < 0 {
		fpgaStats.slotFullFallback.Add(1)
		return 0, ErrUnavailable
	}

	if err := e.writeKeyEntryHardware(uint16(chosen), alg, true, key); err != nil {
		e.slotMu.Lock()
		clear(e.slots[chosen].key[:])
		e.slots[chosen].inUse = false
		e.slotMu.Unlock()
		e.recordWindowError()
		return 0, err
	}

	if !e.scratchStamped.Load() {
		e.stampScratchBestEffort()
	}
	fpgaStats.activeSlots.Add(1)
	fpgaStats.totalAllocated.Add(1)
	return uint16(chosen), nil
}

func (e *FPGAEngine) freeSlot(slot uint16) {
	if int(slot) >= FPGAModeBMaxKeySlots {
		return
	}
	e.slotMu.Lock()
	if !e.slots[slot].inUse {
		e.slotMu.Unlock()
		return
	}
	alg := e.slots[slot].alg
	clear(e.slots[slot].key[:])
	e.slots[slot].inUse = false
	e.slotMu.Unlock()

	fpgaStats.activeSlots.Add(-1)
	fpgaStats.totalReleased.Add(1)
	if !e.inCooldown() {
		_ = e.writeKeyEntryHardware(slot, alg, false, nil)
	}
}

// allocSlotPair allocates an adjacent (2k, 2k+1) BRAM key-slot pair for RFC 9001
// single-pass QUIC 1-RTT offload (2k = AEAD payload key, 2k+1 = HP mask key).
func (e *FPGAEngine) allocSlotPair(alg uint8, aeadKey, hpKey []byte) (uint16, error) {
	if e.inCooldown() {
		return 0, ErrUnavailable
	}
	_ = e.maybeRecoverAfterReset()

	e.slotMu.Lock()
	chosen := -1
	startEven := e.nextHint &^ 1
	for off := 0; off < FPGAModeBMaxKeySlots; off += 2 {
		idx := (startEven + off) % FPGAModeBMaxKeySlots
		if idx+1 < FPGAModeBMaxKeySlots && !e.slots[idx].inUse && !e.slots[idx+1].inUse {
			chosen = idx
			e.slots[idx].inUse = true
			e.slots[idx].alg = alg
			e.slots[idx].keyLen = uint8(len(aeadKey))
			clear(e.slots[idx].key[:])
			copy(e.slots[idx].key[:], aeadKey)

			e.slots[idx+1].inUse = true
			e.slots[idx+1].alg = alg
			e.slots[idx+1].keyLen = uint8(len(hpKey))
			clear(e.slots[idx+1].key[:])
			copy(e.slots[idx+1].key[:], hpKey)

			e.nextHint = (idx + 2) % FPGAModeBMaxKeySlots
			break
		}
	}
	e.slotMu.Unlock()

	if chosen < 0 {
		fpgaStats.slotFullFallback.Add(1)
		return 0, ErrUnavailable
	}

	if err := e.writeKeyEntryHardware(uint16(chosen), alg, true, aeadKey); err != nil {
		e.slotMu.Lock()
		clear(e.slots[chosen].key[:])
		clear(e.slots[chosen+1].key[:])
		e.slots[chosen].inUse = false
		e.slots[chosen+1].inUse = false
		e.slotMu.Unlock()
		e.recordWindowError()
		return 0, err
	}
	if err := e.writeKeyEntryHardware(uint16(chosen+1), alg, true, hpKey); err != nil {
		_ = e.writeKeyEntryHardware(uint16(chosen), alg, false, nil)
		e.slotMu.Lock()
		clear(e.slots[chosen].key[:])
		clear(e.slots[chosen+1].key[:])
		e.slots[chosen].inUse = false
		e.slots[chosen+1].inUse = false
		e.slotMu.Unlock()
		e.recordWindowError()
		return 0, err
	}

	if !e.scratchStamped.Load() {
		e.stampScratchBestEffort()
	}
	fpgaStats.activeSlots.Add(2)
	fpgaStats.totalAllocated.Add(2)
	return uint16(chosen), nil
}

func (e *FPGAEngine) freeSlotPair(evenSlot uint16) {
	e.freeSlot(evenSlot)
	e.freeSlot(evenSlot + 1)
}

func (e *FPGAEngine) workerLoop() {
	defer e.wg.Done()

	var txBufs [FPGARingWindow][FPGAMaxFrameLen]byte
	var rxBufs [FPGARingWindow][2048]byte
	var txSlices [FPGARingWindow][]byte
	var rxSlices [FPGARingWindow][]byte
	for i := 0; i < FPGARingWindow; i++ {
		rxSlices[i] = rxBufs[i][:]
	}

	var frameReqs [FPGARingWindow][]*fpgaPendingReq
	var frameJobs [FPGARingWindow][]FPGAJob
	for i := 0; i < FPGARingWindow; i++ {
		frameReqs[i] = make([]*fpgaPendingReq, 0, FPGAMaxBatchJobs)
		frameJobs[i] = make([]FPGAJob, 0, FPGAMaxBatchJobs)
	}

	var carry *fpgaPendingReq

	for {
		var first *fpgaPendingReq
		if carry != nil {
			first = carry
			carry = nil
		} else {
			select {
			case <-e.stopCh:
				return
			case req := <-e.reqCh:
				first = req
			}
		}
		if first == nil {
			continue
		}

		if e.inCooldown() {
			first.done <- ErrUnavailable
			continue
		}
		if e.needReprobe.Load() {
			if err := e.maybeRecoverAfterReset(); err != nil {
				e.recordWindowError()
				first.done <- err
				continue
			}
		}

		for i := 0; i < FPGARingWindow; i++ {
			frameReqs[i] = frameReqs[i][:0]
			frameJobs[i] = frameJobs[i][:0]
		}

		curFrame := 0
		curBytes := FPGABatchHeaderLen + fpgaJobWireSize(len(first.job.AAD), len(first.job.Data))
		frameReqs[0] = append(frameReqs[0], first)
		frameJobs[0] = append(frameJobs[0], first.job)

	drainLoop:
		for {
			select {
			case nxt := <-e.reqCh:
				if nxt == nil {
					break drainLoop
				}
				wlen := fpgaJobWireSize(len(nxt.job.AAD), len(nxt.job.Data))
				if len(frameJobs[curFrame]) < FPGAMaxBatchJobs && curBytes+wlen <= FPGAMaxFrameLen {
					frameReqs[curFrame] = append(frameReqs[curFrame], nxt)
					frameJobs[curFrame] = append(frameJobs[curFrame], nxt.job)
					curBytes += wlen
				} else if curFrame+1 < FPGARingWindow {
					curFrame++
					curBytes = FPGABatchHeaderLen + wlen
					frameReqs[curFrame] = append(frameReqs[curFrame], nxt)
					frameJobs[curFrame] = append(frameJobs[curFrame], nxt.job)
				} else {
					carry = nxt
					break drainLoop
				}
			default:
				break drainLoop
			}
		}

		win := curFrame + 1
		totalJobs := 0
		maxJobs := 0
		encodeErr := false
		for f := 0; f < win; f++ {
			bid := uint16(e.nextBatchID.Add(1))
			flen, err := EncodeFPGABatchFrame(txBufs[f][:], e.tr.DstMAC(), e.tr.SrcMAC(), bid, frameJobs[f])
			if err != nil {
				encodeErr = true
				break
			}
			txSlices[f] = txBufs[f][:flen]
			totalJobs += len(frameJobs[f])
			if len(frameJobs[f]) > maxJobs {
				maxJobs = len(frameJobs[f])
			}
		}
		if encodeErr {
			for f := 0; f < win; f++ {
				for _, r := range frameReqs[f] {
					r.done <- ErrInvalidArg
				}
			}
			continue
		}

		gotLens, exErr := e.tr.ExchangeBatchWindow(txSlices[:win], rxSlices[:win])
		if exErr != nil {
			e.recordWindowError()
			for f := 0; f < win; f++ {
				for _, r := range frameReqs[f] {
					r.done <- exErr
				}
			}
			continue
		}

		decodeOK := true
		for f := 0; f < win; f++ {
			if _, ok := DecodeFPGABatchReply(rxSlices[f][:gotLens[f]], frameJobs[f]); !ok {
				decodeOK = false
				break
			}
		}
		if !decodeOK {
			e.recordWindowError()
			for f := 0; f < win; f++ {
				for _, r := range frameReqs[f] {
					r.done <- ErrUnavailable
				}
			}
			continue
		}

		e.recordWindowSuccess(win, totalJobs, maxJobs)
		for f := 0; f < win; f++ {
			for jIdx, r := range frameReqs[f] {
				r.job.Status = frameJobs[f][jIdx].Status
				r.job.OutTag = frameJobs[f][jIdx].OutTag
				r.done <- nil
			}
		}
	}
}

// SubmitJobs executes a slice of Mode B AEAD jobs directly across the 4-frame FPGA ring.
func (e *FPGAEngine) SubmitJobs(jobs []FPGAJob) error {
	if e == nil || len(jobs) == 0 {
		return ErrInvalidArg
	}
	if e.inCooldown() {
		return ErrUnavailable
	}
	if e.needReprobe.Load() {
		if err := e.maybeRecoverAfterReset(); err != nil {
			e.recordWindowError()
			return err
		}
	}
	if e.arena != nil {
		return e.submitJobsViaArena(jobs)
	}

	var txBufs [FPGARingWindow][FPGAMaxFrameLen]byte
	var rxBufs [FPGARingWindow][2048]byte
	var txSlices [FPGARingWindow][]byte
	var rxSlices [FPGARingWindow][]byte
	for i := 0; i < FPGARingWindow; i++ {
		rxSlices[i] = rxBufs[i][:]
	}

	idx := 0
	for idx < len(jobs) {
		var winSlices [FPGARingWindow][]FPGAJob
		win := 0
		totalJobs := 0
		maxJobs := 0

		for win < FPGARingWindow && idx < len(jobs) {
			start := idx
			curBytes := FPGABatchHeaderLen
			for idx < len(jobs) && (idx-start) < FPGAMaxBatchJobs {
				wlen := fpgaJobWireSize(len(jobs[idx].AAD), len(jobs[idx].Data))
				if wlen+FPGABatchHeaderLen > FPGAMaxFrameLen {
					return ErrInvalidArg
				}
				if curBytes+wlen > FPGAMaxFrameLen {
					break
				}
				curBytes += wlen
				idx++
			}
			winSlices[win] = jobs[start:idx]
			bid := uint16(e.nextBatchID.Add(1))
			flen, err := EncodeFPGABatchFrame(txBufs[win][:], e.tr.DstMAC(), e.tr.SrcMAC(), bid, winSlices[win])
			if err != nil {
				return err
			}
			txSlices[win] = txBufs[win][:flen]
			cnt := len(winSlices[win])
			totalJobs += cnt
			if cnt > maxJobs {
				maxJobs = cnt
			}
			win++
		}

		gotLens, err := e.tr.ExchangeBatchWindow(txSlices[:win], rxSlices[:win])
		if err != nil {
			e.recordWindowError()
			return err
		}
		for f := 0; f < win; f++ {
			if _, ok := DecodeFPGABatchReply(rxSlices[f][:gotLens[f]], winSlices[f]); !ok {
				e.recordWindowError()
				return ErrUnavailable
			}
		}
		e.recordWindowSuccess(win, totalJobs, maxJobs)
	}
	return nil
}

// SnapshotFPGATelemetry returns a JSON-serializable snapshot of Mode B state and counters.
func SnapshotFPGATelemetry() FPGATelemetrySnapshot {
	policy := string(ResolveFPGAPolicy())
	iface := resolveFPGAIface()
	snap := FPGATelemetrySnapshot{
		Policy:                 policy,
		Iface:                  iface,
		ActiveSlots:            fpgaStats.activeSlots.Load(),
		MaxSlots:               FPGAModeBMaxKeySlots,
		TotalAllocated:         fpgaStats.totalAllocated.Load(),
		TotalReleased:          fpgaStats.totalReleased.Load(),
		SlotFullFallback:       fpgaStats.slotFullFallback.Load(),
		KeyReprograms:          fpgaStats.keyReprograms.Load(),
		TXFrames:               fpgaStats.txFrames.Load(),
		RXFrames:               fpgaStats.rxFrames.Load(),
		CoalescedFrames:        fpgaStats.coalescedFrames.Load(),
		CoalescedJobs:          fpgaStats.coalescedJobs.Load(),
		MaxBatchJobs:           fpgaStats.maxBatchJobs.Load(),
		Timeouts:               fpgaStats.timeouts.Load(),
		RingZeroSyscallBatches: fpgaStats.ringZeroSyscall.Load(),
		VIPShortOps:            fpgaStats.vipShortOps.Load(),
		QUIC1RTTHWPkts:         fpgaStats.quic1RTTHWPkts.Load(),
		QUIC1RTTHWBytes:        fpgaStats.quic1RTTHWBytes.Load(),
		QUIC1RTTSWFBPkts:       fpgaStats.quic1RTTSWFB.Load(),
		AESGCM:                 fpgaStats.aesGCM.snapshot(),
		ChaCha20Poly1305:       fpgaStats.chacha20.snapshot(),
	}
	fpgaGlobalMu.Lock()
	eng := fpgaGlobalEngine
	fpgaGlobalMu.Unlock()
	if eng != nil {
		snap.Available = true
		snap.InCooldown = eng.inCooldown()
		if eng.arena != nil {
			snap.Iface = "/dev/zte-fpga-crypto"
			snap.RingActive = eng.arena.RingActive()
			kTx, kRx := eng.arena.RefreshTelemetry()
			if kTx > snap.TXFrames {
				snap.TXFrames = kTx
			}
			if kRx > snap.RXFrames {
				snap.RXFrames = kRx
			}
			if tRaw, v1Raw, v2Raw, vipHw, qHw, xok := eng.arena.ReadCachedXADC(); xok {
				snap.TempC, snap.TempMaxC, snap.VCCIntMV, snap.VCCAuxMV, snap.VCCBramMV, snap.OTAlarm =
					DecodeXADCTelemetry(tRaw, v1Raw, v2Raw)
				if uint64(vipHw) > snap.VIPShortOps {
					snap.VIPShortOps = uint64(vipHw)
				}
				if uint64(qHw) > snap.QUIC1RTTHWPkts {
					snap.QUIC1RTTHWPkts = uint64(qHw)
				}
			}
		} else if eng.tr != nil {
			snap.Iface = eng.tr.Iface()
			if (eng.cryptoCap & FPGACapXADC) != 0 && !eng.inCooldown() {
				tRaw, e1 := eng.tr.CtrlRead(FPGARegXADCTemp)
				v1Raw, e2 := eng.tr.CtrlRead(FPGARegXADCVolt1)
				v2Raw, e3 := eng.tr.CtrlRead(FPGARegXADCVolt2)
				if e1 == nil && e2 == nil && e3 == nil && (tRaw&0xfff) != 0 {
					snap.TempC, snap.TempMaxC, snap.VCCIntMV, snap.VCCAuxMV, snap.VCCBramMV, snap.OTAlarm =
						DecodeXADCTelemetry(tRaw, v1Raw, v2Raw)
				}
			}
		}
		snap.MagicVerHex = fmt.Sprintf("0x%08x", eng.magicVer)
		snap.CryptoCapHex = fmt.Sprintf("0x%08x", eng.cryptoCap)
	}
	return snap
}

// fpgaAEAD implements cipher.AEAD + io.Closer + ArenaBatchAEAD over an Artix-7 Mode B key slot.
type fpgaAEAD struct {
	eng      *FPGAEngine
	slot     uint16
	alg      uint8
	minBytes int
	fallback cipher.AEAD // BTTL SEC hardware AEAD (for >1840B AES-GCM) or software AEAD
	soft     cipher.AEAD // zero-syscall software AEAD for <128B headers
	closed   atomic.Bool
}

// NewFPGAAESGCM allocates a Mode B AES-128-GCM or AES-256-GCM hardware AEAD slot.
// oversizeFallback (optional, e.g. BTTL SEC AEAD) handles >1840B records in DMA hardware.
func NewFPGAAESGCM(key []byte, oversizeFallback cipher.AEAD) (cipher.AEAD, bool, error) {
	var alg uint8
	switch len(key) {
	case 16:
		alg = FPGAAlgAES128GCM
	case 32:
		alg = FPGAAlgAES256GCM
	default:
		blk, err := aes.NewCipher(key)
		if err != nil {
			return nil, false, err
		}
		sw, err := cipher.NewGCM(blk)
		return sw, false, err
	}

	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, err
	}
	soft, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, false, err
	}
	fb := oversizeFallback
	if fb == nil {
		fb = soft
	}

	eng, err := DefaultFPGAEngine()
	if err != nil || eng == nil {
		return fb, false, nil
	}
	slot, err := eng.allocSlot(alg, key)
	if err != nil {
		return fb, false, nil
	}
	return &fpgaAEAD{
		eng:      eng,
		slot:     slot,
		alg:      alg,
		minBytes: FPGADefaultMinBytes,
		fallback: fb,
		soft:     soft,
	}, true, nil
}

// NewFPGAChaCha20Poly1305 allocates a Mode B ChaCha20-Poly1305 hardware AEAD slot.
func NewFPGAChaCha20Poly1305(key []byte, softFallback cipher.AEAD) (cipher.AEAD, bool, error) {
	if len(key) != 32 {
		return nil, false, ErrInvalidArg
	}
	soft := softFallback
	if soft == nil {
		var err error
		soft, err = NewSoftwareChaCha20Poly1305(key)
		if err != nil {
			return nil, false, err
		}
	}
	eng, err := DefaultFPGAEngine()
	if err != nil || eng == nil || (eng.cryptoCap&(1<<2)) == 0 {
		return soft, false, nil
	}
	slot, err := eng.allocSlot(FPGAAlgChaCha20Poly1305, key)
	if err != nil {
		return soft, false, nil
	}
	return &fpgaAEAD{
		eng:      eng,
		slot:     slot,
		alg:      FPGAAlgChaCha20Poly1305,
		minBytes: FPGADefaultMinBytes,
		fallback: soft,
		soft:     soft,
	}, true, nil
}

// NewChaCha20Poly1305 creates an FPGA-offloaded ChaCha20-Poly1305 AEAD when available,
// or falls back transparently to pure-Go RFC 8439 ChaCha20-Poly1305.
func NewChaCha20Poly1305(key []byte) (cipher.AEAD, error) {
	a, _, err := NewFPGAChaCha20Poly1305(key, nil)
	return a, err
}

func (a *fpgaAEAD) NonceSize() int { return 12 }
func (a *fpgaAEAD) Overhead() int  { return 16 }

func (a *fpgaAEAD) statsBucket() *atomicAlgStats {
	if a.alg == FPGAAlgChaCha20Poly1305 {
		return &fpgaStats.chacha20
	}
	return &fpgaStats.aesGCM
}

func (a *fpgaAEAD) Close() error {
	if a == nil || !a.closed.CompareAndSwap(false, true) {
		return nil
	}
	if a.eng != nil {
		a.eng.freeSlot(a.slot)
	}
	if a.fallback != nil && a.fallback != a.soft {
		CloseAEAD(a.fallback)
	}
	return nil
}

func (a *fpgaAEAD) canOffload(aadLen, dataLen int) (bool, FallbackReason) {
	if a.closed.Load() {
		return false, FallbackClosed
	}
	if a.eng == nil || a.eng.inCooldown() {
		return false, FallbackIOCTLErr
	}
	if a.eng.arena != nil {
		// Adaptive small-packet fast-bypass: <64B always runs inline; 64..255B runs inline
		// when FPGA queue is idle (~1.2us zero-syscall), or coalesces into HW under burst load!
		if dataLen < fpgaArenaMinHWBytes ||
			(dataLen < fpgaArenaSmallBypassBytes && a.eng.arenaBusy.Load() == 0) {
			return false, FallbackShortPayload
		}
		maxD := a.eng.maxJobDataLen()
		if aadLen > 1800 || dataLen > maxD || aadLen+dataLen > 65535 {
			return false, FallbackOversize
		}
		return true, FallbackNone
	}
	if dataLen < a.minBytes {
		return false, FallbackShortPayload
	}
	if dataLen > FPGAMaxSingleJobData || aadLen+dataLen > FPGAMaxSingleJobTotal {
		return false, FallbackOversize
	}
	return true, FallbackNone
}

func (a *fpgaAEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != 12 {
		panic("zx279133sec: bad AEAD nonce length")
	}
	pLen := len(plaintext)
	ok, reason := a.canOffload(len(additionalData), pLen)
	if !ok {
		a.statsBucket().tx.recordSW(pLen, reason)
		if reason == FallbackShortPayload {
			return a.soft.Seal(dst, nonce, plaintext, additionalData)
		}
		return a.fallback.Seal(dst, nonce, plaintext, additionalData)
	}

	ret, out := sliceForAppend(dst, pLen+FPGATagLen)
	if inexactOverlap(out, plaintext) {
		panic("zx279133sec: invalid buffer overlap")
	}
	// Copy input plaintext before overwriting out when Seal is called in-place (dst == plaintext[:0]).
	inData := plaintext
	if pLen > 0 && &out[0] == &plaintext[0] {
		cp := make([]byte, pLen)
		copy(cp, plaintext)
		inData = cp
	}

	startGen := a.eng.reprogramGen.Load()
	if a.eng.arena != nil {
		jb := FPGAJob{
			KeyID:   a.slot,
			Alg:     a.alg,
			Decrypt: false,
			AAD:     additionalData,
			Data:    inData,
			OutData: out[:pLen],
		}
		copy(jb.Nonce[:], nonce)
		if err := a.eng.submitArenaCoalesced(&jb); err == nil {
			if jb.Status == 0 {
				copy(out[pLen:], jb.OutTag[:])
				a.statsBucket().tx.recordHW(pLen)
				return ret
			}
			_ = a.eng.recoverOnJobStatusFail(startGen, true)
		}
		a.statsBucket().tx.recordSW(pLen, FallbackIOCTLErr)
		return a.fallback.Seal(dst, nonce, inData, additionalData)
	}

	req := &fpgaPendingReq{
		job: FPGAJob{
			KeyID:   a.slot,
			Alg:     a.alg,
			Decrypt: false,
			AAD:     additionalData,
			Data:    inData,
			OutData: out[:pLen],
		},
		done: make(chan error, 1),
	}
	copy(req.job.Nonce[:], nonce)

	select {
	case a.eng.reqCh <- req:
		if err := <-req.done; err == nil {
			if req.job.Status == 0 {
				copy(out[pLen:], req.job.OutTag[:])
				a.statsBucket().tx.recordHW(pLen)
				return ret
			}
			_ = a.eng.recoverOnJobStatusFail(startGen, true)
		}
		a.statsBucket().tx.recordSW(pLen, FallbackIOCTLErr)
		return a.fallback.Seal(dst, nonce, inData, additionalData)
	default:
		a.statsBucket().tx.recordSW(pLen, FallbackSlotBusy)
		return a.fallback.Seal(dst, nonce, inData, additionalData)
	}
}

func (a *fpgaAEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != 12 {
		panic("zx279133sec: bad AEAD nonce length")
	}
	if len(ciphertext) < FPGATagLen {
		return nil, ErrAuthFailed
	}
	pLen := len(ciphertext) - FPGATagLen
	ok, reason := a.canOffload(len(additionalData), pLen)
	if !ok {
		a.statsBucket().rx.recordSW(pLen, reason)
		if reason == FallbackShortPayload {
			return a.soft.Open(dst, nonce, ciphertext, additionalData)
		}
		return a.fallback.Open(dst, nonce, ciphertext, additionalData)
	}

	ret, out := sliceForAppend(dst, pLen)
	if pLen > 0 && inexactOverlap(out, ciphertext) {
		panic("zx279133sec: invalid buffer overlap")
	}
	ctData := ciphertext[:pLen]
	if pLen > 0 && &out[0] == &ciphertext[0] {
		cp := make([]byte, pLen)
		copy(cp, ctData)
		ctData = cp
	}

	startGen := a.eng.reprogramGen.Load()
	if a.eng.arena != nil {
		jb := FPGAJob{
			KeyID:   a.slot,
			Alg:     a.alg,
			Decrypt: true,
			AAD:     additionalData,
			Data:    ctData,
			OutData: out,
		}
		copy(jb.Nonce[:], nonce)
		copy(jb.Tag[:], ciphertext[pLen:])
		err := a.eng.submitArenaCoalesced(&jb)
		if err == nil {
			if jb.Status == 0 {
				a.statsBucket().rx.recordHW(pLen)
				return ret, nil
			}
			if !a.eng.recoverOnJobStatusFail(startGen, false) {
				a.eng.needReprobe.Store(true)
			}
		}
		a.statsBucket().rx.recordSW(pLen, FallbackIOCTLErr)
		if len(ctData) == pLen && &ctData[0] != &ciphertext[0] {
			full := make([]byte, len(ciphertext))
			copy(full, ctData)
			copy(full[pLen:], jb.Tag[:])
			return a.fallback.Open(dst, nonce, full, additionalData)
		}
		return a.fallback.Open(dst, nonce, ciphertext, additionalData)
	}

	req := &fpgaPendingReq{
		job: FPGAJob{
			KeyID:   a.slot,
			Alg:     a.alg,
			Decrypt: true,
			AAD:     additionalData,
			Data:    ctData,
			OutData: out,
		},
		done: make(chan error, 1),
	}
	copy(req.job.Nonce[:], nonce)
	copy(req.job.Tag[:], ciphertext[pLen:])

	select {
	case a.eng.reqCh <- req:
		err := <-req.done
		if err == nil {
			if req.job.Status == 0 {
				a.statsBucket().rx.recordHW(pLen)
				return ret, nil
			}
			if !a.eng.recoverOnJobStatusFail(startGen, false) {
				a.eng.needReprobe.Store(true)
			}
		}
		a.statsBucket().rx.recordSW(pLen, FallbackIOCTLErr)
		if len(ctData) == pLen && &ctData[0] != &ciphertext[0] {
			full := make([]byte, len(ciphertext))
			copy(full, ctData)
			copy(full[pLen:], req.job.Tag[:])
			return a.fallback.Open(dst, nonce, full, additionalData)
		}
		return a.fallback.Open(dst, nonce, ciphertext, additionalData)
	default:
		a.statsBucket().rx.recordSW(pLen, FallbackSlotBusy)
		return a.fallback.Open(dst, nonce, ciphertext, additionalData)
	}
}

func (a *fpgaAEAD) SealArenaBatch(items []AEADBatchItem) error {
	if len(items) == 0 {
		return nil
	}
	if a.closed.Load() || a.eng == nil || a.eng.inCooldown() {
		return sealBatchSoftware(a.fallback, items, FallbackClosed, false)
	}

	jobs := make([]FPGAJob, 0, len(items))
	jobItemIdx := make([]int, 0, len(items))
	for i := range items {
		it := &items[i]
		if len(it.Nonce) != 12 {
			return ErrInvalidArg
		}
		pLen := len(it.Plaintext)
		out := ensureBatchOutSlice(it.Dst, pLen+FPGATagLen)
		if inexactOverlap(out, it.Plaintext) {
			return ErrInvalidArg
		}
		if pLen < 32 || pLen > a.eng.maxJobDataLen() || len(it.AAD) > 1800 || (a.eng.arena == nil && len(it.AAD)+pLen > FPGAMaxSingleJobTotal) {
			it.Dst = a.fallback.Seal(out[:0], it.Nonce, it.Plaintext, it.AAD)
			reason := FallbackShortPayload
			if pLen > a.eng.maxJobDataLen() {
				reason = FallbackOversize
			}
			a.statsBucket().tx.recordSW(pLen, reason)
			continue
		}
		inData := it.Plaintext
		if pLen > 0 && &out[0] == &it.Plaintext[0] {
			cp := make([]byte, pLen)
			copy(cp, it.Plaintext)
			inData = cp
		}
		it.Dst = out
		var jb FPGAJob
		jb.KeyID = a.slot
		jb.Alg = a.alg
		jb.Decrypt = false
		copy(jb.Nonce[:], it.Nonce)
		jb.AAD = it.AAD
		jb.Data = inData
		jb.OutData = out[:pLen]
		jobs = append(jobs, jb)
		jobItemIdx = append(jobItemIdx, i)
	}
	if len(jobs) == 0 {
		return nil
	}
	startGen := a.eng.reprogramGen.Load()
	if err := a.eng.SubmitJobs(jobs); err != nil {
		for k, idx := range jobItemIdx {
			it := &items[idx]
			it.Dst = a.fallback.Seal(it.Dst[:0], it.Nonce, jobs[k].Data, it.AAD)
			a.statsBucket().tx.recordSW(len(jobs[k].Data), FallbackIOCTLErr)
		}
		return nil
	}
	hasFail := false
	for k := range jobs {
		if jobs[k].Status != 0 {
			hasFail = true
			break
		}
	}
	if hasFail {
		_ = a.eng.recoverOnJobStatusFail(startGen, true)
	}
	for k, idx := range jobItemIdx {
		it := &items[idx]
		pLen := len(jobs[k].Data)
		if jobs[k].Status != 0 {
			it.Dst = a.fallback.Seal(it.Dst[:0], it.Nonce, jobs[k].Data, it.AAD)
			a.statsBucket().tx.recordSW(pLen, FallbackIOCTLErr)
			continue
		}
		copy(it.Dst[pLen:], jobs[k].OutTag[:])
		a.statsBucket().tx.recordHW(pLen)
	}
	return nil
}

func (a *fpgaAEAD) OpenArenaBatch(items []AEADBatchItem) error {
	if len(items) == 0 {
		return nil
	}
	if a.closed.Load() || a.eng == nil || a.eng.inCooldown() {
		return openBatchSoftware(a.fallback, items, FallbackClosed, false)
	}

	jobs := make([]FPGAJob, 0, len(items))
	jobItemIdx := make([]int, 0, len(items))
	for i := range items {
		it := &items[i]
		if len(it.Nonce) != 12 {
			return ErrInvalidArg
		}
		if len(it.Ciphertext) < FPGATagLen {
			return ErrAuthFailed
		}
		pLen := len(it.Ciphertext) - FPGATagLen
		out := ensureBatchOutSlice(it.Dst, pLen)
		if pLen > 0 && inexactOverlap(out, it.Ciphertext) {
			return ErrInvalidArg
		}
		if pLen < 32 || pLen > a.eng.maxJobDataLen() || len(it.AAD) > 1800 || (a.eng.arena == nil && len(it.AAD)+pLen > FPGAMaxSingleJobTotal) {
			res, err := a.fallback.Open(out[:0], it.Nonce, it.Ciphertext, it.AAD)
			if err != nil {
				return ErrAuthFailed
			}
			it.Dst = res
			reason := FallbackShortPayload
			if pLen > a.eng.maxJobDataLen() {
				reason = FallbackOversize
			}
			a.statsBucket().rx.recordSW(pLen, reason)
			continue
		}
		ctData := it.Ciphertext[:pLen]
		if pLen > 0 && &out[0] == &it.Ciphertext[0] {
			cp := make([]byte, pLen)
			copy(cp, ctData)
			ctData = cp
		}
		it.Dst = out
		var jb FPGAJob
		jb.KeyID = a.slot
		jb.Alg = a.alg
		jb.Decrypt = true
		copy(jb.Nonce[:], it.Nonce)
		jb.AAD = it.AAD
		jb.Data = ctData
		copy(jb.Tag[:], it.Ciphertext[pLen:])
		jb.OutData = out
		jobs = append(jobs, jb)
		jobItemIdx = append(jobItemIdx, i)
	}
	if len(jobs) == 0 {
		return nil
	}
	startGen := a.eng.reprogramGen.Load()
	if err := a.eng.SubmitJobs(jobs); err != nil {
		for k, idx := range jobItemIdx {
			it := &items[idx]
			full := make([]byte, len(jobs[k].Data)+FPGATagLen)
			copy(full, jobs[k].Data)
			copy(full[len(jobs[k].Data):], jobs[k].Tag[:])
			res, oErr := a.fallback.Open(it.Dst[:0], it.Nonce, full, it.AAD)
			if oErr != nil {
				return ErrAuthFailed
			}
			it.Dst = res
			a.statsBucket().rx.recordSW(len(jobs[k].Data), FallbackIOCTLErr)
		}
		return nil
	}
	hasFail := false
	for k := range jobs {
		if jobs[k].Status != 0 {
			hasFail = true
			break
		}
	}
	if hasFail && !a.eng.recoverOnJobStatusFail(startGen, false) {
		a.eng.needReprobe.Store(true)
	}
	for k, idx := range jobItemIdx {
		if jobs[k].Status == 0 {
			a.statsBucket().rx.recordHW(len(jobs[k].Data))
			continue
		}
		it := &items[idx]
		full := make([]byte, len(jobs[k].Data)+FPGATagLen)
		copy(full, jobs[k].Data)
		copy(full[len(jobs[k].Data):], jobs[k].Tag[:])
		res, oErr := a.fallback.Open(it.Dst[:0], it.Nonce, full, it.AAD)
		if oErr != nil {
			return ErrAuthFailed
		}
		it.Dst = res
		a.statsBucket().rx.recordSW(len(jobs[k].Data), FallbackIOCTLErr)
	}
	return nil
}

func unwrapFPGAAEAD(a cipher.AEAD) *fpgaAEAD {
	for i := 0; i < 4 && a != nil; i++ {
		if fpga, ok := a.(*fpgaAEAD); ok {
			return fpga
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
