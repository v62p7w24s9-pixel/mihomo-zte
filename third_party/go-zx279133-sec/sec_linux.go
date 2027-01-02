//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/aes"
	"crypto/cipher"
	"math/bits"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const closingBit uint64 = 1 << 63

// Device manages a single per-process /dev/zx279133-sec file descriptor,
// its Write-Combining mmap arena, and a lock-free channel pool of 64 KiB slots.
//
// Concurrency invariant: `state` packs active caller/slot references in bits
// [0..62] and `closingBit` in bit 63 so `Close()` never unmaps `arena` or
// closes `fd` while any goroutine holds a borrowed slot or runs an `ioctl`.
type Device struct {
	fd              int
	arena           []byte
	info            Info
	numSlots        uint32
	slotFree        atomic.Uint64
	state           atomic.Uint64
	noSubmitOne     atomic.Bool
	lastGCRetryNano atomic.Int64
	drained         chan struct{}
	batcher         *batchCoalescer
}

var (
	defaultOnce   sync.Once
	defaultDev    *Device
	defaultPool   []*Device
	defaultPoolRR atomic.Uint64
	defaultErr    error
)

func detectDefaultArenaSize() uint32 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return DefaultArenaSize
	}
	kb := parseMemTotalKiB(string(b))
	// 512 MiB physical DRAM routers (ZX279132/279133) expose ~389 MiB Linux MemTotal
	// after NPU/BTTL carveouts; use 512 KiB (order-7, 8x64 KiB slots) to avoid
	// order-9 (2 MiB) buddy fragmentation warnings after long router uptime.
	if kb > 0 && kb < 448*1024 {
		return LowMemArenaSize
	}
	return RecommendedArenaSize(kb)
}

// DefaultDevice lazily opens the process-wide /dev/zx279133-sec arena pool.
// When the hardware exposes multiple distinct dedicated user queues (e.g. PD1+PD2),
// additional handles are opened up to the distinct queue count for lock-free
// round-robin parallel dispatch via AcquirePoolDevice().
func DefaultDevice() (*Device, error) {
	if DisabledByEnv() {
		return nil, ErrUnavailable
	}
	defaultOnce.Do(func() {
		arenaBytes := detectDefaultArenaSize()
		dev0, err := openDeviceFiltered(arenaBytes, false, nil)
		if err != nil {
			defaultErr = err
			return
		}
		defaultDev = dev0
		defaultPool = []*Device{dev0}
		if dev0.info.QueueID != 0 {
			seen := map[uint32]bool{dev0.info.QueueID: true}
			for i := 1; i < 4; i++ {
				extra, e := openDeviceFiltered(arenaBytes, true, seen)
				if e != nil || extra == nil {
					break
				}
				seen[extra.info.QueueID] = true
				defaultPool = append(defaultPool, extra)
			}
		}
	})
	return defaultDev, defaultErr
}

// AcquirePoolDevice returns a /dev/zx279133-sec handle from the process pool,
// round-robin distributing sessions across all discovered dedicated PD queues.
func AcquirePoolDevice() (*Device, error) {
	dev, err := DefaultDevice()
	if err != nil || len(defaultPool) <= 1 {
		return dev, err
	}
	idx := defaultPoolRR.Add(1) - 1
	return defaultPool[idx%uint64(len(defaultPool))], nil
}

// DefaultPoolQueueIDs returns the hardware queue IDs active in the default pool.
func DefaultPoolQueueIDs() []uint32 {
	if _, err := DefaultDevice(); err != nil || len(defaultPool) == 0 {
		return nil
	}
	out := make([]uint32, len(defaultPool))
	for i, d := range defaultPool {
		out[i] = d.info.QueueID
	}
	return out
}

// OpenDevice opens an isolated /dev/zx279133-sec handle and mmaps its WC arena.
func OpenDevice(arenaBytes uint32) (*Device, error) {
	return openDeviceFiltered(arenaBytes, false, nil)
}

func openDeviceFiltered(arenaBytes uint32, dedicatedOnly bool, seen map[uint32]bool) (*Device, error) {
	if DisabledByEnv() {
		return nil, ErrUnavailable
	}
	fd, err := syscall.Open(DevPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}

	if dedicatedOnly {
		var pre Info
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd),
			iocGetInfo, uintptr(unsafe.Pointer(&pre)))
		runtime.KeepAlive(&pre)
		if errno != 0 || pre.QueueID == 0 || (seen != nil && seen[pre.QueueID]) {
			_ = syscall.Close(fd)
			return nil, ErrUnavailable
		}
	}

	if arenaBytes > 0 {
		for trySz := arenaBytes; ; {
			areq := ArenaReq{Size: trySz}
			_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd),
				iocInitArena, uintptr(unsafe.Pointer(&areq)))
			runtime.KeepAlive(&areq)
			if errno == 0 {
				break
			}
			if errno == syscall.ENOMEM && trySz >= 2*DefaultSlotSize {
				trySz >>= 1
				continue
			}
			_ = syscall.Close(fd)
			return nil, errno
		}
	}

	var info Info
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd),
		iocGetInfo, uintptr(unsafe.Pointer(&info)))
	runtime.KeepAlive(&info)
	if errno != 0 {
		_ = syscall.Close(fd)
		return nil, errno
	}
	if info.ABIVersion != ABIVersion || info.SlotSize == 0 || info.ArenaSize < info.SlotSize {
		_ = syscall.Close(fd)
		return nil, ErrUnavailable
	}

	arena, err := syscall.Mmap(fd, 0, int(info.ArenaSize),
		syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}

	numSlots := info.ArenaSize / info.SlotSize
	if numSlots > 64 {
		numSlots = 64
	}
	var freeMask uint64
	if numSlots == 64 {
		freeMask = ^uint64(0)
	} else {
		freeMask = (uint64(1) << numSlots) - 1
	}

	d := &Device{
		fd:       fd,
		arena:    arena,
		info:     info,
		numSlots: numSlots,
		drained:  make(chan struct{}),
	}
	d.slotFree.Store(freeMask)
	// Direct parallel SubmitOne avoids single-inflight batchCoalescer mutex+chan
	// serialization (+12% to +51% throughput with spin_us=150/coal=1 on 1Q-Mux).
	// Keep batchCoalescer opt-in via MIHOMO_FORCE_HW_SEC_BATCH=1.
	if isEnvTrue("MIHOMO_FORCE_HW_SEC_BATCH") && !BatchDisabledByEnv() {
		maxB := int(numSlots)
		if maxB > MaxBatch {
			maxB = MaxBatch
		}
		d.batcher = newBatchCoalescer(maxB, d.SubmitBatch)
	}
	return d, nil
}

func (d *Device) acquireRef() bool {
	if d == nil {
		return false
	}
	for {
		s := d.state.Load()
		if s&closingBit != 0 {
			return false
		}
		if d.state.CompareAndSwap(s, s+1) {
			return true
		}
	}
}

func (d *Device) releaseRef() {
	if d.state.Add(^uint64(0)) == closingBit {
		close(d.drained)
	}
}

// Info returns the negotiated hardware capabilities and WC arena geometry.
func (d *Device) Info() Info {
	if d == nil {
		return Info{}
	}
	return d.info
}

// Close waits for all in-flight operations and borrowed WC slots to finish,
// then safely unmaps the WC arena and closes the /dev/zx279133-sec descriptor.
func (d *Device) Close() error {
	if d == nil {
		return nil
	}
	for {
		s := d.state.Load()
		if s&closingBit != 0 {
			return nil
		}
		if d.state.CompareAndSwap(s, s|closingBit) {
			if s != 0 {
				<-d.drained
			}
			break
		}
	}
	err1 := syscall.Munmap(d.arena)
	d.arena = nil
	err2 := syscall.Close(d.fd)
	d.fd = -1
	if err1 != nil {
		return err1
	}
	return err2
}

// TryAcquireSlot borrows one 64 KiB (info.SlotSize) Write-Combining arena slot
// without blocking. When ok is true, the caller MUST call ReleaseSlot(slotOff)
// after SubmitOne/SubmitBatch completes and before returning any slices.
func (d *Device) TryAcquireSlot() (slotOff uint32, slotBuf []byte, ok bool) {
	if !d.acquireRef() {
		return 0, nil, false
	}
	for {
		free := d.slotFree.Load()
		if free == 0 {
			d.releaseRef()
			return 0, nil, false
		}
		idx := uint32(bits.TrailingZeros64(free))
		if d.slotFree.CompareAndSwap(free, free&^(uint64(1)<<idx)) {
			slotOff = idx * d.info.SlotSize
			return slotOff, d.arena[slotOff : slotOff+d.info.SlotSize], true
		}
	}
}

// ReleaseSlot returns a slot previously borrowed via TryAcquireSlot back to
// the lock-free bitmask pool. Invalid offsets or duplicate releases are ignored.
func (d *Device) ReleaseSlot(slotOff uint32) {
	if d == nil || d.info.SlotSize == 0 || slotOff%d.info.SlotSize != 0 {
		return
	}
	idx := slotOff / d.info.SlotSize
	if idx >= d.numSlots {
		return
	}
	bit := uint64(1) << idx
	for {
		free := d.slotFree.Load()
		if free&bit != 0 {
			return
		}
		if d.slotFree.CompareAndSwap(free, free|bit) {
			d.releaseRef()
			return
		}
	}
}

// AllocSession installs a hardware-resident cipher/HMAC key on dedicated SEC queue.
// If all 256 hardware session slots are temporarily held by uncollected finalizers,
// it triggers one GC cycle to reclaim closed sessions before retrying.
func (d *Device) AllocSession(alg uint32, key []byte) (uint32, error) {
	if len(key) == 0 || len(key) > MaxKeySize {
		return 0, ErrInvalidArg
	}
	if !d.acquireRef() {
		return 0, ErrUnavailable
	}
	defer d.releaseRef()

	for attempt := 0; attempt < 2; attempt++ {
		var req SessReq
		req.Alg = alg
		req.KeyLen = uint32(len(key))
		copy(req.Key[:], key)

		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd),
			iocAllocSess, uintptr(unsafe.Pointer(&req)))
		sid := req.SessID
		clear(req.Key[:])
		runtime.KeepAlive(&req)
		if errno == 0 {
			return sid, nil
		}
		if attempt == 0 && (errno == syscall.ENOSPC || errno == syscall.EBUSY) {
			if shouldTriggerGCRetry(&d.lastGCRetryNano, time.Now()) {
				runtime.GC()
				runtime.Gosched()
				continue
			}
		}
		return 0, errno
	}
	return 0, ErrUnavailable
}

// FreeSession releases a hardware-resident session slot on the SEC queue.
func (d *Device) FreeSession(sessID uint32) error {
	if !d.acquireRef() {
		return nil
	}
	defer d.releaseRef()

	sid := sessID
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd),
		iocFreeSess, uintptr(unsafe.Pointer(&sid)))
	runtime.KeepAlive(&sid)
	if errno != 0 {
		return errno
	}
	return nil
}

// SubmitOne submits a single zero-copy crypto operation via the lockless stack
// ZX_SEC_IOC_SUBMIT_ONE fastpath (1 copy_from_user + 1 4B status put_user),
// transparently falling back to SubmitBatch on older kernels without 0x06.
func (d *Device) SubmitOne(op *Op) error {
	if op == nil {
		return ErrInvalidArg
	}
	if d == nil {
		return ErrUnavailable
	}
	if !d.noSubmitOne.Load() {
		if !d.acquireRef() {
			return ErrUnavailable
		}
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd),
			iocSubmitOne, uintptr(unsafe.Pointer(op)))
		runtime.KeepAlive(op)
		d.releaseRef()
		if errno == 0 {
			return nil
		}
		if errno != syscall.ENOTTY && errno != syscall.EINVAL {
			return errno
		}
		if errno == syscall.ENOTTY {
			d.noSubmitOne.Store(true)
		}
	}
	var ops [1]Op
	ops[0] = *op
	_, err := d.SubmitBatch(ops[:])
	*op = ops[0]
	return err
}

// SubmitCoalesced submits a single zero-copy operation through the device's
// Leader/Follower micro-batcher so concurrent goroutines coalesce into a single
// SubmitBatch ioctl with zero added latency when uncontended.
func (d *Device) SubmitCoalesced(op *Op) error {
	if d != nil && d.batcher != nil {
		return d.batcher.Submit(op)
	}
	return d.SubmitOne(op)
}

// SubmitBatch submits 1..64 zero-copy operations in a single ioctl.
func (d *Device) SubmitBatch(ops []Op) (pollHit bool, err error) {
	if len(ops) == 0 || len(ops) > MaxBatch {
		return false, ErrInvalidArg
	}
	if d == nil {
		return false, ErrUnavailable
	}
	if len(ops) == 1 && !d.noSubmitOne.Load() {
		err = d.SubmitOne(&ops[0])
		return true, err
	}
	if !d.acquireRef() {
		return false, ErrUnavailable
	}
	defer d.releaseRef()

	b := Batch{
		OpsPtr: uint64(uintptr(unsafe.Pointer(&ops[0]))),
		Count:  uint32(len(ops)),
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd),
		iocSubmitBatch, uintptr(unsafe.Pointer(&b)))
	runtime.KeepAlive(ops)
	runtime.KeepAlive(&b)
	if errno != 0 {
		return false, errno
	}
	return b.PollCompleted != 0, nil
}

// SubmitArenaBatch submits 1..64 operations whose descriptors already reside at
// descArenaOff inside the Write-Combining mmap arena (ZX_SEC_BATCH_F_ARENA_OPS).
func (d *Device) SubmitArenaBatch(descArenaOff uint32, count uint32) (pollHit bool, err error) {
	if count == 0 || count > MaxBatch {
		return false, ErrInvalidArg
	}
	if !d.acquireRef() {
		return false, ErrUnavailable
	}
	defer d.releaseRef()

	b := Batch{
		OpsPtr: uint64(descArenaOff),
		Count:  count,
		Flags:  BatchFlagArenaOps,
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(d.fd),
		iocSubmitBatch, uintptr(unsafe.Pointer(&b)))
	runtime.KeepAlive(&b)
	if errno != 0 {
		return false, errno
	}
	return b.PollCompleted != 0, nil
}

type hwGCM struct {
	dev        *Device
	sw         cipher.AEAD
	sessID     uint32
	minHWBytes int
	rawKey     []byte
	large      gcmLargeHelper
	closed     atomic.Bool
}

// NewAESGCM returns a cipher.AEAD backed by /dev/zx279133-sec for payloads
// >= adaptive threshold (256B on PD1..PD3, 512B on ZX279133S PD0 1Q-Mux) and
// stdlib AES-GCM for smaller packets.
func NewAESGCM(key []byte) (cipher.AEAD, error) {
	return NewAESGCMWithThreshold(key, 0)
}

// NewAESGCMWithThreshold is like NewAESGCM with a custom byte-size threshold.
func NewAESGCMWithThreshold(key []byte, minHWBytes int) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	sw, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if DisabledByEnv() {
		return sw, nil
	}

	var alg uint32
	switch len(key) {
	case 16:
		alg = AlgAES128GCM
	case 24:
		alg = AlgAES192GCM
	case 32:
		alg = AlgAES256GCM
	default:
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

	keyCopy := append([]byte(nil), key...)
	g := &hwGCM{
		dev:        dev,
		sw:         sw,
		sessID:     sid,
		minHWBytes: RecommendedMinHWBytes(dev.info.QueueID, minHWBytes),
		rawKey:     keyCopy,
	}
	runtime.SetFinalizer(g, (*hwGCM).finalize)
	return g, nil
}

func (g *hwGCM) finalize() {
	_ = g.Close()
}

// Close explicitly frees the hardware-resident session slot before GC.
func (g *hwGCM) Close() error {
	if !g.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(g, nil)
	g.large.close(g.dev)
	clear(g.rawKey)
	return g.dev.FreeSession(g.sessID)
}

func (g *hwGCM) NonceSize() int { return gcmStandardNonceSz }
func (g *hwGCM) Overhead() int  { return gcmTagSize }

func (g *hwGCM) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != gcmStandardNonceSz {
		panic("zx279133sec: incorrect nonce length given to GCM")
	}
	pLen := len(plaintext)
	aLen := len(additionalData)
	outLen := pLen + gcmTagSize
	if g.closed.Load() {
		sdkStats.aesGCM.tx.recordSW(pLen, FallbackClosed)
		return g.sw.Seal(dst, nonce, plaintext, additionalData)
	}
	if pLen < g.minHWBytes {
		sdkStats.aesGCM.tx.recordSW(pLen, FallbackShortPayload)
		return g.sw.Seal(dst, nonce, plaintext, additionalData)
	}
	dataRel := uint32(0)
	if aLen > 0 {
		dataRel = maxInlineAAD
	}
	if pLen > MaxDataLen || aLen > maxInlineAAD ||
		dataRel+uint32(outLen) > g.dev.info.SlotSize ||
		aLen+outLen > MaxDataLen {
		if ret, ok := g.sealLargeHW(dst, nonce, plaintext, additionalData); ok {
			return ret
		}
		sdkStats.aesGCM.tx.recordSW(pLen, FallbackOversize)
		return g.sw.Seal(dst, nonce, plaintext, additionalData)
	}

	ret, out := sliceForAppend(dst, outLen)
	if inexactOverlap(out, plaintext) {
		panic("zx279133sec: invalid buffer overlap")
	}

	slotOff, slotBuf, ok := g.dev.TryAcquireSlot()
	if !ok {
		sdkStats.aesGCM.tx.recordSW(pLen, FallbackSlotBusy)
		return g.sw.Seal(dst, nonce, plaintext, additionalData)
	}

	var op Op
	if aLen > 0 {
		copy(slotBuf[:aLen], additionalData)
		op.AADOff = slotOff
	}
	copy(slotBuf[dataRel:dataRel+uint32(pLen)], plaintext)

	op.SessID = g.sessID
	op.Dir = DirEncrypt
	op.TagLen = gcmTagSize
	op.AADLen = uint16(aLen)
	op.DataOff = slotOff + dataRel
	op.PayloadLen = uint32(pLen)
	copy(op.IV[:12], nonce)

	err := g.dev.SubmitCoalesced(&op)
	if err != nil || op.Status != 0 {
		g.dev.ReleaseSlot(slotOff)
		sdkStats.aesGCM.tx.recordSW(pLen, FallbackIOCTLErr)
		return g.sw.Seal(dst, nonce, plaintext, additionalData)
	}

	copy(out, slotBuf[dataRel:dataRel+uint32(outLen)])
	g.dev.ReleaseSlot(slotOff)
	sdkStats.aesGCM.tx.recordHW(pLen)
	return ret
}

func (g *hwGCM) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != gcmStandardNonceSz {
		panic("zx279133sec: incorrect nonce length given to GCM")
	}
	if len(ciphertext) < gcmTagSize {
		return nil, ErrAuthFailed
	}
	pLen := len(ciphertext) - gcmTagSize
	aLen := len(additionalData)
	if g.closed.Load() {
		sdkStats.aesGCM.rx.recordSW(pLen, FallbackClosed)
		return g.sw.Open(dst, nonce, ciphertext, additionalData)
	}
	if pLen < g.minHWBytes {
		sdkStats.aesGCM.rx.recordSW(pLen, FallbackShortPayload)
		return g.sw.Open(dst, nonce, ciphertext, additionalData)
	}
	dataRel := uint32(0)
	if aLen > 0 {
		dataRel = maxInlineAAD
	}
	if pLen > MaxDataLen || aLen > maxInlineAAD ||
		dataRel+uint32(len(ciphertext)) > g.dev.info.SlotSize ||
		aLen+len(ciphertext) > MaxDataLen {
		if ret, handled, err := g.openLargeHW(dst, nonce, ciphertext, additionalData); handled {
			return ret, err
		}
		sdkStats.aesGCM.rx.recordSW(pLen, FallbackOversize)
		return g.sw.Open(dst, nonce, ciphertext, additionalData)
	}

	if total := len(dst) + pLen; cap(dst) >= total && pLen > 0 {
		if inexactOverlap(dst[:total][len(dst):], ciphertext) {
			panic("zx279133sec: invalid buffer overlap")
		}
	}

	slotOff, slotBuf, ok := g.dev.TryAcquireSlot()
	if !ok {
		sdkStats.aesGCM.rx.recordSW(pLen, FallbackSlotBusy)
		return g.sw.Open(dst, nonce, ciphertext, additionalData)
	}

	var op Op
	if aLen > 0 {
		copy(slotBuf[:aLen], additionalData)
		op.AADOff = slotOff
	}
	copy(slotBuf[dataRel:dataRel+uint32(len(ciphertext))], ciphertext)

	op.SessID = g.sessID
	op.Dir = DirDecrypt
	op.TagLen = gcmTagSize
	op.AADLen = uint16(aLen)
	op.DataOff = slotOff + dataRel
	op.PayloadLen = uint32(pLen)
	copy(op.IV[:12], nonce)

	err := g.dev.SubmitCoalesced(&op)
	st := op.Status
	if err != nil {
		g.dev.ReleaseSlot(slotOff)
		sdkStats.aesGCM.rx.recordSW(pLen, FallbackIOCTLErr)
		return g.sw.Open(dst, nonce, ciphertext, additionalData)
	}
	if st != 0 {
		g.dev.ReleaseSlot(slotOff)
		sdkStats.aesGCM.rx.recordHW(pLen)
		return nil, ErrAuthFailed
	}

	ret, out := sliceForAppend(dst, pLen)
	copy(out, slotBuf[dataRel:dataRel+uint32(pLen)])
	g.dev.ReleaseSlot(slotOff)
	sdkStats.aesGCM.rx.recordHW(pLen)
	return ret, nil
}
