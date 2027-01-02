//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"math/bits"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	fpgaDevPath = "/dev/zte-fpga-crypto"

	fpgaIocGetInfo     uintptr = 0x80505a01
	fpgaIocCtrlOp      uintptr = 0xc0085a02
	fpgaIocKeyOp       uintptr = 0x40245a03
	fpgaIocSubmitBatch uintptr = 0xc0105a04
	fpgaIocSubmitAsync uintptr = 0xc0105a05
	fpgaIocReap        uintptr = 0xc0105a06
	fpgaIocRingKick    uintptr = 0x40045a09

	fpgaCapRing8     uint32 = 1 << 4
	fpgaCapCont64K   uint32 = 1 << 5
	fpgaCapRing16OOO uint32 = 1 << 6
	fpgaCapFast2G5   uint32 = 1 << 7
)

type fpgaKernelInfo struct {
	ArenaSize      uint32
	SlotSize       uint32
	NumSlots       uint32
	RingWindow     uint32
	MaxRecordBytes uint32
	MagicVer       uint32
	CryptoCap      uint32
	LinkUp         uint32
	TXFrames       uint64
	RXFrames       uint64
	BatchCalls     uint64
	TotalJobs      uint64
	TotalBytes     uint64
	Timeouts       uint64
}

type fpgaKernelCtrlReq struct {
	Addr     uint16
	Write    uint8
	Reserved uint8
	Val      uint32
}

type fpgaKernelKeyReq struct {
	Slot  uint16
	Alg   uint8
	Valid uint8
	Key   [32]byte
}

type fpgaKernelJobDesc struct {
	AADOff   uint32
	InOff    uint32
	OutOff   uint32
	KeyID    uint16
	AADLen   uint16
	DataLen  uint16
	Alg      uint8
	Decrypt  uint8
	Nonce    [12]byte
	Tag      [16]byte
	Status    uint8
	JobFlags  uint8
	PNOffset  uint8
	Reserved0 uint8
	QuicExpPN uint32
}

type fpgaKernelBatchReq struct {
	JobsPtr uint64
	NumJobs uint32
	Flags   uint32
}

type fpgaKernelAsyncReq struct {
	JobsPtr uint64
	NumJobs uint32
	Cookie  uint32
}

var (
	_ [80 - unsafe.Sizeof(fpgaKernelInfo{})]byte
	_ [unsafe.Sizeof(fpgaKernelInfo{}) - 80]byte
	_ [8 - unsafe.Sizeof(fpgaKernelCtrlReq{})]byte
	_ [unsafe.Sizeof(fpgaKernelCtrlReq{}) - 8]byte
	_ [36 - unsafe.Sizeof(fpgaKernelKeyReq{})]byte
	_ [unsafe.Sizeof(fpgaKernelKeyReq{}) - 36]byte
	_ [56 - unsafe.Sizeof(fpgaKernelJobDesc{})]byte
	_ [unsafe.Sizeof(fpgaKernelJobDesc{}) - 56]byte
	_ [16 - unsafe.Sizeof(fpgaKernelBatchReq{})]byte
	_ [unsafe.Sizeof(fpgaKernelBatchReq{}) - 16]byte
)

// fpgaArenaDevice wraps /dev/zte-fpga-crypto 1 MiB cached mmap Arena + XMAC0 IDM fastpath.
type fpgaArenaDevice struct {
	file     *os.File
	fd       uintptr
	arena    []byte
	info     fpgaKernelInfo
	freeMask atomic.Uint32
	ring     *fpgaShmRing
	closeMu  sync.Mutex
	closed     bool
	submitHook      func([]fpgaKernelJobDesc) error
	submitAsyncHook func([]fpgaKernelJobDesc) (uint32, error)
	reapHook        func(uint32, []fpgaKernelJobDesc) error
	ctrlHook        func(addr uint16, write bool, val uint32) (uint32, error)
	setKeyHook      func(slot uint16, alg uint8, valid bool, key []byte) error
}

func openFPGAArenaDevice() (*fpgaArenaDevice, error) {
	f, err := os.OpenFile(fpgaDevPath, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	var info fpgaKernelInfo
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		f.Fd(),
		fpgaIocGetInfo,
		uintptr(unsafe.Pointer(&info)),
	); errno != 0 {
		_ = f.Close()
		return nil, errno
	}
	if !isSupportedFPGAMagicVer(info.MagicVer) || info.CryptoCap == 0 ||
		info.ArenaSize == 0 || info.SlotSize == 0 || info.NumSlots == 0 || info.NumSlots > 32 {
		_ = f.Close()
		return nil, ErrUnavailable
	}
	arena, err := syscall.Mmap(
		int(f.Fd()),
		0,
		int(info.ArenaSize),
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_SHARED,
	)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	d := &fpgaArenaDevice{
		file:  f,
		fd:    f.Fd(),
		arena: arena,
		info:  info,
	}
	var mask uint32
	if info.NumSlots == 32 {
		mask = 0xffffffff
	} else {
		mask = (uint32(1) << info.NumSlots) - 1
	}
	d.freeMask.Store(mask)
	d.initShmRing()
	return d, nil
}

func (d *fpgaArenaDevice) Close() error {
	if d == nil {
		return nil
	}
	d.closeMu.Lock()
	defer d.closeMu.Unlock()
	if d.closed {
		return nil
	}
	d.closed = true
	if d.arena != nil {
		_ = syscall.Munmap(d.arena)
		d.arena = nil
	}
	if d.file != nil {
		return d.file.Close()
	}
	return nil
}

func (d *fpgaArenaDevice) MagicVer() uint32  { return d.info.MagicVer }
func (d *fpgaArenaDevice) CryptoCap() uint32 { return d.info.CryptoCap }
func (d *fpgaArenaDevice) RingWindow() int {
	if d.info.RingWindow > 0 {
		return int(d.info.RingWindow)
	}
	return FPGARingWindow
}
func (d *fpgaArenaDevice) MaxRecordBytes() int {
	if d.info.MaxRecordBytes > 0 {
		return int(d.info.MaxRecordBytes)
	}
	return FPGAMaxSingleJobData
}

// TryAcquireSlot claims one bulk/general 64 KiB Arena slot lock-free (reserving top 2 slots on 30-slot v3 Arena for VIP Express).
func (d *fpgaArenaDevice) TryAcquireSlot() (slotOff uint32, slotBuf []byte, ok bool) {
	if d == nil || len(d.arena) == 0 {
		return 0, nil, false
	}
	bulkMask := uint32(0xffffffff)
	if d.info.NumSlots > 4 {
		bulkMask = (uint32(1) << (d.info.NumSlots - 2)) - 1
	}
	for {
		cur := d.freeMask.Load()
		cand := cur & bulkMask
		if cand == 0 {
			return 0, nil, false
		}
		idx := uint32(bits.TrailingZeros32(cand))
		bit := uint32(1) << idx
		if d.freeMask.CompareAndSwap(cur, cur&^bit) {
			off := idx * d.info.SlotSize
			end := off + d.info.SlotSize
			return off, d.arena[off:end], true
		}
	}
}

// TryAcquireVIPSlot claims a reserved high-priority 64 KiB Arena slot from the top of the pool.
func (d *fpgaArenaDevice) TryAcquireVIPSlot() (slotOff uint32, slotBuf []byte, ok bool) {
	if d == nil || len(d.arena) == 0 {
		return 0, nil, false
	}
	for {
		cur := d.freeMask.Load()
		if cur == 0 {
			return 0, nil, false
		}
		idx := uint32(31 - bits.LeadingZeros32(cur))
		bit := uint32(1) << idx
		if d.freeMask.CompareAndSwap(cur, cur&^bit) {
			off := idx * d.info.SlotSize
			end := off + d.info.SlotSize
			return off, d.arena[off:end], true
		}
	}
}

func (d *fpgaArenaDevice) ReleaseSlot(slotOff uint32) {
	if d == nil || d.info.SlotSize == 0 {
		return
	}
	idx := slotOff / d.info.SlotSize
	if idx >= d.info.NumSlots {
		return
	}
	bit := uint32(1) << idx
	for {
		cur := d.freeMask.Load()
		if d.freeMask.CompareAndSwap(cur, cur|bit) {
			return
		}
	}
}

func (d *fpgaArenaDevice) RefreshTelemetry() (txFrames, rxFrames uint64) {
	if d == nil {
		return 0, 0
	}
	var info fpgaKernelInfo
	if _, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		d.fd,
		fpgaIocGetInfo,
		uintptr(unsafe.Pointer(&info)),
	); errno != 0 {
		return 0, 0
	}
	return info.TXFrames, info.RXFrames
}

func (d *fpgaArenaDevice) CtrlRead(addr uint16) (uint32, error) {
	if d.ctrlHook != nil {
		return d.ctrlHook(addr, false, 0)
	}
	if d.file == nil {
		return 0, ErrUnavailable
	}
	req := fpgaKernelCtrlReq{Addr: addr, Write: 0}
	for {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			d.fd,
			fpgaIocCtrlOp,
			uintptr(unsafe.Pointer(&req)),
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return 0, errno
		}
		return req.Val, nil
	}
}

func (d *fpgaArenaDevice) CtrlWrite(addr uint16, val uint32) error {
	if d.ctrlHook != nil {
		_, err := d.ctrlHook(addr, true, val)
		return err
	}
	if d.file == nil {
		return ErrUnavailable
	}
	req := fpgaKernelCtrlReq{Addr: addr, Write: 1, Val: val}
	for {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			d.fd,
			fpgaIocCtrlOp,
			uintptr(unsafe.Pointer(&req)),
		)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}

func (d *fpgaArenaDevice) SetKey(slot uint16, alg uint8, valid bool, key []byte) error {
	if d.setKeyHook != nil {
		return d.setKeyHook(slot, alg, valid, key)
	}
	if d.file == nil {
		return ErrUnavailable
	}
	var req fpgaKernelKeyReq
	req.Slot = slot
	req.Alg = alg
	if valid {
		req.Valid = 1
		copy(req.Key[:], key)
	}
	for {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			d.fd,
			fpgaIocKeyOp,
			uintptr(unsafe.Pointer(&req)),
		)
		if errno == syscall.EINTR {
			continue
		}
		clear(req.Key[:])
		if errno != 0 {
			return errno
		}
		return nil
	}
}

func (d *fpgaArenaDevice) SubmitDescs(descs []fpgaKernelJobDesc) error {
	if len(descs) == 0 {
		return nil
	}
	if d.submitHook != nil {
		return d.submitHook(descs)
	}
	if d.ring != nil {
		if used, rErr := d.ring.SubmitDescs(descs); used {
			return rErr
		}
	}
	breq := fpgaKernelBatchReq{
		JobsPtr: uint64(uintptr(unsafe.Pointer(&descs[0]))),
		NumJobs: uint32(len(descs)),
	}
	for {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			d.fd,
			fpgaIocSubmitBatch,
			uintptr(unsafe.Pointer(&breq)),
		)
		runtime.KeepAlive(descs)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}


func (d *fpgaArenaDevice) SubmitDescsAsync(descs []fpgaKernelJobDesc) (uint32, bool, error) {
	if len(descs) == 0 {
		return 0, false, nil
	}
	if d.submitAsyncHook != nil && len(descs) <= 32 {
		c, err := d.submitAsyncHook(descs)
		return c, err == nil, err
	}
	if d.submitHook != nil || len(descs) > 32 {
		return 0, false, d.SubmitDescs(descs)
	}
	req := fpgaKernelAsyncReq{
		JobsPtr: uint64(uintptr(unsafe.Pointer(&descs[0]))),
		NumJobs: uint32(len(descs)),
	}
	for {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			d.fd,
			fpgaIocSubmitAsync,
			uintptr(unsafe.Pointer(&req)),
		)
		runtime.KeepAlive(descs)
		if errno == syscall.EINTR {
			continue
		}
		if errno == 0 {
			return req.Cookie, true, nil
		}
		if errno == syscall.ENOTTY || errno == syscall.EAGAIN || errno == syscall.EINVAL {
			return 0, false, d.SubmitDescs(descs)
		}
		return 0, false, errno
	}
}

func (d *fpgaArenaDevice) ReapDescsAsync(cookie uint32, descs []fpgaKernelJobDesc) error {
	if d.reapHook != nil {
		return d.reapHook(cookie, descs)
	}
	var ptr uint64
	if len(descs) > 0 {
		for i := range descs {
			descs[i].Status = 0xff
		}
		ptr = uint64(uintptr(unsafe.Pointer(&descs[0])))
	}
	req := fpgaKernelAsyncReq{
		JobsPtr: ptr,
		NumJobs: uint32(len(descs)),
		Cookie:  cookie,
	}
	for {
		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			d.fd,
			fpgaIocReap,
			uintptr(unsafe.Pointer(&req)),
		)
		runtime.KeepAlive(descs)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return errno
		}
		return nil
	}
}
