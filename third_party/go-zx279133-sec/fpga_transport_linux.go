//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"encoding/binary"
	"sync"
	"syscall"
	"unsafe"
)

type ifreqIndex struct {
	Name  [16]byte
	Index int32
	Pad   [20]byte
}

type ifreqFlags struct {
	Name  [16]byte
	Flags uint16
	Pad   [22]byte
}

type ifreqHwaddr struct {
	Name   [16]byte
	Family uint16
	Data   [14]byte
	Pad    [8]byte
}

func htons16(v uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return *(*uint16)(unsafe.Pointer(&b[0]))
}

type linuxFPGATransport struct {
	iface   string
	ifindex int
	srcMAC  [6]byte
	dstMAC  [6]byte
	ctrlFD  int
	dataFD  int
	ctrlMu  sync.Mutex
	dataMu  sync.Mutex
}

func openRawPacketSocket(iface string, ethertype uint16, timeoutUsec int64) (fd int, ifindex int, srcMAC [6]byte, err error) {
	proto := htons16(ethertype)
	fd, err = syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return -1, 0, srcMAC, err
	}
	cleanup := func(e error) (int, int, [6]byte, error) {
		_ = syscall.Close(fd)
		return -1, 0, srcMAC, e
	}
	if len(iface) == 0 || len(iface) >= 16 {
		return cleanup(ErrInvalidArg)
	}

	var ifrFl ifreqFlags
	copy(ifrFl.Name[:], iface)
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&ifrFl)))
	if errno != 0 {
		return cleanup(errno)
	}
	if (ifrFl.Flags & syscall.IFF_UP) == 0 {
		return cleanup(ErrUnavailable)
	}

	var ifrIdx ifreqIndex
	copy(ifrIdx.Name[:], iface)
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFINDEX, uintptr(unsafe.Pointer(&ifrIdx)))
	if errno != 0 {
		return cleanup(errno)
	}
	ifindex = int(ifrIdx.Index)

	var ifrHw ifreqHwaddr
	copy(ifrHw.Name[:], iface)
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFHWADDR, uintptr(unsafe.Pointer(&ifrHw)))
	if errno != 0 {
		return cleanup(errno)
	}
	copy(srcMAC[:], ifrHw.Data[0:6])

	sll := &syscall.SockaddrLinklayer{
		Protocol: proto,
		Ifindex:  ifindex,
		Halen:    6,
	}
	if bErr := syscall.Bind(fd, sll); bErr != nil {
		return cleanup(bErr)
	}

	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 262144)
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_SNDBUF, 262144)
	tv := syscall.Timeval{
		Sec:  timeoutUsec / 1_000_000,
		Usec: timeoutUsec % 1_000_000,
	}
	if tErr := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); tErr != nil {
		return cleanup(tErr)
	}
	if tErr := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv); tErr != nil {
		return cleanup(tErr)
	}
	return fd, ifindex, srcMAC, nil
}

func openDefaultFPGATransport(iface string, dstMAC [6]byte) (FPGATransport, error) {
	cfd, ifidx, srcMAC, err := openRawPacketSocket(iface, FPGAEtherTypeCtrl, 15_000) // 15 ms ctrl timeout
	if err != nil {
		return nil, err
	}
	dfd, _, _, err := openRawPacketSocket(iface, FPGAEtherTypeData, 3_000) // 3 ms data batch watchdog
	if err != nil {
		_ = syscall.Close(cfd)
		return nil, err
	}
	return &linuxFPGATransport{
		iface:   iface,
		ifindex: ifidx,
		srcMAC:  srcMAC,
		dstMAC:  dstMAC,
		ctrlFD:  cfd,
		dataFD:  dfd,
	}, nil
}

func (t *linuxFPGATransport) Iface() string   { return t.iface }
func (t *linuxFPGATransport) SrcMAC() [6]byte { return t.srcMAC }
func (t *linuxFPGATransport) DstMAC() [6]byte { return t.dstMAC }

func (t *linuxFPGATransport) Close() error {
	t.ctrlMu.Lock()
	cfd := t.ctrlFD
	t.ctrlFD = -1
	t.ctrlMu.Unlock()

	t.dataMu.Lock()
	dfd := t.dataFD
	t.dataFD = -1
	t.dataMu.Unlock()

	if cfd >= 0 {
		_ = syscall.Close(cfd)
	}
	if dfd >= 0 {
		_ = syscall.Close(dfd)
	}
	return nil
}

func (t *linuxFPGATransport) ctrlXfer(op uint8, addr uint16, wval uint32) (uint32, error) {
	t.ctrlMu.Lock()
	defer t.ctrlMu.Unlock()
	if t.ctrlFD < 0 {
		return 0, ErrUnavailable
	}

	var tx [60]byte
	var rx [128]byte
	EncodeFPGACtrlFrame(&tx, t.dstMAC, t.srcMAC, op, addr, wval)
	to := &syscall.SockaddrLinklayer{
		Protocol: htons16(FPGAEtherTypeCtrl),
		Ifindex:  t.ifindex,
		Halen:    6,
	}
	copy(to.Addr[:6], t.dstMAC[:])

	if err := syscall.Sendto(t.ctrlFD, tx[:], 0, to); err != nil {
		return 0, err
	}
	for tries := 0; tries < 8; tries++ {
		n, _, err := syscall.Recvfrom(t.ctrlFD, rx[:], 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return 0, err
		}
		if val, ok := DecodeFPGACtrlReply(rx[:n], addr); ok {
			return val, nil
		}
	}
	return 0, syscall.ETIMEDOUT
}

func (t *linuxFPGATransport) CtrlRead(addr uint16) (uint32, error) {
	return t.ctrlXfer(FPGACtrlOpRead, addr, 0)
}

func (t *linuxFPGATransport) CtrlWrite(addr uint16, val uint32) error {
	_, err := t.ctrlXfer(FPGACtrlOpWrite, addr, val)
	return err
}

func (t *linuxFPGATransport) ExchangeBatchWindow(txFrames [][]byte, rxBufs [][]byte) ([]int, error) {
	t.dataMu.Lock()
	defer t.dataMu.Unlock()
	if t.dataFD < 0 {
		return nil, ErrUnavailable
	}
	win := len(txFrames)
	if win == 0 || len(rxBufs) < win {
		return nil, ErrInvalidArg
	}

	// Drain any stale frame left in socket queue from an earlier timed-out window.
	var drain [64]byte
	for i := 0; i < 8; i++ {
		_, _, dErr := syscall.Recvfrom(t.dataFD, drain[:], syscall.MSG_DONTWAIT)
		if dErr != nil {
			break
		}
	}

	to := &syscall.SockaddrLinklayer{
		Protocol: htons16(FPGAEtherTypeData),
		Ifindex:  t.ifindex,
		Halen:    6,
	}
	copy(to.Addr[:6], t.dstMAC[:])

	wantIDs := make([]uint16, win)
	gotLens := make([]int, win)
	for i := 0; i < win; i++ {
		if len(txFrames[i]) < FPGABatchHeaderLen {
			return nil, ErrInvalidArg
		}
		wantIDs[i] = binary.BigEndian.Uint16(txFrames[i][16:18])
		if err := syscall.Sendto(t.dataFD, txFrames[i], 0, to); err != nil {
			return nil, err
		}
	}

	var scratch [2048]byte
	rem := win
	maxReads := win * 4
	for reads := 0; rem > 0 && reads < maxReads; reads++ {
		n, _, err := syscall.Recvfrom(t.dataFD, scratch[:], 0)
		if err != nil {
			if err == syscall.EINTR {
				continue
			}
			return nil, err
		}
		if n < FPGABatchHeaderLen ||
			binary.BigEndian.Uint16(scratch[12:14]) != FPGAEtherTypeData ||
			binary.BigEndian.Uint16(scratch[14:16]) != FPGAMagic ||
			(scratch[19]&0x80) == 0 {
			continue
		}
		bid := binary.BigEndian.Uint16(scratch[16:18])
		for idx := 0; idx < win; idx++ {
			if gotLens[idx] == 0 && wantIDs[idx] == bid {
				if len(rxBufs[idx]) < n {
					return nil, ErrInvalidArg
				}
				copy(rxBufs[idx][:n], scratch[:n])
				gotLens[idx] = n
				rem--
				break
			}
		}
	}
	if rem > 0 {
		return nil, syscall.ETIMEDOUT
	}
	return gotLens, nil
}
