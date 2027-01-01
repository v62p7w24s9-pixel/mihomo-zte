//go:build linux

// SPDX-License-Identifier: MIT
package hub

import (
	"io"
	"net"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"zte/zx279133sec"
)

const (
	linuxSOLTLS           = 282
	linuxTLSTXZerocopyRO  = 3
	linuxTLSRXExpectNoPad = 4
	linuxTLSSetRecordType = 1
	linuxTLSGetRecordType = 2
)

func platformEnableKTLSTX(
	tcpConn *net.TCPConn,
	rawConn syscall.RawConn,
	version uint16,
	ktlsSuite uint16,
	key, iv, recSeq []byte,
) error {
	if err := zx279133sec.EnableKTLS(tcpConn, zx279133sec.KTLSTX, version, ktlsSuite, key, iv, recSeq); err != nil {
		return err
	}
	if rawConn != nil {
		_ = rawConn.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), linuxSOLTLS, linuxTLSTXZerocopyRO, 1)
		})
	}
	return nil
}

func platformSendKTLSControlRecord(rawConn syscall.RawConn, recordType uint8, data []byte) error {
	if rawConn == nil {
		return syscall.EINVAL
	}
	ctrlBuf := make([]byte, unix.CmsgSpace(1))
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&ctrlBuf[0]))
	cmsg.SetLen(unix.CmsgLen(1))
	cmsg.Level = linuxSOLTLS
	cmsg.Type = linuxTLSSetRecordType
	ctrlBuf[unix.CmsgLen(0)] = recordType

	var iov unix.Iovec
	if len(data) > 0 {
		iov.Base = &data[0]
		iov.SetLen(len(data))
	}
	var msg unix.Msghdr
	msg.Control = &ctrlBuf[0]
	msg.Controllen = cmsg.Len
	msg.Iov = &iov
	msg.Iovlen = 1

	var sendErr error
	wErr := rawConn.Write(func(fd uintptr) bool {
		_, _, errno := syscall.Syscall(syscall.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&msg)), 0)
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
			return false
		}
		if errno != 0 {
			sendErr = errno
		}
		return true
	})
	if wErr != nil {
		return wErr
	}
	return sendErr
}

func platformEnableKTLSRX(
	tcpConn *net.TCPConn,
	rawConn syscall.RawConn,
	version uint16,
	ktlsSuite uint16,
	key, iv, recSeq []byte,
) error {
	if tcpConn == nil {
		return zx279133sec.ErrUnavailable
	}
	if err := zx279133sec.EnableKTLS(tcpConn, zx279133sec.KTLSRX, version, ktlsSuite, key, iv, recSeq); err != nil {
		return err
	}
	if rawConn != nil && version >= zx279133sec.TLSVersion13 {
		_ = rawConn.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), linuxSOLTLS, linuxTLSRXExpectNoPad, 1)
		})
	}
	return nil
}

func platformRecvKTLSRecord(rawConn syscall.RawConn, dst []byte) (uint8, int, error) {
	if rawConn == nil {
		return 0, 0, syscall.EINVAL
	}
	var ctrlBuf [64]byte
	cmsgSpace := unix.CmsgSpace(1)
	if cmsgSpace > len(ctrlBuf) {
		return 0, 0, syscall.EINVAL
	}

	var iov unix.Iovec
	if len(dst) > 0 {
		iov.Base = &dst[0]
		iov.SetLen(len(dst))
	}
	var msg unix.Msghdr
	msg.Control = &ctrlBuf[0]
	msg.SetControllen(cmsgSpace)
	msg.Iov = &iov
	msg.Iovlen = 1

	var (
		n       int
		recvErr error
	)
	rErr := rawConn.Read(func(fd uintptr) bool {
		r1, _, errno := syscall.Syscall(syscall.SYS_RECVMSG, fd, uintptr(unsafe.Pointer(&msg)), 0)
		if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
			return false
		}
		if errno != 0 {
			recvErr = errno
			return true
		}
		n = int(r1)
		return true
	})
	runtime.KeepAlive(dst)
	runtime.KeepAlive(&ctrlBuf)
	if rErr != nil {
		return 0, 0, rErr
	}
	if recvErr != nil {
		return 0, 0, recvErr
	}
	if n <= 0 {
		return 0, 0, io.EOF
	}
	if int(msg.Controllen) >= unix.CmsgLen(1) {
		cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&ctrlBuf[0]))
		if cmsg.Level == linuxSOLTLS && cmsg.Type == linuxTLSGetRecordType {
			return ctrlBuf[unix.CmsgLen(0)], n, nil
		}
	}
	return tlsRecordTypeApplicationData, n, nil
}
