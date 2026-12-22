//go:build linux

// SPDX-License-Identifier: MIT
package hub

import (
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"

	"zte/zx279133sec"
)

const (
	linuxSOLTLS           = 282
	linuxTLSTXZerocopyRO  = 3
	linuxTLSSetRecordType = 1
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
