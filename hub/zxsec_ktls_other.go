//go:build !linux

// SPDX-License-Identifier: MIT
package hub

import (
	"net"
	"syscall"

	"zte/zx279133sec"
)

func platformEnableKTLSTX(
	_ *net.TCPConn,
	_ syscall.RawConn,
	_ uint16,
	_ uint16,
	_, _, _ []byte,
) error {
	return zx279133sec.ErrUnavailable
}

func platformSendKTLSControlRecord(_ syscall.RawConn, _ uint8, _ []byte) error {
	return zx279133sec.ErrUnavailable
}

func platformEnableKTLSRX(
	_ *net.TCPConn,
	_ syscall.RawConn,
	_ uint16,
	_ uint16,
	_, _, _ []byte,
) error {
	return zx279133sec.ErrUnavailable
}

func platformRecvKTLSRecord(_ syscall.RawConn, _ []byte) (uint8, int, error) {
	return 0, 0, zx279133sec.ErrUnavailable
}
