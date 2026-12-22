//go:build !linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"net/netip"
	"syscall"
)

type NPUCtlDirectConn struct{}

func OpenNPUCtlDirect() (*NPUCtlDirectConn, error) {
	return nil, ErrUnavailable
}

func (c *NPUCtlDirectConn) Close() error {
	return nil
}

func (c *NPUCtlDirectConn) PushDirectBatch(_ []netip.Addr, _ uint16) error {
	return ErrUnavailable
}

func StampOuterRawConnDSCP(rawConn syscall.RawConn, _ bool, dscp uint8) bool {
	return rawConn != nil && (dscp&0x3f) != 0
}
