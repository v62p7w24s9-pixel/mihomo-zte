//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"net/netip"
	"runtime"
	"syscall"
	"unsafe"
)

// NPUCtlDirectConn holds a reusable /dev/nnp (or legacy /dev/zx279133-ctl) descriptor
// for zero-fork ZTE_NPU_TUN_V2_OP_DIRECT_BATCH ioctl submissions.
type NPUCtlDirectConn struct {
	fd int
}

// OpenNPUCtlDirect opens /dev/nnp first (with /dev/zx279133-ctl fallback) for binary 0x0e DIRECT_BATCH operations.
func OpenNPUCtlDirect() (*NPUCtlDirectConn, error) {
	fd, err := syscall.Open(NPUCtlDevPathNNP, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		fd, err = syscall.Open(NPUCtlDevPath, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
	}
	return &NPUCtlDirectConn{fd: fd}, nil
}

// Close closes the underlying /dev/zx279133-ctl descriptor.
func (c *NPUCtlDirectConn) Close() error {
	if c == nil || c.fd < 0 {
		return nil
	}
	fd := c.fd
	c.fd = -1
	return syscall.Close(fd)
}

// PushDirectBatch submits up to NPUTunV2DirectBatchMax IPv4/IPv6 Real-IPs per ioctl
// directly into the kernel NPU IDM RX 4-way tun_direct_ht cache (< 5 us, zero fork).
func (c *NPUCtlDirectConn) PushDirectBatch(addrs []netip.Addr, ttlSec uint16) error {
	if c == nil || c.fd < 0 {
		return ErrUnavailable
	}
	items := EncodeNPUDirectIPItems(addrs, ttlSec, false)
	for len(items) > 0 {
		chunk := items
		if len(chunk) > NPUTunV2DirectBatchMax {
			chunk = items[:NPUTunV2DirectBatchMax]
		}
		var req NPUTunV2Req
		req.Version = NPUCtlVersion
		req.Op = NPUTunV2OpDirectBatch
		req.DirectBatchCount = uint32(len(chunk))
		req.DirectBatchPtr = uint64(uintptr(unsafe.Pointer(&chunk[0])))

		_, _, errno := syscall.Syscall(
			syscall.SYS_IOCTL,
			uintptr(c.fd),
			NPUCtlIocTunCfgV2,
			uintptr(unsafe.Pointer(&req)),
		)
		runtime.KeepAlive(chunk)
		runtime.KeepAlive(&req)
		if errno != 0 {
			return errno
		}
		items = items[len(chunk):]
	}
	return nil
}

// StampOuterRawConnDSCP sets IP_TOS (or IPV6_TCLASS) to (dscp & 0x3f) << 2,
// preserving the low 2 ECN bits so Linux TCP ECN and SQM-NPU v6.1 DSCP6 coexist.
func StampOuterRawConnDSCP(rawConn syscall.RawConn, isIPv6 bool, dscp uint8) bool {
	if rawConn == nil || (dscp&0x3f) == 0 {
		return false
	}
	tos := int(dscp&0x3f) << 2
	var applied bool
	_ = rawConn.Control(func(fd uintptr) {
		if isIPv6 {
			if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_TCLASS, tos); err == nil {
				applied = true
			}
			// Dual-stack AF_INET6 socket dialing v4-mapped destination may also honor IP_TOS.
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, tos)
		} else {
			if err := syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, tos); err == nil {
				applied = true
			}
		}
	})
	return applied
}
