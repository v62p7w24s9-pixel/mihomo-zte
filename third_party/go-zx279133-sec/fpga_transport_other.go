//go:build !linux

// SPDX-License-Identifier: MIT
package zx279133sec

func openDefaultFPGATransport(iface string, dstMAC [6]byte) (FPGATransport, error) {
	return nil, ErrUnavailable
}
