//go:build !linux

// SPDX-License-Identifier: MIT
package zx279133sec

import "net"

func EnableKTLS(conn *net.TCPConn, dir KTLSDir, version uint16, cipherSuite uint16,
	key, iv, recSeq []byte) error {
	if conn == nil || (dir != KTLSTX && dir != KTLSRX) ||
		(version != TLSVersion12 && version != TLSVersion13) ||
		len(iv) != 12 || len(recSeq) != 8 {
		return ErrInvalidArg
	}
	switch cipherSuite {
	case TLSCipherAESGCM128, TLSCipherAESCCM128:
		if len(key) != 16 {
			return ErrInvalidArg
		}
	case TLSCipherAESGCM256:
		if len(key) != 32 {
			return ErrInvalidArg
		}
	default:
		return ErrInvalidArg
	}
	return ErrUnavailable
}

// ProbeKTLSAvailable reports whether the host kernel supports Linux kTLS (CONFIG_TLS).
func ProbeKTLSAvailable() bool {
	return false
}
