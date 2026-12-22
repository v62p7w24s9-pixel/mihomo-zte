//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const (
	solTCP = 6
	tcpULP = 31
	solTLS = 282
)

type tlsCryptoInfoHdr struct {
	Version    uint16
	CipherType uint16
}

type tls12CryptoInfoAESGCM128 struct {
	Info   tlsCryptoInfoHdr
	IV     [8]byte
	Key    [16]byte
	Salt   [4]byte
	RecSeq [8]byte
}

type tls12CryptoInfoAESGCM256 struct {
	Info   tlsCryptoInfoHdr
	IV     [8]byte
	Key    [32]byte
	Salt   [4]byte
	RecSeq [8]byte
}

type tls12CryptoInfoAESCCM128 struct {
	Info   tlsCryptoInfoHdr
	IV     [8]byte
	Key    [16]byte
	Salt   [4]byte
	RecSeq [8]byte
}

// Bidirectional compile-time ABI size assertions matching <linux/tls.h>.
var (
	_ [40 - unsafe.Sizeof(tls12CryptoInfoAESGCM128{})]byte
	_ [unsafe.Sizeof(tls12CryptoInfoAESGCM128{}) - 40]byte
	_ [56 - unsafe.Sizeof(tls12CryptoInfoAESGCM256{})]byte
	_ [unsafe.Sizeof(tls12CryptoInfoAESGCM256{}) - 56]byte
	_ [40 - unsafe.Sizeof(tls12CryptoInfoAESCCM128{})]byte
	_ [unsafe.Sizeof(tls12CryptoInfoAESCCM128{}) - 40]byte
)

func attachULPAndCryptoInfo(rawConn syscall.RawConn, dir KTLSDir, optPtr unsafe.Pointer, optLen uintptr) error {
	ulpName := [4]byte{'t', 'l', 's', 0}
	var sockErr error
	ctrlErr := rawConn.Control(func(fd uintptr) {
		_, _, e1 := syscall.Syscall6(syscall.SYS_SETSOCKOPT, fd,
			solTCP, tcpULP, uintptr(unsafe.Pointer(&ulpName[0])),
			uintptr(len(ulpName)), 0)
		runtime.KeepAlive(&ulpName)
		// EEXIST / EBUSY is returned when TCP_ULP "tls" was already enabled for the other direction.
		if e1 != 0 && e1 != syscall.EEXIST && e1 != syscall.EBUSY {
			sockErr = e1
			return
		}
		_, _, e2 := syscall.Syscall6(syscall.SYS_SETSOCKOPT, fd,
			solTLS, uintptr(dir), uintptr(optPtr), optLen, 0)
		if e2 != 0 {
			sockErr = e2
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}

// EnableKTLS attaches Linux native Kernel TLS (SOL_TLS TLS_SW -> gcm-aes-zx279133 /
// ccm-aes-zx279133) onto an established *net.TCPConn after handshake completion.
//
// Parameters:
//   - dir:         KTLSTX (1) or KTLSRX (2)
//   - version:     TLSVersion12 (0x0303) or TLSVersion13 (0x0304)
//   - cipherSuite: TLSCipherAESGCM128 (51), TLSCipherAESGCM256 (52), or TLSCipherAESCCM128 (53)
//   - key:         16B (AES-128) or 32B (AES-256) traffic key
//   - iv:          12B full traffic IV (salt[4] || explicit_iv[8])
//   - recSeq:      8B big-endian initial TLS record sequence number
func EnableKTLS(conn *net.TCPConn, dir KTLSDir, version uint16, cipherSuite uint16,
	key, iv, recSeq []byte) error {
	if DisabledByEnv() {
		return ErrUnavailable
	}
	if conn == nil || (dir != KTLSTX && dir != KTLSRX) {
		return ErrInvalidArg
	}
	if (version != TLSVersion12 && version != TLSVersion13) ||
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

	rawConn, err := conn.SyscallConn()
	if err != nil {
		return err
	}

	switch cipherSuite {
	case TLSCipherAESGCM128:
		var ci tls12CryptoInfoAESGCM128
		ci.Info = tlsCryptoInfoHdr{Version: version, CipherType: cipherSuite}
		copy(ci.Salt[:], iv[:4])
		copy(ci.IV[:], iv[4:12])
		copy(ci.Key[:], key)
		copy(ci.RecSeq[:], recSeq)
		err = attachULPAndCryptoInfo(rawConn, dir, unsafe.Pointer(&ci), unsafe.Sizeof(ci))
		clear(ci.Key[:])
		runtime.KeepAlive(&ci)
		return err
	case TLSCipherAESGCM256:
		var ci tls12CryptoInfoAESGCM256
		ci.Info = tlsCryptoInfoHdr{Version: version, CipherType: cipherSuite}
		copy(ci.Salt[:], iv[:4])
		copy(ci.IV[:], iv[4:12])
		copy(ci.Key[:], key)
		copy(ci.RecSeq[:], recSeq)
		err = attachULPAndCryptoInfo(rawConn, dir, unsafe.Pointer(&ci), unsafe.Sizeof(ci))
		clear(ci.Key[:])
		runtime.KeepAlive(&ci)
		return err
	default:
		var ci tls12CryptoInfoAESCCM128
		ci.Info = tlsCryptoInfoHdr{Version: version, CipherType: cipherSuite}
		copy(ci.Salt[:], iv[:4])
		copy(ci.IV[:], iv[4:12])
		copy(ci.Key[:], key)
		copy(ci.RecSeq[:], recSeq)
		err = attachULPAndCryptoInfo(rawConn, dir, unsafe.Pointer(&ci), unsafe.Sizeof(ci))
		clear(ci.Key[:])
		runtime.KeepAlive(&ci)
		return err
	}
}

var (
	ktlsProbeOnce sync.Once
	ktlsAvailable bool
)

// ProbeKTLSAvailable reports whether the running Linux kernel has CONFIG_TLS (net/tls ULP)
// enabled (either built-in CONFIG_TLS=y or loaded tls.ko module). The result is cached.
func ProbeKTLSAvailable() bool {
	ktlsProbeOnce.Do(func() {
		if _, err := os.Stat("/proc/net/tls_stat"); err == nil {
			ktlsAvailable = true
			return
		}
		if _, err := os.Stat("/sys/module/tls"); err == nil {
			ktlsAvailable = true
			return
		}
		if data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_ulp"); err == nil {
			for _, f := range strings.Fields(string(data)) {
				if f == "tls" {
					ktlsAvailable = true
					return
				}
			}
		}
		for _, domain := range []int{syscall.AF_INET, syscall.AF_INET6} {
			fd, err := syscall.Socket(domain, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
			if err != nil {
				continue
			}
			ulpName := [4]byte{'t', 'l', 's', 0}
			_, _, errno := syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd),
				solTCP, tcpULP, uintptr(unsafe.Pointer(&ulpName[0])),
				uintptr(len(ulpName)), 0)
			runtime.KeepAlive(&ulpName)
			_ = syscall.Close(fd)
			// On Linux, tcp_set_ulp() checks ULP registration first: ENOENT means CONFIG_TLS
			// is absent; ENOTCONN (or 0) means the "tls" ULP is registered in the kernel.
			if errno == 0 || errno == syscall.ENOTCONN {
				ktlsAvailable = true
				return
			}
		}
	})
	return ktlsAvailable
}
