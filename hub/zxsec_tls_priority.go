package hub

import (
	"sync"
	_ "unsafe" // for go:linkname to TLS 1.3 NoAES default cipher lists
)

//go:linkname metacubexTLS13NoAES github.com/metacubex/tls.defaultCipherSuitesTLS13NoAES
var metacubexTLS13NoAES []uint16

//go:linkname metacubexUTLS13NoAES github.com/metacubex/utls.defaultCipherSuitesTLS13NoAES
var metacubexUTLS13NoAES []uint16

//go:linkname stdlibTLS13NoAES crypto/tls.defaultCipherSuitesTLS13NoAES
var stdlibTLS13NoAES []uint16

var (
	tls13PriorityMu      sync.Mutex
	tls13AESPreferredNow bool
	origMetacubexTLS13   []uint16
	origMetacubexUTLS13  []uint16
	origStdlibTLS13      []uint16
	tls13OrigSaved       bool
)

const tlsSuiteChaCha20Poly1305SHA256 uint16 = 0x1303

// setZXSecTLS13AESPreferred reorders the TLS 1.3 NoAES default preference lists
// on CPUs without ARMv8 AES-CE (such as ZX279133 Cortex-A53) so standard tls.Client,
// utls HelloGolang, quic-go, and stdlib crypto/tls prioritize hardware-accelerated
// AES-128-GCM / AES-256-GCM over software ChaCha20-Poly1305.
// Browser uTLS fingerprints (Chrome/Firefox/Safari) supply explicit ClientHelloSpec
// cipher lists and remain byte-identical.
func setZXSecTLS13AESPreferred(prefer bool) {
	tls13PriorityMu.Lock()
	defer tls13PriorityMu.Unlock()

	if !tls13OrigSaved {
		origMetacubexTLS13 = append([]uint16(nil), metacubexTLS13NoAES...)
		origMetacubexUTLS13 = append([]uint16(nil), metacubexUTLS13NoAES...)
		origStdlibTLS13 = append([]uint16(nil), stdlibTLS13NoAES...)
		tls13OrigSaved = true
	}

	if prefer {
		preferred := []uint16{
			tlsSuiteAES128GCMSHA256,
			tlsSuiteAES256GCMSHA384,
			tlsSuiteChaCha20Poly1305SHA256,
		}
		metacubexTLS13NoAES = append([]uint16(nil), preferred...)
		metacubexUTLS13NoAES = append([]uint16(nil), preferred...)
		stdlibTLS13NoAES = append([]uint16(nil), preferred...)
	} else {
		metacubexTLS13NoAES = append([]uint16(nil), origMetacubexTLS13...)
		metacubexUTLS13NoAES = append([]uint16(nil), origMetacubexUTLS13...)
		stdlibTLS13NoAES = append([]uint16(nil), origStdlibTLS13...)
	}
	tls13AESPreferredNow = prefer
}

func zxsecHardwareAESPreferred() bool {
	if zxsecDisabled.Load() {
		return false
	}
	b := zxsecGetBackend()
	if b == nil {
		return false
	}
	mask := b.Info().AlgMask
	return (mask&((uint64(1)<<1)|(uint64(1)<<2))) != 0
}
