package hub

import (
	gotls "crypto/tls"
	"sync"
	_ "unsafe" // for go:linkname to TLS 1.3 NoAES default cipher lists
)

//go:linkname metacubexTLS13NoAES github.com/metacubex/tls.defaultCipherSuitesTLS13NoAES
var metacubexTLS13NoAES []uint16

//go:linkname metacubexUTLS13NoAES github.com/metacubex/utls.defaultCipherSuitesTLS13NoAES
var metacubexUTLS13NoAES []uint16

//go:linkname stdlibTLS13NoAES crypto/tls.defaultCipherSuitesTLS13NoAES
var stdlibTLS13NoAES []uint16

//go:linkname metacubexTLSPrefNoAES github.com/metacubex/tls.cipherSuitesPreferenceOrderNoAES
var metacubexTLSPrefNoAES []uint16

//go:linkname metacubexUTLSPrefNoAES github.com/metacubex/utls.cipherSuitesPreferenceOrderNoAES
var metacubexUTLSPrefNoAES []uint16

//go:linkname stdlibTLSPrefNoAES crypto/tls.cipherSuitesPreferenceOrderNoAES
var stdlibTLSPrefNoAES []uint16

var (
	tls13PriorityMu          sync.Mutex
	tls13AESPreferredNow     bool
	origMetacubexTLS13       []uint16
	origMetacubexUTLS13      []uint16
	origStdlibTLS13          []uint16
	origMetacubexTLSPrefNo   []uint16
	origMetacubexUTLSPrefNo  []uint16
	origStdlibTLSPrefNo      []uint16
	tls13OrigSaved           bool
)

const tlsSuiteChaCha20Poly1305SHA256 uint16 = 0x1303

// setZXSecTLS13AESPreferred reorders both TLS 1.3 NoAES and TLS 1.2 NoAES default
// preference lists on CPUs without ARMv8 AES-CE (such as ZX279133 Cortex-A53).
// Go's TLS 1.3 server isAESGCMPreferred() inspects clientHello.cipherSuites[0],
// which comes from cipherSuitesPreferenceOrderNoAES when minVersion < TLS 1.3;
// reordering both ensures TLS 1.3 negotiates AES-128-GCM (unlocking kTLS TX + BTTL SEC).
func setZXSecTLS13AESPreferred(prefer bool) {
	tls13PriorityMu.Lock()
	defer tls13PriorityMu.Unlock()

	if !tls13OrigSaved {
		origMetacubexTLS13 = append([]uint16(nil), metacubexTLS13NoAES...)
		origMetacubexUTLS13 = append([]uint16(nil), metacubexUTLS13NoAES...)
		origStdlibTLS13 = append([]uint16(nil), stdlibTLS13NoAES...)
		origMetacubexTLSPrefNo = append([]uint16(nil), metacubexTLSPrefNoAES...)
		origMetacubexUTLSPrefNo = append([]uint16(nil), metacubexUTLSPrefNoAES...)
		origStdlibTLSPrefNo = append([]uint16(nil), stdlibTLSPrefNoAES...)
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
		pref12 := PreferredTLS12CipherSuites()
		metacubexTLSPrefNoAES = append([]uint16(nil), pref12...)
		metacubexUTLSPrefNoAES = append([]uint16(nil), pref12...)
		stdlibTLSPrefNoAES = append([]uint16(nil), pref12...)
	} else {
		metacubexTLS13NoAES = append([]uint16(nil), origMetacubexTLS13...)
		metacubexUTLS13NoAES = append([]uint16(nil), origMetacubexUTLS13...)
		stdlibTLS13NoAES = append([]uint16(nil), origStdlibTLS13...)
		metacubexTLSPrefNoAES = append([]uint16(nil), origMetacubexTLSPrefNo...)
		metacubexUTLSPrefNoAES = append([]uint16(nil), origMetacubexUTLSPrefNo...)
		stdlibTLSPrefNoAES = append([]uint16(nil), origStdlibTLSPrefNo...)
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
	return (mask & ((uint64(1) << 1) | (uint64(1) << 2))) != 0
}

// PreferredTLS12CipherSuites returns a TLS 1.2 cipher suite list prioritizing
// hardware-offloaded ECDHE-AES-128/256-GCM over software ChaCha20-Poly1305 on
// Cortex-A53 SoCs without ARMv8 FEAT_AES (matching sing-box-zte 1:1).
func PreferredTLS12CipherSuites() []uint16 {
	return []uint16{
		gotls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		gotls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		gotls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		gotls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		gotls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		gotls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		gotls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		gotls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		gotls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		gotls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		gotls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		gotls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		gotls.TLS_RSA_WITH_AES_128_CBC_SHA,
		gotls.TLS_RSA_WITH_AES_256_CBC_SHA,
	}
}
