// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/cipher"
	"hash"
	"io"
	"net"
	"time"
)

// Registered optional protocol-layer accelerators (populated when hub ZXSEC is linked).
var (
	OnApplyConfigHook        func(tunEnabled bool, tunDevice string)
	UpgradeTLSConnHook       func(conn net.Conn) net.Conn
	ReleaseTLSSessionHook    func(conn net.Conn, dir KTLSDir) bool
	WrapSSMethodHook         func(cipherName string, password string, timeFunc func() time.Time, fallback any) any
	NewAESGCMHook            func(key []byte) (cipher.AEAD, error)
	NewAESCCMHook            func(key []byte, tagSize int) (cipher.AEAD, error)
	NewAESCTRHook            func(key, iv []byte) (cipher.Stream, error)
	NewAESCBCHook            func(key, iv []byte, decrypt bool) (CBCMode, error)
	NewHMACSHA256Hook        func(key []byte) (hash.Hash, error)
	HardwareAESPreferredHook func() bool
	TelemetrySnapshotHook    func() any
	ResetTelemetryHook       func()
)

// FastNewAESGCM invokes any registered tracked SEC AEAD constructor, or DefaultDevice NewAESGCM.
func FastNewAESGCM(key []byte) (cipher.AEAD, error) {
	if NewAESGCMHook != nil {
		return NewAESGCMHook(key)
	}
	return NewAESGCM(key)
}

// FastNewAESCCM invokes any registered tracked SEC AES-128-CCM constructor, or NewAESCCM.
func FastNewAESCCM(key []byte, tagSize int) (cipher.AEAD, error) {
	if NewAESCCMHook != nil {
		return NewAESCCMHook(key, tagSize)
	}
	return NewAESCCM(key, tagSize)
}

// FastNewAESCTR invokes any registered tracked SEC AES-CTR stream constructor, or NewAESCTR.
func FastNewAESCTR(key, iv []byte) (cipher.Stream, error) {
	if NewAESCTRHook != nil {
		return NewAESCTRHook(key, iv)
	}
	return NewAESCTR(key, iv)
}

// FastNewAESCBCEncrypter invokes any registered tracked SEC AES-CBC encrypter constructor.
func FastNewAESCBCEncrypter(key, iv []byte) (CBCMode, error) {
	if NewAESCBCHook != nil {
		return NewAESCBCHook(key, iv, false)
	}
	return NewAESCBCEncrypter(key, iv)
}

// FastNewAESCBCDecrypter invokes any registered tracked SEC AES-CBC decrypter constructor.
func FastNewAESCBCDecrypter(key, iv []byte) (CBCMode, error) {
	if NewAESCBCHook != nil {
		return NewAESCBCHook(key, iv, true)
	}
	return NewAESCBCDecrypter(key, iv)
}

// FastNewHMACSHA256 invokes any registered tracked SEC HMAC-SHA256 constructor.
func FastNewHMACSHA256(key []byte) (hash.Hash, error) {
	if NewHMACSHA256Hook != nil {
		return NewHMACSHA256Hook(key)
	}
	return NewHMACSHA256(key)
}

// CloseCloser deterministically frees any hardware-resident SEC session owned by v.
func CloseCloser(v any) {
	if v == nil {
		return
	}
	if c, ok := v.(io.Closer); ok {
		_ = c.Close()
	}
}

// CloseAEAD deterministically frees any hardware-resident SEC session slot owned by a cipher.AEAD.
func CloseAEAD(a cipher.AEAD) {
	CloseCloser(a)
}

// CloseStream deterministically frees any hardware-resident SEC session slot owned by a cipher.Stream.
func CloseStream(s cipher.Stream) {
	CloseCloser(s)
}

// CloseBlockMode deterministically frees any hardware-resident SEC session slot owned by a cipher.BlockMode.
func CloseBlockMode(m cipher.BlockMode) {
	CloseCloser(m)
}

// NotifyApplyConfig reports active TUN & SEC state when configuration is applied.
func NotifyApplyConfig(tunEnabled bool, tunDevice string) {
	if OnApplyConfigHook != nil {
		OnApplyConfigHook(tunEnabled, tunDevice)
	}
}

// UpgradeTLSConn upgrades a handshaked TLS/uTLS connection to direct SEC offload if supported.
func UpgradeTLSConn(conn net.Conn) net.Conn {
	if conn != nil && UpgradeTLSConnHook != nil {
		return UpgradeTLSConnHook(conn)
	}
	return conn
}

// ReleaseTLSSession proactively releases a hardware TLS session slot for a direction
// (e.g. when VLESS XTLS-Vision transitions into direct raw-TCP splice).
// Passing dir == 0 releases both TX and RX sessions.
func ReleaseTLSSession(conn net.Conn, dir KTLSDir) bool {
	if conn != nil && ReleaseTLSSessionHook != nil {
		return ReleaseTLSSessionHook(conn, dir)
	}
	return false
}

// HardwareAESPreferred reports whether hardware AES offload is active and TLS
// handshakes should prioritize AES-GCM cipher suites over software ChaCha20.
func HardwareAESPreferred() bool {
	if HardwareAESPreferredHook != nil {
		return HardwareAESPreferredHook()
	}
	return false
}

// GetTelemetrySnapshot returns the combined hub + SDK telemetry snapshot when wired,
// or the raw SDK TelemetrySnapshot otherwise.
func GetTelemetrySnapshot() any {
	if TelemetrySnapshotHook != nil {
		return TelemetrySnapshotHook()
	}
	return SnapshotTelemetry()
}

// ResetAllTelemetry zeroes both hub and SDK telemetry counters.
func ResetAllTelemetry() {
	ResetTelemetry()
	if ResetTelemetryHook != nil {
		ResetTelemetryHook()
	}
}

// WrapSSMethod upgrades a Shadowsocks / SS-2022 method to SEC streams if supported.
func WrapSSMethod[T any](cipherName string, password string, timeFunc func() time.Time, fallback T) T {
	if WrapSSMethodHook != nil {
		if out, ok := WrapSSMethodHook(cipherName, password, timeFunc, fallback).(T); ok {
			return out
		}
	}
	return fallback
}
