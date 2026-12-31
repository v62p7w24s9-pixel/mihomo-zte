// SPDX-License-Identifier: MIT
// Package zx279133sec provides zero-cgo hardware AES-GCM offload via
// /dev/zx279133-sec (BTTL SEC dedicated PD1..PD3 WC mmap arena) and optional
// Linux kTLS socket configuration for ZTE ZX279133 / ZX279132 SoCs.
package zx279133sec

import (
	"crypto/cipher"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"
)

// CBCMode extends cipher.BlockMode with SetIV for TLS 1.2 cbcMode and
// stateless per-packet IV reuse (e.g. OpenVPN data channels).
type CBCMode interface {
	cipher.BlockMode
	SetIV(iv []byte)
}

// StatelessCBC supports concurrent per-packet CBC encryption/decryption
// with an explicit 16-byte IV without mutating shared chaining state.
type StatelessCBC interface {
	CryptWithIV(dst, src, iv []byte)
}

const (
	DevPath               = "/dev/zx279133-sec"
	EnvNoHWSEC            = "MIHOMO_NO_HW_SEC"
	EnvSingboxNoHWSEC     = "SINGBOX_NO_HW_SEC"
	EnvPrismNoHWSEC       = "PRISM_NO_HW_SEC"
	ABIVersion            = 1
	DirEncrypt            = 0
	DirDecrypt            = 1
	MaxBatch              = 64
	MaxKeySize            = 64
	MaxSessions           = 1024
	DefaultSlotSize       = 65536
	MaxDataLen            = 65280
	DefaultArenaSize      = 2 * 1024 * 1024 // 32 * 64 KiB concurrent zero-copy slots
	LowMemArenaSize       = 512 * 1024      // 256 MiB routers (e.g. F7005MV3)
	LowMemThresholdKiB    = 384 * 1024      // < 384 MiB MemTotal -> LowMemArenaSize
	DefaultMinHWBytes     = 128             // < 128B uses software cipher.AEAD (0 syscall)
	SingleQueueMinHWBytes = 128             // ZX279133S PD0 1Q-Mux threshold (Cached Arena + 0-IRQ spin beats SW >= 64-128B)
	gcRetryCooldown       = 5 * time.Second
	gcmTagSize            = 16
	gcmStandardNonceSz    = 12
	maxInlineAAD          = 128

	OpFlagSepDst      = 1 << 0
	BatchFlagArenaOps = 1 << 0
)

func isEnvTrue(name string) bool {
	v := strings.TrimSpace(os.Getenv(name))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

// DisabledByEnv reports whether hardware SEC/kTLS offload is disabled via
// SINGBOX_NO_HW_SEC, PRISM_NO_HW_SEC, or MIHOMO_NO_HW_SEC.
func DisabledByEnv() bool {
	return isEnvTrue(EnvSingboxNoHWSEC) || isEnvTrue(EnvPrismNoHWSEC) || isEnvTrue(EnvNoHWSEC)
}

// parseMemTotalKiB extracts MemTotal (in KiB) from /proc/meminfo text.
func parseMemTotalKiB(meminfo string) uint64 {
	for _, line := range strings.Split(meminfo, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err == nil {
				return v
			}
		}
		break
	}
	return 0
}

// RecommendedArenaSize returns 512 KiB on < 384 MiB devices and 2 MiB otherwise.
func RecommendedArenaSize(memTotalKiB uint64) uint32 {
	if memTotalKiB > 0 && memTotalKiB < LowMemThresholdKiB {
		return LowMemArenaSize
	}
	return DefaultArenaSize
}

// RecommendedMinHWBytes selects the hardware offload byte threshold.
// If requested > 0, it is honored verbatim; otherwise both PD0 1Q-Mux and
// multi-queue PD1..PD3 default to 128B (empirical AES-GCM crossover <= 64B).
func RecommendedMinHWBytes(queueID uint32, requested int) int {
	if requested > 0 {
		return requested
	}
	if queueID == 0 {
		return SingleQueueMinHWBytes
	}
	return DefaultMinHWBytes
}

// shouldTriggerGCRetry enforces a 5-second atomic cooldown between ENOSPC GC cycles.
func shouldTriggerGCRetry(lastNano *atomic.Int64, now time.Time) bool {
	if lastNano == nil {
		return true
	}
	nowN := now.UnixNano()
	for {
		prev := lastNano.Load()
		if prev != 0 && nowN-prev < gcRetryCooldown.Nanoseconds() {
			return false
		}
		if lastNano.CompareAndSwap(prev, nowN) {
			return true
		}
	}
}

const (
	AlgNone       uint32 = 0
	AlgAES128GCM  uint32 = 1
	AlgAES256GCM  uint32 = 2
	AlgAES128CCM  uint32 = 3
	AlgAES128CTR  uint32 = 4
	AlgAES256CTR  uint32 = 5
	AlgAES128CBC  uint32 = 6
	AlgAES256CBC  uint32 = 7
	AlgSM4128CBC  uint32 = 8
	AlgSM4128CTR  uint32 = 9
	AlgHMACSHA256 uint32 = 10
	AlgHMACSM3    uint32 = 11
	AlgAES192GCM  uint32 = 12
	AlgAES192CTR  uint32 = 13
	AlgAES192CBC  uint32 = 14
	AlgDESCBC     uint32 = 15
	Alg3DESCBC    uint32 = 16
	AlgAES128ECB  uint32 = 17
	AlgAES192ECB  uint32 = 18
	AlgAES256ECB  uint32 = 19
	AlgSM4128ECB  uint32 = 20
	AlgMax        uint32 = 21
)

var algNames = [AlgMax]string{
	AlgNone:       "none",
	AlgAES128GCM:  "aes-128-gcm",
	AlgAES256GCM:  "aes-256-gcm",
	AlgAES128CCM:  "aes-128-ccm",
	AlgAES128CTR:  "aes-128-ctr",
	AlgAES256CTR:  "aes-256-ctr",
	AlgAES128CBC:  "aes-128-cbc",
	AlgAES256CBC:  "aes-256-cbc",
	AlgSM4128CBC:  "sm4-128-cbc",
	AlgSM4128CTR:  "sm4-128-ctr",
	AlgHMACSHA256: "hmac-sha256",
	AlgHMACSM3:    "hmac-sm3",
	AlgAES192GCM:  "aes-192-gcm",
	AlgAES192CTR:  "aes-192-ctr",
	AlgAES192CBC:  "aes-192-cbc",
	AlgDESCBC:     "des-cbc",
	Alg3DESCBC:    "3des-cbc",
	AlgAES128ECB:  "aes-128-ecb",
	AlgAES192ECB:  "aes-192-ecb",
	AlgAES256ECB:  "aes-256-ecb",
	AlgSM4128ECB:  "sm4-128-ecb",
}

// AlgName returns the human-readable name for a ZX_SEC_ALG_* constant.
func AlgName(alg uint32) string {
	if alg < AlgMax && algNames[alg] != "" {
		return algNames[alg]
	}
	return "unknown"
}

// SupportedAlgNames decodes an Info.AlgMask bitmask into sorted algorithm names.
func SupportedAlgNames(mask uint64) []string {
	out := make([]string, 0, 20)
	for id := uint32(1); id < AlgMax; id++ {
		if (mask & (uint64(1) << id)) != 0 {
			out = append(out, algNames[id])
		}
	}
	return out
}

// AlgForAESGCMKey maps AES key length (16/24/32) to ZX_SEC_ALG_AES_*_GCM.
func AlgForAESGCMKey(keyLen int) (uint32, bool) {
	switch keyLen {
	case 16:
		return AlgAES128GCM, true
	case 24:
		return AlgAES192GCM, true
	case 32:
		return AlgAES256GCM, true
	default:
		return AlgNone, false
	}
}

// AlgForAESCTRKey maps AES key length (16/24/32) to ZX_SEC_ALG_AES_*_CTR.
func AlgForAESCTRKey(keyLen int) (uint32, bool) {
	switch keyLen {
	case 16:
		return AlgAES128CTR, true
	case 24:
		return AlgAES192CTR, true
	case 32:
		return AlgAES256CTR, true
	default:
		return AlgNone, false
	}
}

// AlgForAESCBCKey maps AES key length (16/24/32) to ZX_SEC_ALG_AES_*_CBC.
func AlgForAESCBCKey(keyLen int) (uint32, bool) {
	switch keyLen {
	case 16:
		return AlgAES128CBC, true
	case 24:
		return AlgAES192CBC, true
	case 32:
		return AlgAES256CBC, true
	default:
		return AlgNone, false
	}
}

// AlgForAESECBKey maps AES key length (16/24/32) to ZX_SEC_ALG_AES_*_ECB.
func AlgForAESECBKey(keyLen int) (uint32, bool) {
	switch keyLen {
	case 16:
		return AlgAES128ECB, true
	case 24:
		return AlgAES192ECB, true
	case 32:
		return AlgAES256ECB, true
	default:
		return AlgNone, false
	}
}

// KTLSDir specifies TX or RX direction for Linux SOL_TLS socket offload.
type KTLSDir int

const (
	KTLSTX KTLSDir = 1
	KTLSRX KTLSDir = 2

	TLSVersion12 uint16 = 0x0303
	TLSVersion13 uint16 = 0x0304

	TLSCipherAESGCM128 uint16 = 51
	TLSCipherAESGCM256 uint16 = 52
	TLSCipherAESCCM128 uint16 = 53
)

var (
	ErrAuthFailed  = errors.New("zx279133sec: message authentication failed")
	ErrUnavailable = errors.New("zx279133sec: hardware offload unavailable")
	ErrInvalidArg  = errors.New("zx279133sec: invalid parameter")
)

// Info mirrors struct zx_sec_info (40 bytes).
type Info struct {
	ABIVersion  uint32
	QueueID     uint32
	QueueDepth  uint32
	MaxBatch    uint32
	ArenaSize   uint32
	SlotSize    uint32
	MaxOpLen    uint32
	MaxSessions uint32
	AlgMask     uint64
}

// ArenaReq mirrors struct zx_sec_arena_req (8 bytes).
type ArenaReq struct {
	Size  uint32
	Flags uint32
}

// SessReq mirrors struct zx_sec_sess_req (80 bytes).
type SessReq struct {
	Alg    uint32
	KeyLen uint32
	SessID uint32
	Flags  uint32
	Key    [MaxKeySize]byte
}

// Op mirrors struct zx_sec_op (64 bytes, 1 Cortex-A53 cacheline).
type Op struct {
	SessID     uint32
	Dir        uint8
	TagLen     uint8
	AADLen     uint16
	DataOff    uint32
	DstOff     uint32
	AADOff     uint32
	PayloadLen uint32
	Flags      uint32
	Status     int32
	IV         [16]byte
	UserCookie uint64
	Reserved   uint64
}

// Batch mirrors struct zx_sec_batch (24 bytes).
type Batch struct {
	OpsPtr        uint64
	Count         uint32
	Done          uint32
	PollCompleted uint32
	Flags         uint32
}

// Linux generic ioctl encoding (_IOR / _IOW / _IOWR with magic 'Z' = 0x5a).
const (
	iocMagic       = uintptr('Z')
	iocWrite       = uintptr(1)
	iocRead        = uintptr(2)
	iocGetInfo     = (iocRead << 30) | (unsafe.Sizeof(Info{}) << 16) | (iocMagic << 8) | 0x01
	iocInitArena   = ((iocRead | iocWrite) << 30) | (unsafe.Sizeof(ArenaReq{}) << 16) | (iocMagic << 8) | 0x02
	iocAllocSess   = ((iocRead | iocWrite) << 30) | (unsafe.Sizeof(SessReq{}) << 16) | (iocMagic << 8) | 0x03
	iocFreeSess    = (iocWrite << 30) | (4 << 16) | (iocMagic << 8) | 0x04
	iocSubmitBatch = ((iocRead | iocWrite) << 30) | (unsafe.Sizeof(Batch{}) << 16) | (iocMagic << 8) | 0x05
	iocSubmitOne   = ((iocRead | iocWrite) << 30) | (unsafe.Sizeof(Op{}) << 16) | (iocMagic << 8) | 0x06
)

// Compile-time ABI size assertions matching include/uapi/linux/zx279133_sec.h.
var (
	_ [40 - unsafe.Sizeof(Info{})]byte
	_ [unsafe.Sizeof(Info{}) - 40]byte
	_ [8 - unsafe.Sizeof(ArenaReq{})]byte
	_ [unsafe.Sizeof(ArenaReq{}) - 8]byte
	_ [80 - unsafe.Sizeof(SessReq{})]byte
	_ [unsafe.Sizeof(SessReq{}) - 80]byte
	_ [64 - unsafe.Sizeof(Op{})]byte
	_ [unsafe.Sizeof(Op{}) - 64]byte
	_ [24 - unsafe.Sizeof(Batch{})]byte
	_ [unsafe.Sizeof(Batch{}) - 24]byte
)

func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return head, tail
}

func anyOverlap(x, y []byte) bool {
	return len(x) > 0 && len(y) > 0 &&
		uintptr(unsafe.Pointer(&x[0])) <= uintptr(unsafe.Pointer(&y[len(y)-1])) &&
		uintptr(unsafe.Pointer(&y[0])) <= uintptr(unsafe.Pointer(&x[len(x)-1]))
}

func inexactOverlap(x, y []byte) bool {
	if len(x) == 0 || len(y) == 0 || &x[0] == &y[0] {
		return false
	}
	return anyOverlap(x, y)
}
