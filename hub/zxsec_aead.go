package hub

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"net"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	N "github.com/metacubex/mihomo/common/net"

	shadowsocks "github.com/metacubex/sing-shadowsocks2"
	M "github.com/metacubex/sing/common/metadata"
	singNet "github.com/metacubex/sing/common/network"

	"golang.org/x/crypto/chacha20poly1305"

	"zte/zx279133sec"
)

type zxsecTelemetry struct {
	ActiveSessions  int64  `json:"active_sessions"`
	TotalAllocated  uint64 `json:"total_allocated"`
	TotalReleased   uint64 `json:"total_released"`
	ENOSPCFallbacks uint64 `json:"enospc_fallbacks"`
	AllocAESGCM     uint64 `json:"alloc_aes_gcm"`
	AllocAESCCM     uint64 `json:"alloc_aes_ccm"`
	AllocAESCTR     uint64 `json:"alloc_aes_ctr"`
	AllocAESCBC     uint64 `json:"alloc_aes_cbc"`
	AllocHMAC       uint64 `json:"alloc_hmac"`
	AllocChaCha20   uint64 `json:"alloc_chacha20"`
}

type zxsecTLSTelemetry struct {
	UpgradeAttempts         uint64            `json:"upgrade_attempts"`
	UpgradeOKGCM            uint64            `json:"upgrade_ok_gcm"`
	UpgradeOKCBC            uint64            `json:"upgrade_ok_cbc"`
	UpgradeOKChaCha20       uint64            `json:"upgrade_ok_chacha20"`
	KTLSTXUpgraded          uint64            `json:"ktls_tx_upgraded"`
	KTLSRXUpgraded          uint64            `json:"ktls_rx_upgraded"`
	KTLSFallbackPD1         uint64            `json:"ktls_fallback_pd1"`
	SkipDisabled            uint64            `json:"skip_disabled"`
	SkipUnsupportedType     uint64            `json:"skip_unsupported_type"`
	SkipHandshakeIncomplete uint64            `json:"skip_handshake_incomplete"`
	SkipAlreadyUpgraded     uint64            `json:"skip_already_upgraded"`
	SkipNonHWSuite          uint64            `json:"skip_non_hw_suite"`
	SkipKeyExtract          uint64            `json:"skip_key_extract"`
	SkipENOSPC              uint64            `json:"skip_enospc"`
	KeyUpdateReupgrades     uint64            `json:"key_update_reupgrades"`
	KeyUpdateFailures       uint64            `json:"key_update_failures"`
	VisionDirectTXReleases  uint64            `json:"vision_direct_tx_releases"`
	VisionDirectRXReleases  uint64            `json:"vision_direct_rx_releases"`
	NonHWSuites             map[string]uint64 `json:"non_hw_suites,omitempty"`
}

type zxsecDeviceSnapshot struct {
	Path        string   `json:"path"`
	ABIVersion  uint32   `json:"abi_version"`
	QueueID     uint32   `json:"queue_id"`
	QueueMode   string   `json:"queue_mode"`
	ArenaKiB    uint32   `json:"arena_kib"`
	SlotKiB     uint32   `json:"slot_kib"`
	Slots       uint32   `json:"slots"`
	MaxSessions uint32   `json:"max_sessions"`
	MinHWBytes  int      `json:"min_hw_bytes"`
	AlgMaskHex  string   `json:"alg_mask"`
	Algorithms  []string `json:"algorithms"`
}

type zxsecFullTelemetry struct {
	Enabled              bool                          `json:"enabled"`
	DisabledByEnv        bool                          `json:"disabled_by_env"`
	AESPriorityPreferred bool                          `json:"aes_priority_preferred"`
	KTLSAvailable        bool                          `json:"ktls_available"`
	Device               *zxsecDeviceSnapshot          `json:"device,omitempty"`
	Sessions             zxsecTelemetry                `json:"sessions"`
	TLS                  zxsecTLSTelemetry             `json:"tls"`
	Dataplane            zx279133sec.TelemetrySnapshot `json:"dataplane"`
	Memory               zxsecMemoryTelemetry          `json:"memory"`
	DirectOffload        DirectOffloadTelemetry          `json:"direct_offload"`
	FPGA                 zx279133sec.FPGATelemetrySnapshot `json:"fpga"`
}

var (
	zxsecActiveSessions  atomic.Int64
	zxsecTotalAllocated  atomic.Uint64
	zxsecTotalReleased   atomic.Uint64
	zxsecENOSPCFallbacks atomic.Uint64
	zxsecAllocAESGCM     atomic.Uint64
	zxsecAllocAESCCM     atomic.Uint64
	zxsecAllocAESCTR     atomic.Uint64
	zxsecAllocAESCBC     atomic.Uint64
	zxsecAllocHMAC       atomic.Uint64
	zxsecAllocChaCha20   atomic.Uint64

	zxsecTLSUpgradeAttempts         atomic.Uint64
	zxsecTLSUpgradeOKGCM            atomic.Uint64
	zxsecTLSUpgradeOKCBC            atomic.Uint64
	zxsecTLSUpgradeOKChaCha20       atomic.Uint64
	zxsecTLSKTLSTXUpgraded          atomic.Uint64
	zxsecTLSKTLSRXUpgraded          atomic.Uint64
	zxsecTLSKTLSFallbackPD1         atomic.Uint64
	zxsecTLSSkipDisabled            atomic.Uint64
	zxsecTLSSkipUnsupportedType     atomic.Uint64
	zxsecTLSSkipHandshakeIncomplete atomic.Uint64
	zxsecTLSSkipAlreadyUpgraded     atomic.Uint64
	zxsecTLSSkipNonHWSuite          atomic.Uint64
	zxsecTLSSkipKeyExtract          atomic.Uint64
	zxsecTLSSkipENOSPC              atomic.Uint64
	zxsecTLSKeyUpdateReupgrades     atomic.Uint64
	zxsecTLSKeyUpdateFailures       atomic.Uint64
	zxsecTLSVisionDirectTXReleases  atomic.Uint64
	zxsecTLSVisionDirectRXReleases  atomic.Uint64

	zxsecNonHWSuiteMu     sync.Mutex
	zxsecNonHWSuiteCounts map[uint16]uint64
)

func tlsCipherSuiteLabel(suite uint16) string {
	switch suite {
	case 0x1301:
		return "TLS_AES_128_GCM_SHA256"
	case 0x1302:
		return "TLS_AES_256_GCM_SHA384"
	case 0x1303:
		return "TLS_CHACHA20_POLY1305_SHA256"
	case 0xcca8:
		return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
	case 0xcca9:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
	case 0xc02f:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case 0xc030:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	case 0xc02b:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case 0xc02c:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case 0x009c:
		return "TLS_RSA_WITH_AES_128_GCM_SHA256"
	case 0x009d:
		return "TLS_RSA_WITH_AES_256_GCM_SHA384"
	default:
		return fmt.Sprintf("0x%04x", suite)
	}
}

func recordZXSecNonHWSuite(suite uint16) {
	zxsecNonHWSuiteMu.Lock()
	if zxsecNonHWSuiteCounts == nil {
		zxsecNonHWSuiteCounts = make(map[uint16]uint64, 4)
	}
	zxsecNonHWSuiteCounts[suite]++
	zxsecNonHWSuiteMu.Unlock()
}

func currentZXSecStats() zxsecTelemetry {
	return zxsecTelemetry{
		ActiveSessions:  zxsecActiveSessions.Load(),
		TotalAllocated:  zxsecTotalAllocated.Load(),
		TotalReleased:   zxsecTotalReleased.Load(),
		ENOSPCFallbacks: zxsecENOSPCFallbacks.Load(),
		AllocAESGCM:     zxsecAllocAESGCM.Load(),
		AllocAESCCM:     zxsecAllocAESCCM.Load(),
		AllocAESCTR:     zxsecAllocAESCTR.Load(),
		AllocAESCBC:     zxsecAllocAESCBC.Load(),
		AllocHMAC:       zxsecAllocHMAC.Load(),
		AllocChaCha20:   zxsecAllocChaCha20.Load(),
	}
}

func currentZXSecTLSStats() zxsecTLSTelemetry {
	st := zxsecTLSTelemetry{
		UpgradeAttempts:         zxsecTLSUpgradeAttempts.Load(),
		UpgradeOKGCM:            zxsecTLSUpgradeOKGCM.Load(),
		UpgradeOKCBC:            zxsecTLSUpgradeOKCBC.Load(),
		UpgradeOKChaCha20:       zxsecTLSUpgradeOKChaCha20.Load(),
		KTLSTXUpgraded:          zxsecTLSKTLSTXUpgraded.Load(),
		KTLSRXUpgraded:          zxsecTLSKTLSRXUpgraded.Load(),
		KTLSFallbackPD1:         zxsecTLSKTLSFallbackPD1.Load(),
		SkipDisabled:            zxsecTLSSkipDisabled.Load(),
		SkipUnsupportedType:     zxsecTLSSkipUnsupportedType.Load(),
		SkipHandshakeIncomplete: zxsecTLSSkipHandshakeIncomplete.Load(),
		SkipAlreadyUpgraded:     zxsecTLSSkipAlreadyUpgraded.Load(),
		SkipNonHWSuite:          zxsecTLSSkipNonHWSuite.Load(),
		SkipKeyExtract:          zxsecTLSSkipKeyExtract.Load(),
		SkipENOSPC:              zxsecTLSSkipENOSPC.Load(),
		KeyUpdateReupgrades:     zxsecTLSKeyUpdateReupgrades.Load(),
		KeyUpdateFailures:       zxsecTLSKeyUpdateFailures.Load(),
		VisionDirectTXReleases:  zxsecTLSVisionDirectTXReleases.Load(),
		VisionDirectRXReleases:  zxsecTLSVisionDirectRXReleases.Load(),
	}
	zxsecNonHWSuiteMu.Lock()
	if len(zxsecNonHWSuiteCounts) > 0 {
		st.NonHWSuites = make(map[string]uint64, len(zxsecNonHWSuiteCounts))
		for suite, cnt := range zxsecNonHWSuiteCounts {
			st.NonHWSuites[tlsCipherSuiteLabel(suite)] = cnt
		}
	}
	zxsecNonHWSuiteMu.Unlock()
	return st
}

// resetZXSecCounters zeroes cumulative telemetry counters without touching
// the live ActiveSessions gauge (safe for runtime POST /zxsec/reset).
func resetZXSecCounters() {
	zxsecTotalAllocated.Store(0)
	zxsecTotalReleased.Store(0)
	zxsecENOSPCFallbacks.Store(0)
	zxsecAllocAESGCM.Store(0)
	zxsecAllocAESCCM.Store(0)
	zxsecAllocAESCTR.Store(0)
	zxsecAllocAESCBC.Store(0)
	zxsecAllocHMAC.Store(0)
	zxsecAllocChaCha20.Store(0)

	zxsecTLSUpgradeAttempts.Store(0)
	zxsecTLSUpgradeOKGCM.Store(0)
	zxsecTLSUpgradeOKCBC.Store(0)
	zxsecTLSUpgradeOKChaCha20.Store(0)
	zxsecTLSKTLSTXUpgraded.Store(0)
	zxsecTLSKTLSRXUpgraded.Store(0)
	zxsecTLSKTLSFallbackPD1.Store(0)
	zxsecTLSSkipDisabled.Store(0)
	zxsecTLSSkipUnsupportedType.Store(0)
	zxsecTLSSkipHandshakeIncomplete.Store(0)
	zxsecTLSSkipAlreadyUpgraded.Store(0)
	zxsecTLSSkipNonHWSuite.Store(0)
	zxsecTLSSkipKeyExtract.Store(0)
	zxsecTLSSkipENOSPC.Store(0)
	zxsecTLSKeyUpdateReupgrades.Store(0)
	zxsecTLSKeyUpdateFailures.Store(0)
	zxsecTLSVisionDirectTXReleases.Store(0)
	zxsecTLSVisionDirectRXReleases.Store(0)

	zxsecNonHWSuiteMu.Lock()
	zxsecNonHWSuiteCounts = nil
	zxsecNonHWSuiteMu.Unlock()

	resetZXSecDirectOffloadCounters()
	zx279133sec.ResetTelemetry()
}

// resetZXSecStats resets all counters including ActiveSessions (for unit tests).
func resetZXSecStats() {
	zxsecActiveSessions.Store(0)
	resetZXSecCounters()
}

func buildZXSecFullTelemetry() any {
	backend := zxsecGetBackend()
	disabledEnv := zx279133sec.DisabledByEnv()
	fpgaSnap := zx279133sec.SnapshotFPGATelemetry()
	enabled := (!disabledEnv && !zxsecDisabled.Load() && backend != nil) || fpgaSnap.Available

	snap := zxsecFullTelemetry{
		Enabled:              enabled,
		DisabledByEnv:        disabledEnv,
		AESPriorityPreferred: zxsecHardwareAESPreferred(),
		KTLSAvailable:        zx279133sec.ProbeKTLSAvailable(),
		Sessions:             currentZXSecStats(),
		TLS:                  currentZXSecTLSStats(),
		Dataplane:            zx279133sec.SnapshotTelemetry(),
		Memory:               currentZXSecMemoryStats(),
		DirectOffload:        currentZXSecDirectOffloadStats(),
		FPGA:                 fpgaSnap,
	}
	if backend != nil {
		info := backend.Info()
		queueMode := fmt.Sprintf("PD%d (dedicated)", info.QueueID)
		if info.QueueID == 0 {
			queueMode = "PD0 (1Q-Mux)"
		} else if qids := zx279133sec.DefaultPoolQueueIDs(); len(qids) > 1 {
			var qb strings.Builder
			for idx, qid := range qids {
				if idx > 0 {
					qb.WriteByte('+')
				}
				qb.WriteString(fmt.Sprintf("PD%d", qid))
			}
			qb.WriteString(" (dedicated)")
			queueMode = qb.String()
		}
		var slots uint32
		if info.SlotSize > 0 {
			slots = info.ArenaSize / info.SlotSize
		}
		snap.Device = &zxsecDeviceSnapshot{
			Path:        zx279133sec.DevPath,
			ABIVersion:  info.ABIVersion,
			QueueID:     info.QueueID,
			QueueMode:   queueMode,
			ArenaKiB:    info.ArenaSize / 1024,
			SlotKiB:     info.SlotSize / 1024,
			Slots:       slots,
			MaxSessions: info.MaxSessions,
			MinHWBytes:  zx279133sec.RecommendedMinHWBytes(info.QueueID, 0),
			AlgMaskHex:  fmt.Sprintf("0x%x", info.AlgMask),
			Algorithms:  zx279133sec.SupportedAlgNames(info.AlgMask),
		}
	}
	return snap
}

// trackedZXSecAEAD wraps a hardware-backed cipher.AEAD with deterministic
// idempotent Close() session-slot release and active-session telemetry.
type trackedZXSecAEAD struct {
	cipher.AEAD
	alg    uint32
	closed atomic.Bool
}

// trackedZXSecStream wraps a hardware-backed cipher.Stream (AES-CTR) with deterministic Close().
type trackedZXSecStream struct {
	cipher.Stream
	alg    uint32
	closed atomic.Bool
}

// trackedZXSecCBC wraps a hardware-backed zx279133sec.CBCMode (AES-CBC) with deterministic Close().
type trackedZXSecCBC struct {
	zx279133sec.CBCMode
	alg    uint32
	ivMu   sync.Mutex
	closed atomic.Bool
}

// trackedZXSecHash wraps a hardware-backed hash.Hash (HMAC-SHA256) with deterministic Close().
type trackedZXSecHash struct {
	hash.Hash
	alg    uint32
	closed atomic.Bool
}

// zxsecAlgForKey maps AES-128 / AES-192 / AES-256 key lengths to BTTL SEC GCM UAPI IDs.
func zxsecAlgForKey(key []byte) (uint32, error) {
	alg, ok := zx279133sec.AlgForAESGCMKey(len(key))
	if !ok {
		return 0, aes.KeySizeError(len(key))
	}
	return alg, nil
}

func newSoftwareAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func isZXSecBusyErr(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EBUSY)
}

// allocTrackedZXSecAESGCM attempts to allocate a hardware-backed AES-GCM session.
// On unavailability or ENOSPC it falls back to stdlib AES-GCM without failing.
func wrapTrackedHWAEAD(rawAEAD cipher.AEAD, alg uint32, isChaCha bool) *trackedZXSecAEAD {
	t := &trackedZXSecAEAD{
		AEAD: rawAEAD,
		alg:  alg,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	if isChaCha {
		zxsecAllocChaCha20.Add(1)
	} else {
		zxsecAllocAESGCM.Add(1)
	}
	runtime.SetFinalizer(t, (*trackedZXSecAEAD).finalize)
	return t
}

func allocTrackedZXSecChaCha20(key []byte) (cipher.AEAD, bool, error) {
	soft, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, false, err
	}
	if !zxsecAnyHardwareActive() || !zx279133sec.FPGAChaCha20Available() {
		return soft, false, nil
	}
	rawFPGA, gotFPGA, fErr := zx279133sec.NewFPGAChaCha20Poly1305(key, soft)
	if fErr != nil || !gotFPGA || rawFPGA == nil {
		return soft, false, nil
	}
	return wrapTrackedHWAEAD(rawFPGA, 0xff02, true), true, nil
}

func newTrackedZXSecChaCha20(key []byte) (cipher.AEAD, error) {
	a, _, err := allocTrackedZXSecChaCha20(key)
	return a, err
}

var zxsecAESStripeSeq atomic.Uint64

func allocTrackedZXSecAESGCM(key []byte) (aead cipher.AEAD, isHW bool, err error) {
	alg, err := zxsecAlgForKey(key)
	if err != nil {
		return nil, false, err
	}
	if !zxsecAnyHardwareActive() {
		sw, swErr := newSoftwareAESGCM(key)
		return sw, false, swErr
	}

	canFPGA := (len(key) == 16 || len(key) == 32) && zx279133sec.FPGAAvailable()
	backend := zxsecGetBackend()
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		backend = nil
	}

	// Policy "all" -> 100% Artix-7 FPGA primary; Policy "auto" -> 50/50 connection-pair
	// hardware striping across BTTL SEC Arena and Artix-7 FPGA Arena (2 AEADs = TX+RX pair).
	secQueues := len(zx279133sec.DefaultPoolQueueIDs())
	if secQueues < 1 {
		secQueues = 1
	}
	pairSeq := (zxsecAESStripeSeq.Add(1) - 1) >> 1
	stripeFPGA := canFPGA && (zx279133sec.PreferFPGAForAES() ||
		(backend != nil && (pairSeq%uint64(secQueues+1)) == uint64(secQueues)))
	if stripeFPGA {
		if fpgaRaw, gotFPGA, fErr := zx279133sec.NewFPGAAESGCM(key, nil); fErr == nil && gotFPGA && fpgaRaw != nil {
			return wrapTrackedHWAEAD(fpgaRaw, alg, false), true, nil
		}
	}

	if backend != nil {
		rawAEAD, gotHW, hwErr := backend.NewAESGCM(alg, key)
		if hwErr == nil && gotHW && rawAEAD != nil {
			return wrapTrackedHWAEAD(rawAEAD, alg, false), true, nil
		}
		// Overflow onto Artix-7 FPGA when BTTL SEC is full or unavailable;
		// count ENOSPC fallback only if neither HW engine can host the session.
		if canFPGA {
			if fpgaRaw, gotFPGA, fErr := zx279133sec.NewFPGAAESGCM(key, nil); fErr == nil && gotFPGA && fpgaRaw != nil {
				return wrapTrackedHWAEAD(fpgaRaw, alg, false), true, nil
			}
		}
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawAEAD != nil {
			return rawAEAD, false, nil
		}
		sw, swErr := newSoftwareAESGCM(key)
		return sw, false, swErr
	}

	if canFPGA {
		if fpgaRaw, gotFPGA, fErr := zx279133sec.NewFPGAAESGCM(key, nil); fErr == nil && gotFPGA && fpgaRaw != nil {
			return wrapTrackedHWAEAD(fpgaRaw, alg, false), true, nil
		}
	}
	sw, swErr := newSoftwareAESGCM(key)
	return sw, false, swErr
}

// newTrackedZXSecAESGCM implements zx279133sec.NewAESGCMHook for Shadowsocks / VMess / AEAD callers.
func newTrackedZXSecAESGCM(key []byte) (cipher.AEAD, error) {
	aead, _, err := allocTrackedZXSecAESGCM(key)
	return aead, err
}

// allocTrackedZXSecAESCCM attempts to allocate a hardware-backed AES-128-CCM session.
func allocTrackedZXSecAESCCM(key []byte, tagSize int) (cipher.AEAD, bool, error) {
	if len(key) != 16 {
		return nil, false, aes.KeySizeError(len(key))
	}
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		sw, err := zx279133sec.NewSoftwareAESCCM(key, tagSize)
		return sw, false, err
	}
	backend := zxsecGetBackend()
	if backend == nil {
		sw, err := zx279133sec.NewSoftwareAESCCM(key, tagSize)
		return sw, false, err
	}
	rawAEAD, gotHW, hwErr := backend.NewAESCCM(key, tagSize)
	if hwErr != nil || !gotHW || rawAEAD == nil {
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawAEAD != nil {
			return rawAEAD, false, nil
		}
		sw, err := zx279133sec.NewSoftwareAESCCM(key, tagSize)
		return sw, false, err
	}
	t := &trackedZXSecAEAD{
		AEAD: rawAEAD,
		alg:  zx279133sec.AlgAES128CCM,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	zxsecAllocAESCCM.Add(1)
	runtime.SetFinalizer(t, (*trackedZXSecAEAD).finalize)
	return t, true, nil
}

func newTrackedZXSecAESCCM(key []byte, tagSize int) (cipher.AEAD, error) {
	aead, _, err := allocTrackedZXSecAESCCM(key, tagSize)
	return aead, err
}

// allocTrackedZXSecAESCTR attempts to allocate a hardware-backed AES-128/192/256-CTR stream.
func allocTrackedZXSecAESCTR(key, iv []byte) (cipher.Stream, bool, error) {
	alg, ok := zx279133sec.AlgForAESCTRKey(len(key))
	if !ok {
		return nil, false, aes.KeySizeError(len(key))
	}
	if len(iv) != aes.BlockSize {
		return nil, false, errors.New("zxsec: aes-ctr IV length must equal block size (16)")
	}
	fallback := func() (cipher.Stream, bool, error) {
		blk, bErr := aes.NewCipher(key)
		if bErr != nil {
			return nil, false, bErr
		}
		return cipher.NewCTR(blk, iv), false, nil
	}
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		return fallback()
	}
	backend := zxsecGetBackend()
	if backend == nil {
		return fallback()
	}
	rawStream, gotHW, hwErr := backend.NewAESCTR(alg, key, iv)
	if hwErr != nil || !gotHW || rawStream == nil {
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawStream != nil {
			return rawStream, false, nil
		}
		return fallback()
	}
	t := &trackedZXSecStream{
		Stream: rawStream,
		alg:    alg,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	zxsecAllocAESCTR.Add(1)
	runtime.SetFinalizer(t, (*trackedZXSecStream).finalize)
	return t, true, nil
}

func newTrackedZXSecAESCTR(key, iv []byte) (cipher.Stream, error) {
	s, _, err := allocTrackedZXSecAESCTR(key, iv)
	return s, err
}

// allocTrackedZXSecAESCBC attempts to allocate a hardware-backed AES-128/192/256-CBC block mode.
func allocTrackedZXSecAESCBC(key, iv []byte, decrypt bool) (zx279133sec.CBCMode, bool, error) {
	alg, ok := zx279133sec.AlgForAESCBCKey(len(key))
	if !ok {
		return nil, false, aes.KeySizeError(len(key))
	}
	if len(iv) != aes.BlockSize {
		return nil, false, errors.New("zxsec: aes-cbc IV length must equal block size (16)")
	}
	fallback := func() (zx279133sec.CBCMode, bool, error) {
		if decrypt {
			sw, swErr := zx279133sec.NewSoftwareAESCBCDecrypter(key, iv)
			return sw, false, swErr
		}
		sw, swErr := zx279133sec.NewSoftwareAESCBCEncrypter(key, iv)
		return sw, false, swErr
	}
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		return fallback()
	}
	backend := zxsecGetBackend()
	if backend == nil {
		return fallback()
	}
	rawCBC, gotHW, hwErr := backend.NewAESCBC(alg, key, iv, decrypt)
	if hwErr != nil || !gotHW || rawCBC == nil {
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawCBC != nil {
			return rawCBC, false, nil
		}
		return fallback()
	}
	t := &trackedZXSecCBC{
		CBCMode: rawCBC,
		alg:     alg,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	zxsecAllocAESCBC.Add(1)
	runtime.SetFinalizer(t, (*trackedZXSecCBC).finalize)
	return t, true, nil
}

func newTrackedZXSecAESCBC(key, iv []byte, decrypt bool) (zx279133sec.CBCMode, error) {
	m, _, err := allocTrackedZXSecAESCBC(key, iv, decrypt)
	return m, err
}

// allocTrackedZXSecHMACSHA256 attempts to allocate a hardware-backed HMAC-SHA256 instance.
func allocTrackedZXSecHMACSHA256(key []byte) (hash.Hash, bool, error) {
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		return hmac.New(sha256.New, key), false, nil
	}
	backend := zxsecGetBackend()
	if backend == nil {
		return hmac.New(sha256.New, key), false, nil
	}
	rawH, gotHW, hwErr := backend.NewHMACSHA256(key)
	if hwErr != nil || !gotHW || rawH == nil {
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawH != nil {
			return rawH, false, nil
		}
		return hmac.New(sha256.New, key), false, nil
	}
	t := &trackedZXSecHash{
		Hash: rawH,
		alg:  zx279133sec.AlgHMACSHA256,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	zxsecAllocHMAC.Add(1)
	runtime.SetFinalizer(t, (*trackedZXSecHash).finalize)
	return t, true, nil
}

func newTrackedZXSecHMACSHA256(key []byte) (hash.Hash, error) {
	h, _, err := allocTrackedZXSecHMACSHA256(key)
	return h, err
}

func (t *trackedZXSecAEAD) finalize() {
	_ = t.Close()
}

// Close deterministically releases the underlying SEC hardware session slot.
func (t *trackedZXSecAEAD) Close() error {
	if t == nil || !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(t, nil)
	zxsecActiveSessions.Add(-1)
	zxsecTotalReleased.Add(1)
	zx279133sec.CloseAEAD(t.AEAD)
	return nil
}

func (t *trackedZXSecAEAD) UnwrapAEAD() cipher.AEAD {
	if t == nil {
		return nil
	}
	return t.AEAD
}

func (t *trackedZXSecAEAD) SealArenaBatch(items []zx279133sec.AEADBatchItem) error {
	if t == nil || t.AEAD == nil {
		return zx279133sec.ErrInvalidArg
	}
	return zx279133sec.SealArenaBatch(t.AEAD, items)
}

func (t *trackedZXSecAEAD) OpenArenaBatch(items []zx279133sec.AEADBatchItem) error {
	if t == nil || t.AEAD == nil {
		return zx279133sec.ErrInvalidArg
	}
	return zx279133sec.OpenArenaBatch(t.AEAD, items)
}

func (t *trackedZXSecStream) finalize() {
	_ = t.Close()
}

func (t *trackedZXSecStream) Close() error {
	if t == nil || !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(t, nil)
	zxsecActiveSessions.Add(-1)
	zxsecTotalReleased.Add(1)
	zx279133sec.CloseStream(t.Stream)
	return nil
}

// CryptWithIV satisfies zx279133sec.StatelessCBC for concurrent per-packet CBC users (e.g. OpenVPN).
func (t *trackedZXSecCBC) CryptWithIV(dst, src, iv []byte) {
	if st, ok := t.CBCMode.(zx279133sec.StatelessCBC); ok {
		st.CryptWithIV(dst, src, iv)
		return
	}
	t.ivMu.Lock()
	t.CBCMode.SetIV(iv)
	t.CBCMode.CryptBlocks(dst, src)
	t.ivMu.Unlock()
}

func (t *trackedZXSecCBC) finalize() {
	_ = t.Close()
}

func (t *trackedZXSecCBC) Close() error {
	if t == nil || !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(t, nil)
	zxsecActiveSessions.Add(-1)
	zxsecTotalReleased.Add(1)
	zx279133sec.CloseBlockMode(t.CBCMode)
	return nil
}

func (t *trackedZXSecHash) finalize() {
	_ = t.Close()
}

func (t *trackedZXSecHash) Close() error {
	if t == nil || !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(t, nil)
	zxsecActiveSessions.Add(-1)
	zxsecTotalReleased.Add(1)
	zx279133sec.CloseCloser(t.Hash)
	return nil
}

// zxsecConnAEADTracker collects per-connection AEAD sessions (e.g. TX + RX subkeys
// derived lazily during Shadowsocks / VMess stream setup) and frees them on Close().
type zxsecConnAEADTracker struct {
	mu     sync.Mutex
	closed bool
	aeads  []cipher.AEAD
}

func (tr *zxsecConnAEADTracker) newAEAD(key []byte) (cipher.AEAD, error) {
	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		return newSoftwareAESGCM(key)
	}
	tr.mu.Unlock()

	aead, isHW, err := allocTrackedZXSecAESGCM(key)
	if err != nil || !isHW {
		return aead, err
	}

	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		zx279133sec.CloseAEAD(aead)
		return newSoftwareAESGCM(key)
	}
	tr.aeads = append(tr.aeads, aead)
	tr.mu.Unlock()
	return aead, nil
}

func (tr *zxsecConnAEADTracker) newChaCha20AEAD(key []byte) (cipher.AEAD, error) {
	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		return chacha20poly1305.New(key)
	}
	tr.mu.Unlock()

	aead, isHW, err := allocTrackedZXSecChaCha20(key)
	if err != nil || !isHW {
		return aead, err
	}

	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		zx279133sec.CloseAEAD(aead)
		return chacha20poly1305.New(key)
	}
	tr.aeads = append(tr.aeads, aead)
	tr.mu.Unlock()
	return aead, nil
}

func (tr *zxsecConnAEADTracker) closeAll() {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		return
	}
	tr.closed = true
	list := tr.aeads
	tr.aeads = nil
	tr.mu.Unlock()

	for _, a := range list {
		zx279133sec.CloseAEAD(a)
	}
}

// zxsecTrackedConn wraps a stream net.Conn (Shadowsocks / SS-2022 / VMess) to
// guarantee deterministic SEC session slot reclamation upon connection Close().
type zxsecTrackedConn struct {
	N.ExtendedConn
	raw      net.Conn
	tracker  *zxsecConnAEADTracker
	aeads    []cipher.AEAD
	released atomic.Bool
}

// WrapConnWithAEADs binds explicit TX/RX AEADs (e.g. VMess Conn or shadowaead Conn)
// to conn's Close() lifecycle while preserving ExtendedConn & Upstream unwrapping.
func WrapConnWithAEADs(conn net.Conn, aeads ...cipher.AEAD) net.Conn {
	if conn == nil || len(aeads) == 0 {
		return conn
	}
	hasClosable := false
	for _, a := range aeads {
		if a != nil {
			hasClosable = true
			break
		}
	}
	if !hasClosable {
		return conn
	}
	copied := make([]cipher.AEAD, len(aeads))
	copy(copied, aeads)
	return &zxsecTrackedConn{
		ExtendedConn: N.NewExtendedConn(conn),
		raw:          conn,
		aeads:        copied,
	}
}

func (c *zxsecTrackedConn) Upstream() any {
	return c.raw
}

func (c *zxsecTrackedConn) NetConn() net.Conn {
	return c.raw
}

func (c *zxsecTrackedConn) ReaderReplaceable() bool {
	return true
}

func (c *zxsecTrackedConn) WriterReplaceable() bool {
	return true
}

func (c *zxsecTrackedConn) NeedHandshake() bool {
	return N.NeedHandshake(c.raw)
}

func (c *zxsecTrackedConn) Close() error {
	var err error
	if c.raw != nil {
		err = c.raw.Close()
	}
	if c.released.CompareAndSwap(false, true) {
		if c.tracker != nil {
			c.tracker.closeAll()
		}
		for _, a := range c.aeads {
			zx279133sec.CloseAEAD(a)
		}
		c.aeads = nil
	}
	return err
}

type ssAEADConstructorFunc = func(key []byte) (cipher.AEAD, error)

type zxsecSSMethod struct {
	base            shadowsocks.Method
	elemType        reflect.Type
	ctorFieldOffset uintptr
	isChaCha        bool
}

var ssCtorType = reflect.TypeOf((ssAEADConstructorFunc)(nil))

func classifySSHardwareCipher(cipherName string) (supported bool, isChaCha bool) {
	switch strings.ToLower(strings.TrimSpace(cipherName)) {
	case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm":
		return true, false
	case "chacha20-ietf-poly1305", "chacha20-poly1305",
		"2022-blake3-chacha20-poly1305":
		return zx279133sec.FPGAChaCha20Available(), true
	default:
		return false, false
	}
}

func isSupportedSSHardwareCipher(cipherName string) bool {
	ok, _ := classifySSHardwareCipher(cipherName)
	return ok
}

// wrapZXSecSSMethod upgrades AES-GCM and FPGA ChaCha20-Poly1305 Shadowsocks & SS-2022 TCP
// stream methods to allocate tracked hardware AEADs per connection and release them on Close().
func wrapZXSecSSMethod(cipherName string, _ string, _ func() time.Time, fallback any) any {
	if !zxsecAnyHardwareActive() {
		return fallback
	}
	okCipher, isChaCha := classifySSHardwareCipher(cipherName)
	if !okCipher {
		return fallback
	}
	baseMethod, ok := fallback.(shadowsocks.Method)
	if !ok || baseMethod == nil {
		return fallback
	}

	rv := reflect.ValueOf(baseMethod)
	if rv.Kind() != reflect.Ptr || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return fallback
	}
	elemType := rv.Elem().Type()
	ctorField, found := elemType.FieldByName("constructor")
	if !found || ctorField.Type != ssCtorType {
		return fallback
	}

	return &zxsecSSMethod{
		base:            baseMethod,
		elemType:        elemType,
		ctorFieldOffset: ctorField.Offset,
		isChaCha:        isChaCha,
	}
}

func (m *zxsecSSMethod) cloneWithTracker(tr *zxsecConnAEADTracker) shadowsocks.Method {
	origVal := reflect.ValueOf(m.base).Elem()
	clonedPtr := reflect.New(m.elemType)
	clonedPtr.Elem().Set(origVal)
	ctorPtr := (*ssAEADConstructorFunc)(unsafe.Add(clonedPtr.UnsafePointer(), m.ctorFieldOffset))
	if m.isChaCha {
		*ctorPtr = tr.newChaCha20AEAD
	} else {
		*ctorPtr = tr.newAEAD
	}
	if out, ok := clonedPtr.Interface().(shadowsocks.Method); ok {
		return out
	}
	return m.base
}

func (m *zxsecSSMethod) DialConn(conn net.Conn, destination M.Socksaddr) (net.Conn, error) {
	if !zxsecAnyHardwareActive() {
		return m.base.DialConn(conn, destination)
	}
	tr := &zxsecConnAEADTracker{}
	cloned := m.cloneWithTracker(tr)
	ssConn, err := cloned.DialConn(conn, destination)
	if err != nil {
		tr.closeAll()
		return nil, err
	}
	return newZXSecSSFastConn(ssConn, tr), nil
}

func (m *zxsecSSMethod) DialEarlyConn(conn net.Conn, destination M.Socksaddr) net.Conn {
	if !zxsecAnyHardwareActive() {
		return m.base.DialEarlyConn(conn, destination)
	}
	tr := &zxsecConnAEADTracker{}
	cloned := m.cloneWithTracker(tr)
	ssConn := cloned.DialEarlyConn(conn, destination)
	return newZXSecSSFastConn(ssConn, tr)
}

func (m *zxsecSSMethod) DialPacketConn(conn net.Conn) singNet.NetPacketConn {
	return m.base.DialPacketConn(conn)
}
