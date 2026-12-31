package hub

import (
	"crypto/cipher"
	"fmt"
	"hash"
	"sync"
	"sync/atomic"

	logrus "github.com/sirupsen/logrus"

	"zte/zx279133sec"
)

type zxsecBackend interface {
	Info() zx279133sec.Info
	NewAESGCM(alg uint32, key []byte) (aead cipher.AEAD, isHW bool, err error)
	NewAESCCM(key []byte, tagSize int) (aead cipher.AEAD, isHW bool, err error)
	NewAESCTR(alg uint32, key, iv []byte) (stream cipher.Stream, isHW bool, err error)
	NewAESCBC(alg uint32, key, iv []byte, decrypt bool) (mode zx279133sec.CBCMode, isHW bool, err error)
	NewHMACSHA256(key []byte) (h hash.Hash, isHW bool, err error)
}

var (
	zxsecMu       sync.RWMutex
	zxsecActiveBE zxsecBackend
	zxsecDisabled atomic.Bool
)

func zxsecSetBackend(b zxsecBackend) {
	zxsecMu.Lock()
	zxsecActiveBE = b
	zxsecMu.Unlock()
}

func zxsecAnyHardwareActive() bool {
	if (zx279133sec.DisabledByEnv() || zxsecDisabled.Load()) && !zx279133sec.FPGAOffloadEnabled() {
		return false
	}
	return zxsecGetBackend() != nil || zx279133sec.FPGAAvailable()
}

func zxsecGetBackend() zxsecBackend {
	zxsecMu.RLock()
	b := zxsecActiveBE
	zxsecMu.RUnlock()
	return b
}

func clearZXSecHooks() {
	zx279133sec.UpgradeTLSConnHook = nil
	zx279133sec.UpgradeTLSConnKTLSHook = nil
	zx279133sec.ReleaseTLSSessionHook = nil
	zx279133sec.WrapSSMethodHook = nil
	zx279133sec.NewAESGCMHook = nil
	zx279133sec.NewChaCha20Poly1305Hook = nil
	zx279133sec.NewAESCCMHook = nil
	zx279133sec.NewAESCTRHook = nil
	zx279133sec.NewAESCBCHook = nil
	zx279133sec.NewHMACSHA256Hook = nil
	zx279133sec.HardwareAESPreferredHook = nil
	zx279133sec.PreferredTLS12CipherSuitesHook = nil
}

func initZXSecWithOpener(openFn func() (zxsecBackend, error)) {
	// Apply adaptive embedded GOMEMLIMIT/GCPercent fallback even when run directly via CLI.
	ApplyRuntimeMemoryTuning(false, false)

	// Telemetry snapshot/reset & NPU direct offload hooks remain registered even when SEC crypto is disabled.
	zx279133sec.TelemetrySnapshotHook = buildZXSecFullTelemetry
	zx279133sec.ResetTelemetryHook = resetZXSecCounters
	zx279133sec.RecordDirectFlowHook = recordZXSecDirectFlow

	if zx279133sec.DisabledByEnv() && !zx279133sec.FPGAOffloadEnabled() {
		zxsecDisabled.Store(true)
		zxsecSetBackend(nil)
		zx279133sec.OnApplyConfigHook = nil
		clearZXSecHooks()
		setZXSecTLS13AESPreferred(false)
		logrus.Infof("[ZXSEC] disabled by %s=1, running 100%% pure software crypto", zx279133sec.EnvNoHWSEC)
		return
	}

	zxsecDisabled.Store(false)
	zx279133sec.OnApplyConfigHook = onZXSecApplyConfig

	if openFn == nil {
		zxsecSetBackend(nil)
		clearZXSecHooks()
		setZXSecTLS13AESPreferred(false)
		return
	}

	var backend zxsecBackend
	var err error
	if !zx279133sec.DisabledByEnv() {
		backend, err = openFn()
		if err != nil {
			backend = nil
		}
	}
	fpgaOK := zx279133sec.FPGAAvailable()
	if backend == nil && !fpgaOK {
		zxsecSetBackend(nil)
		clearZXSecHooks()
		setZXSecTLS13AESPreferred(false)
		logrus.Debugf("[ZXSEC] %s & fpga0 unavailable (%v), falling back to software crypto", zx279133sec.DevPath, err)
		return
	}

	zxsecSetBackend(backend)
	zx279133sec.UpgradeTLSConnHook = upgradeZXSecTLSConn
	zx279133sec.UpgradeTLSConnKTLSHook = upgradeZXSecTLSConnWithKTLS
	zx279133sec.ReleaseTLSSessionHook = releaseZXSecTLSSession
	zx279133sec.WrapSSMethodHook = wrapZXSecSSMethod
	zx279133sec.NewAESGCMHook = newTrackedZXSecAESGCM
	zx279133sec.NewChaCha20Poly1305Hook = newTrackedZXSecChaCha20
	zx279133sec.NewAESCCMHook = newTrackedZXSecAESCCM
	zx279133sec.NewAESCTRHook = newTrackedZXSecAESCTR
	zx279133sec.NewAESCBCHook = newTrackedZXSecAESCBC
	zx279133sec.NewHMACSHA256Hook = newTrackedZXSecHMACSHA256
	zx279133sec.HardwareAESPreferredHook = zxsecHardwareAESPreferred
	zx279133sec.PreferredTLS12CipherSuitesHook = PreferredTLS12CipherSuites

	if backend == nil {
		setZXSecTLS13AESPreferred(true)
		fpgaSnap := zx279133sec.SnapshotFPGATelemetry()
		logrus.Infof("[ZXSEC] Artix-7 FPGA Mode B active (SEC offline): iface=%s policy=%s magic=%s max_slots=%d",
			fpgaSnap.Iface, fpgaSnap.Policy, fpgaSnap.MagicVerHex, fpgaSnap.MaxSlots)
		return
	}
	info := backend.Info()
	preferAES := (info.AlgMask & ((uint64(1) << zx279133sec.AlgAES128GCM) | (uint64(1) << zx279133sec.AlgAES256GCM))) != 0
	setZXSecTLS13AESPreferred(preferAES)

	queueDesc := fmt.Sprintf("PD%d (dedicated)", info.QueueID)
	if info.QueueID == 0 {
		queueDesc = "PD0 (1Q-Mux)"
	}
	var slots uint32
	if info.SlotSize > 0 {
		slots = info.ArenaSize / info.SlotSize
	}
	minHW := zx279133sec.RecommendedMinHWBytes(info.QueueID, 0)
	logrus.Infof(
		"[ZXSEC] hardware SEC enabled: dev=%s abi=v%d queue=%s arena=%dKiB (%dx%dKiB) max_sessions=%d min_hw_bytes=%d alg_mask=0x%x algs=%d aes_pref=%v",
		zx279133sec.DevPath,
		info.ABIVersion,
		queueDesc,
		info.ArenaSize/1024,
		slots,
		info.SlotSize/1024,
		info.MaxSessions,
		minHW,
		info.AlgMask,
		len(zx279133sec.SupportedAlgNames(info.AlgMask)),
		preferAES,
	)
}

func onZXSecApplyConfig(tunEnabled bool, tunDevice string) {
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		return
	}
	st := currentZXSecStats()
	tlsSt := currentZXSecTLSStats()
	if tunEnabled && isValidLinuxIfName(tunDevice) {
		_ = syncNPUTunDevice("dev=" + tunDevice)
	}
	logrus.Debugf(
		"[ZXSEC] config applied: tun_enabled=%v tun_dev=%q active_hw_sessions=%d allocated=%d released=%d enospc=%d tls_ok=%d(gcm=%d,cbc=%d) key_updates=%d vision_rel=%d/%d",
		tunEnabled,
		tunDevice,
		st.ActiveSessions,
		st.TotalAllocated,
		st.TotalReleased,
		st.ENOSPCFallbacks,
		tlsSt.UpgradeOKGCM+tlsSt.UpgradeOKCBC,
		tlsSt.UpgradeOKGCM,
		tlsSt.UpgradeOKCBC,
		tlsSt.KeyUpdateReupgrades,
		tlsSt.VisionDirectTXReleases,
		tlsSt.VisionDirectRXReleases,
	)
}

func isValidLinuxIfName(name string) bool {
	if len(name) == 0 || len(name) >= 16 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.':
		default:
			return false
		}
	}
	return true
}
