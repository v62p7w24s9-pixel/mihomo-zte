// SPDX-License-Identifier: MIT
package hub

import (
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"

	logrus "github.com/sirupsen/logrus"
)

const (
	EnvMihomoNoAutoMemLimit = "MIHOMO_NO_AUTO_MEMLIMIT"
	EnvPrismNoAutoMemLimit  = "PRISM_NO_AUTO_MEMLIMIT"

	memClass128ThresholdKiB = 192 * 1024
	memClass256ThresholdKiB = 384 * 1024
	memClass512ThresholdKiB = 768 * 1024
	memClass1GThresholdKiB  = 1536 * 1024

	memLimit128Bytes = 24 * 1024 * 1024
	memLimit256Bytes = 36 * 1024 * 1024
	memLimit512Bytes = 56 * 1024 * 1024
	memLimit1GBytes  = 96 * 1024 * 1024
)

type zxsecMemoryTelemetry struct {
	MemTotalKiB   uint64 `json:"mem_total_kib"`
	AutoTuned     bool   `json:"auto_tuned"`
	GCPercent     int    `json:"gc_percent"`
	GOMemLimitMiB int64  `json:"gomemlimit_mib"`
	HeapInuseKiB  uint64 `json:"heap_inuse_kib"`
	HeapSysKiB    uint64 `json:"heap_sys_kib"`
}

type AutoMemDecision struct {
	SetGC         bool
	GCPercent     int
	SetMemLimit   bool
	MemLimitBytes int64
}

var (
	memTuneMu        sync.Mutex
	memTuneApplied   bool
	memTuneTotalKiB  uint64
	memTuneAutoTuned bool
	memTuneGCPercent int
	memTuneLimitByte int64
)

func parseProcMemTotalKiB(meminfo string) uint64 {
	for _, line := range strings.Split(meminfo, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			if v, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
				return v
			}
		}
		break
	}
	return 0
}

func isDisableFlag(v string) bool {
	s := strings.TrimSpace(v)
	return s == "1" || strings.EqualFold(s, "true") || strings.EqualFold(s, "yes")
}

// ComputeAutoMemTune calculates adaptive Go GCPercent and GOMEMLIMIT defaults for
// embedded routers (128M / 256M / 512M / 1G RAM classes) while honoring explicit
// GOGC / GOMEMLIMIT / MIHOMO_NO_AUTO_MEMLIMIT / PRISM_NO_AUTO_MEMLIMIT overrides.
func ComputeAutoMemTune(
	memTotalKiB uint64,
	hasConfigGC bool,
	hasConfigMemLimit bool,
	envGOGC string,
	envGOMEMLIMIT string,
	envDisable string,
) AutoMemDecision {
	var d AutoMemDecision
	if isDisableFlag(envDisable) {
		return d
	}
	if memTotalKiB == 0 || memTotalKiB > memClass1GThresholdKiB {
		return d
	}

	var targetGC int
	var targetLimit int64
	switch {
	case memTotalKiB <= memClass128ThresholdKiB:
		targetGC = 40
		targetLimit = memLimit128Bytes
	case memTotalKiB <= memClass256ThresholdKiB:
		targetGC = 50
		targetLimit = memLimit256Bytes
	case memTotalKiB <= memClass512ThresholdKiB:
		targetGC = 50
		targetLimit = memLimit512Bytes
	default:
		targetGC = 65
		targetLimit = memLimit1GBytes
	}

	if !hasConfigGC && strings.TrimSpace(envGOGC) == "" {
		d.SetGC = true
		d.GCPercent = targetGC
	}
	if !hasConfigMemLimit && strings.TrimSpace(envGOMEMLIMIT) == "" {
		d.SetMemLimit = true
		d.MemLimitBytes = targetLimit
	}
	return d
}

// ApplyRuntimeMemoryTuning applies adaptive GCPercent and GOMEMLIMIT defaults on
// embedded Linux devices even when mihomo is invoked standalone via CLI without prism-ctl.
func ApplyRuntimeMemoryTuning(hasConfigGC bool, hasConfigMemLimit bool) {
	totalKiB := readSystemMemTotalKiB()
	envDis := os.Getenv(EnvMihomoNoAutoMemLimit)
	if envDis == "" {
		envDis = os.Getenv(EnvPrismNoAutoMemLimit)
	}
	decision := ComputeAutoMemTune(
		totalKiB,
		hasConfigGC,
		hasConfigMemLimit,
		os.Getenv("GOGC"),
		os.Getenv("GOMEMLIMIT"),
		envDis,
	)

	memTuneMu.Lock()
	defer memTuneMu.Unlock()

	memTuneTotalKiB = totalKiB
	if decision.SetGC {
		debug.SetGCPercent(decision.GCPercent)
		memTuneGCPercent = decision.GCPercent
		memTuneAutoTuned = true
	}
	if decision.SetMemLimit {
		debug.SetMemoryLimit(decision.MemLimitBytes)
		memTuneLimitByte = decision.MemLimitBytes
		memTuneAutoTuned = true
	}
	if (decision.SetGC || decision.SetMemLimit) && !memTuneApplied {
		memTuneApplied = true
		logrus.Infof(
			"[ZXSEC] adaptive low-memory runtime tuned: mem_total=%dMiB gogc=%d gomemlimit=%dMiB",
			totalKiB/1024,
			memTuneGCPercent,
			memTuneLimitByte/(1024*1024),
		)
	}
}

func currentZXSecMemoryStats() zxsecMemoryTelemetry {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	curGC := debug.SetGCPercent(100)
	debug.SetGCPercent(curGC)

	curLimit := debug.SetMemoryLimit(-1)
	var limitMiB int64
	if curLimit > 0 && curLimit < math.MaxInt64 {
		limitMiB = curLimit / (1024 * 1024)
	}

	memTuneMu.Lock()
	totalKiB := memTuneTotalKiB
	autoTuned := memTuneAutoTuned
	memTuneMu.Unlock()
	if totalKiB == 0 {
		totalKiB = readSystemMemTotalKiB()
	}

	return zxsecMemoryTelemetry{
		MemTotalKiB:   totalKiB,
		AutoTuned:     autoTuned,
		GCPercent:     curGC,
		GOMemLimitMiB: limitMiB,
		HeapInuseKiB:  ms.HeapInuse / 1024,
		HeapSysKiB:    ms.HeapSys / 1024,
	}
}
