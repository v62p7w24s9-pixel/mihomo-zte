// SPDX-License-Identifier: MIT
package zx279133sec

import "sync/atomic"

// FallbackReason categorizes why a hardware-capable cipher fell back to software.
type FallbackReason uint8

const (
	FallbackNone FallbackReason = iota
	FallbackShortPayload
	FallbackOversize
	FallbackSlotBusy
	FallbackClosed
	FallbackIOCTLErr
)

// LenBuckets records per-direction payload length distribution.
type LenBuckets struct {
	LT512    uint64 `json:"lt_512"`
	B512To4K uint64 `json:"512_to_4k"`
	B4KTo16K uint64 `json:"4k_to_16k"`
	GE16K    uint64 `json:"ge_16k"`
}

// DirStats holds hardware/software execution telemetry for one direction (TX or RX).
type DirStats struct {
	HWOps              uint64     `json:"hw_ops"`
	HWBytes            uint64     `json:"hw_bytes"`
	SWOps              uint64     `json:"sw_ops"`
	SWBytes            uint64     `json:"sw_bytes"`
	SWFallbackShort    uint64     `json:"sw_fallback_short"`
	SWFallbackOversize uint64     `json:"sw_fallback_oversize"`
	SWFallbackSlotBusy uint64     `json:"sw_fallback_slot_busy"`
	SWFallbackClosed   uint64     `json:"sw_fallback_closed"`
	SWFallbackIOCTLErr uint64     `json:"sw_fallback_ioctl_err"`
	Buckets            LenBuckets `json:"payload_len_buckets"`
}

// AlgStats holds bidirectional (TX=encrypt/seal/mac, RX=decrypt/open) telemetry.
type AlgStats struct {
	TX DirStats `json:"tx"`
	RX DirStats `json:"rx"`
}

// BatchStats records cross-goroutine SEC micro-batching telemetry.
type BatchStats struct {
	Submits          uint64 `json:"submits"`
	TotalOps         uint64 `json:"total_ops"`
	CoalescedBatches uint64 `json:"coalesced_batches"`
	CoalescedOps     uint64 `json:"coalesced_ops"`
	MaxBatchSize     uint64 `json:"max_batch_size"`
}

// TelemetrySnapshot is a JSON-serializable snapshot of all SDK data-plane counters.
type TelemetrySnapshot struct {
	AESGCM AlgStats   `json:"aes_gcm"`
	AESCCM AlgStats   `json:"aes_ccm"`
	AESCTR AlgStats   `json:"aes_ctr"`
	AESCBC AlgStats   `json:"aes_cbc"`
	AESECB AlgStats   `json:"aes_ecb"`
	SM4    AlgStats   `json:"sm4"`
	HMAC   AlgStats   `json:"hmac"`
	Batch  BatchStats `json:"batch"`
}

type atomicDirStats struct {
	hwOps              atomic.Uint64
	hwBytes            atomic.Uint64
	swOps              atomic.Uint64
	swBytes            atomic.Uint64
	swFallbackShort    atomic.Uint64
	swFallbackOversize atomic.Uint64
	swFallbackSlotBusy atomic.Uint64
	swFallbackClosed   atomic.Uint64
	swFallbackIOCTLErr atomic.Uint64
	bLT512             atomic.Uint64
	b512To4K           atomic.Uint64
	b4KTo16K           atomic.Uint64
	bGE16K             atomic.Uint64
}

func (s *atomicDirStats) recordBucket(n int) {
	switch {
	case n < 512:
		s.bLT512.Add(1)
	case n < 4096:
		s.b512To4K.Add(1)
	case n < 16384:
		s.b4KTo16K.Add(1)
	default:
		s.bGE16K.Add(1)
	}
}

func (s *atomicDirStats) recordHW(n int) {
	s.hwOps.Add(1)
	if n > 0 {
		s.hwBytes.Add(uint64(n))
	}
	s.recordBucket(n)
}

func (s *atomicDirStats) recordSW(n int, reason FallbackReason) {
	s.swOps.Add(1)
	if n > 0 {
		s.swBytes.Add(uint64(n))
	}
	switch reason {
	case FallbackShortPayload:
		s.swFallbackShort.Add(1)
	case FallbackOversize:
		s.swFallbackOversize.Add(1)
	case FallbackSlotBusy:
		s.swFallbackSlotBusy.Add(1)
	case FallbackClosed:
		s.swFallbackClosed.Add(1)
	case FallbackIOCTLErr:
		s.swFallbackIOCTLErr.Add(1)
	}
	s.recordBucket(n)
}

func (s *atomicDirStats) snapshot() DirStats {
	return DirStats{
		HWOps:              s.hwOps.Load(),
		HWBytes:            s.hwBytes.Load(),
		SWOps:              s.swOps.Load(),
		SWBytes:            s.swBytes.Load(),
		SWFallbackShort:    s.swFallbackShort.Load(),
		SWFallbackOversize: s.swFallbackOversize.Load(),
		SWFallbackSlotBusy: s.swFallbackSlotBusy.Load(),
		SWFallbackClosed:   s.swFallbackClosed.Load(),
		SWFallbackIOCTLErr: s.swFallbackIOCTLErr.Load(),
		Buckets: LenBuckets{
			LT512:    s.bLT512.Load(),
			B512To4K: s.b512To4K.Load(),
			B4KTo16K: s.b4KTo16K.Load(),
			GE16K:    s.bGE16K.Load(),
		},
	}
}

func (s *atomicDirStats) reset() {
	s.hwOps.Store(0)
	s.hwBytes.Store(0)
	s.swOps.Store(0)
	s.swBytes.Store(0)
	s.swFallbackShort.Store(0)
	s.swFallbackOversize.Store(0)
	s.swFallbackSlotBusy.Store(0)
	s.swFallbackClosed.Store(0)
	s.swFallbackIOCTLErr.Store(0)
	s.bLT512.Store(0)
	s.b512To4K.Store(0)
	s.b4KTo16K.Store(0)
	s.bGE16K.Store(0)
}

type atomicAlgStats struct {
	tx atomicDirStats
	rx atomicDirStats
}

func (a *atomicAlgStats) dir(isDecrypt bool) *atomicDirStats {
	if isDecrypt {
		return &a.rx
	}
	return &a.tx
}

func (a *atomicAlgStats) snapshot() AlgStats {
	return AlgStats{
		TX: a.tx.snapshot(),
		RX: a.rx.snapshot(),
	}
}

func (a *atomicAlgStats) reset() {
	a.tx.reset()
	a.rx.reset()
}

type atomicBatchStats struct {
	submits          atomic.Uint64
	totalOps         atomic.Uint64
	coalescedBatches atomic.Uint64
	coalescedOps     atomic.Uint64
	maxBatchSize     atomic.Uint64
}

func (b *atomicBatchStats) recordSubmit(n int) {
	if n <= 0 {
		return
	}
	un := uint64(n)
	b.submits.Add(1)
	b.totalOps.Add(un)
	if n > 1 {
		b.coalescedBatches.Add(1)
		b.coalescedOps.Add(un)
	}
	for {
		cur := b.maxBatchSize.Load()
		if un <= cur || b.maxBatchSize.CompareAndSwap(cur, un) {
			break
		}
	}
}

func (b *atomicBatchStats) snapshot() BatchStats {
	return BatchStats{
		Submits:          b.submits.Load(),
		TotalOps:         b.totalOps.Load(),
		CoalescedBatches: b.coalescedBatches.Load(),
		CoalescedOps:     b.coalescedOps.Load(),
		MaxBatchSize:     b.maxBatchSize.Load(),
	}
}

func (b *atomicBatchStats) reset() {
	b.submits.Store(0)
	b.totalOps.Store(0)
	b.coalescedBatches.Store(0)
	b.coalescedOps.Store(0)
	b.maxBatchSize.Store(0)
}

var sdkStats struct {
	aesGCM atomicAlgStats
	aesCCM atomicAlgStats
	aesCTR atomicAlgStats
	aesCBC atomicAlgStats
	aesECB atomicAlgStats
	sm4    atomicAlgStats
	hmac   atomicAlgStats
	batch  atomicBatchStats
}

// SnapshotTelemetry returns a point-in-time snapshot of all SDK data-plane counters.
func SnapshotTelemetry() TelemetrySnapshot {
	return TelemetrySnapshot{
		AESGCM: sdkStats.aesGCM.snapshot(),
		AESCCM: sdkStats.aesCCM.snapshot(),
		AESCTR: sdkStats.aesCTR.snapshot(),
		AESCBC: sdkStats.aesCBC.snapshot(),
		AESECB: sdkStats.aesECB.snapshot(),
		SM4:    sdkStats.sm4.snapshot(),
		HMAC:   sdkStats.hmac.snapshot(),
		Batch:  sdkStats.batch.snapshot(),
	}
}

// ResetTelemetry zeroes all SDK data-plane counters.
func ResetTelemetry() {
	sdkStats.aesGCM.reset()
	sdkStats.aesCCM.reset()
	sdkStats.aesCTR.reset()
	sdkStats.aesCBC.reset()
	sdkStats.aesECB.reset()
	sdkStats.sm4.reset()
	sdkStats.hmac.reset()
	sdkStats.batch.reset()
	resetFPGATelemetryCounters()
}

// RecordOpHW records a hardware-executed operation for external/mock test backends.
func RecordOpHW(alg uint32, isDecrypt bool, payloadBytes int) {
	algStatsBucket(alg).dir(isDecrypt).recordHW(payloadBytes)
}

// RecordOpSWFallback records a software fallback operation for external/mock test backends.
func RecordOpSWFallback(alg uint32, isDecrypt bool, payloadBytes int, reason FallbackReason) {
	algStatsBucket(alg).dir(isDecrypt).recordSW(payloadBytes, reason)
}

func algStatsBucket(alg uint32) *atomicAlgStats {
	switch alg {
	case AlgAES128GCM, AlgAES192GCM, AlgAES256GCM:
		return &sdkStats.aesGCM
	case AlgAES128CCM:
		return &sdkStats.aesCCM
	case AlgAES128CTR, AlgAES192CTR, AlgAES256CTR:
		return &sdkStats.aesCTR
	case AlgAES128CBC, AlgAES192CBC, AlgAES256CBC:
		return &sdkStats.aesCBC
	case AlgAES128ECB, AlgAES192ECB, AlgAES256ECB:
		return &sdkStats.aesECB
	case AlgSM4128CBC, AlgSM4128CTR, AlgSM4128ECB:
		return &sdkStats.sm4
	case AlgHMACSHA256, AlgHMACSM3:
		return &sdkStats.hmac
	default:
		return &sdkStats.aesGCM
	}
}
