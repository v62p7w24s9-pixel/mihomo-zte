// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"crypto/cipher"
	"unsafe"
)

// AEADBatchItem describes one packet inside a single-goroutine QUIC GSO or
// multi-frame AEAD burst.
//
// For SealArenaBatch:
//   - Nonce (12B), AAD (<= 128B), and Plaintext are inputs.
//   - Dst receives Plaintext+16B GCM tag (reusing cap(Dst) when >= len(Plaintext)+16,
//     otherwise allocating a new slice and assigning it back to items[i].Dst).
//
// For OpenArenaBatch:
//   - Nonce (12B), AAD (<= 128B), and Ciphertext (>= 16B) are inputs.
//   - Dst receives decrypted Plaintext (reusing cap(Dst) when >= len(Ciphertext)-16).
type AEADBatchItem struct {
	Nonce      []byte
	AAD        []byte
	Plaintext  []byte
	Ciphertext []byte
	Dst        []byte
}

// ArenaBatchAEAD is implemented by hardware-backed AES-GCM AEADs capable of
// packing up to 64 packets plus their Op descriptors into a single 64 KiB WC
// arena slot and submitting them in one ZX_SEC_IOC_SUBMIT_BATCH (ARENA_OPS) ioctl.
type ArenaBatchAEAD interface {
	cipher.AEAD
	SealArenaBatch(items []AEADBatchItem) error
	OpenArenaBatch(items []AEADBatchItem) error
}

// SealArenaBatch encrypts a batch of packets in a single hardware ArenaBatch ioctl
// when aead implements ArenaBatchAEAD, transparently falling back to cipher.AEAD.Seal.
func SealArenaBatch(aead cipher.AEAD, items []AEADBatchItem) error {
	if aead == nil {
		return ErrInvalidArg
	}
	if len(items) == 0 {
		return nil
	}
	if b, ok := aead.(ArenaBatchAEAD); ok {
		return b.SealArenaBatch(items)
	}
	return sealBatchSoftware(aead, items, FallbackNone, false)
}

// OpenArenaBatch decrypts and authenticates a batch of packets in a single hardware
// ArenaBatch ioctl when aead implements ArenaBatchAEAD, transparently falling back to
// cipher.AEAD.Open.
func OpenArenaBatch(aead cipher.AEAD, items []AEADBatchItem) error {
	if aead == nil {
		return ErrInvalidArg
	}
	if len(items) == 0 {
		return nil
	}
	if b, ok := aead.(ArenaBatchAEAD); ok {
		return b.OpenArenaBatch(items)
	}
	return openBatchSoftware(aead, items, FallbackNone, false)
}

func ensureBatchOutSlice(dst []byte, outLen int) []byte {
	if cap(dst) >= outLen {
		return dst[:outLen]
	}
	return make([]byte, outLen)
}

func align16(v uint32) uint32 {
	return (v + 15) &^ 15
}

func sealBatchSoftware(sw cipher.AEAD, items []AEADBatchItem, reason FallbackReason, recordTelemetry bool) error {
	for i := range items {
		it := &items[i]
		if len(it.Nonce) != gcmStandardNonceSz {
			return ErrInvalidArg
		}
		outLen := len(it.Plaintext) + gcmTagSize
		out := ensureBatchOutSlice(it.Dst, outLen)
		if inexactOverlap(out, it.Plaintext) {
			return ErrInvalidArg
		}
		it.Dst = sw.Seal(out[:0], it.Nonce, it.Plaintext, it.AAD)
		if recordTelemetry {
			sdkStats.aesGCM.tx.recordSW(len(it.Plaintext), reason)
		}
	}
	return nil
}

func openBatchSoftware(sw cipher.AEAD, items []AEADBatchItem, reason FallbackReason, recordTelemetry bool) error {
	for i := range items {
		it := &items[i]
		if len(it.Nonce) != gcmStandardNonceSz {
			return ErrInvalidArg
		}
		if len(it.Ciphertext) < gcmTagSize {
			return ErrAuthFailed
		}
		pLen := len(it.Ciphertext) - gcmTagSize
		out := ensureBatchOutSlice(it.Dst, pLen)
		if pLen > 0 && inexactOverlap(out, it.Ciphertext) {
			return ErrInvalidArg
		}
		res, err := sw.Open(out[:0], it.Nonce, it.Ciphertext, it.AAD)
		if err != nil {
			return ErrAuthFailed
		}
		it.Dst = res
		if recordTelemetry {
			sdkStats.aesGCM.rx.recordSW(pLen, reason)
		}
	}
	return nil
}

// arenaBatchSubmitFn executes count packed Op descriptors stored at slotBuf[0 : count*64]
// (arena offset slotOff) via ZX_SEC_IOC_SUBMIT_BATCH | ZX_SEC_BATCH_F_ARENA_OPS.
type arenaBatchSubmitFn func(slotOff uint32, slotBuf []byte, count int) error

// executePackedArenaBatch packs 1..64 packets and their 64-byte Op descriptors into a
// single borrowed 64 KiB WC arena slot (reusing the same slot across chunks if total
// bytes exceed 61 KiB so even 8-slot 512 KiB low-memory routers never starve).
// Zero-payload (GMAC-only) or oversize items are handled inline via sw while keeping
// strict item ordering.
func executePackedArenaBatch(
	sessID uint32,
	isDecrypt bool,
	sw cipher.AEAD,
	slotOff uint32,
	slotBuf []byte,
	items []AEADBatchItem,
	submit arenaBatchSubmitFn,
	recordTelemetry bool,
) error {
	slotSize := uint32(len(slotBuf))
	const opSize = uint32(unsafe.Sizeof(Op{})) // 64 bytes
	maxDescRegion := align16(uint32(MaxBatch) * opSize)
	if slotSize <= maxDescRegion+256 || (slotOff&7) != 0 {
		if isDecrypt {
			return openBatchSoftware(sw, items, FallbackOversize, recordTelemetry)
		}
		return sealBatchSoftware(sw, items, FallbackOversize, recordTelemetry)
	}

	// Pre-validate all items before touching output buffers.
	for i := range items {
		it := &items[i]
		if len(it.Nonce) != gcmStandardNonceSz {
			return ErrInvalidArg
		}
		if isDecrypt {
			if len(it.Ciphertext) < gcmTagSize {
				return ErrAuthFailed
			}
			pLen := len(it.Ciphertext) - gcmTagSize
			if cap(it.Dst) >= pLen && pLen > 0 && inexactOverlap(it.Dst[:pLen], it.Ciphertext) {
				return ErrInvalidArg
			}
		} else {
			outLen := len(it.Plaintext) + gcmTagSize
			if cap(it.Dst) >= outLen && inexactOverlap(it.Dst[:outLen], it.Plaintext) {
				return ErrInvalidArg
			}
		}
	}

	ops := unsafe.Slice((*Op)(unsafe.Pointer(&slotBuf[0])), MaxBatch)
	var batchIdx [MaxBatch]int
	var dataRelOff [MaxBatch]uint32

	idx := 0
	for idx < len(items) {
		cursor := maxDescRegion
		packed := 0

		for idx < len(items) && packed < MaxBatch {
			it := &items[idx]
			aLen := len(it.AAD)
			var pLen, ioSpan int
			if isDecrypt {
				ioSpan = len(it.Ciphertext)
				pLen = ioSpan - gcmTagSize
			} else {
				pLen = len(it.Plaintext)
				ioSpan = pLen + gcmTagSize
			}

			// Handle empty payload (0B GMAC) or oversize items (> MaxDataLen / > remaining single-slot capacity) in software.
			aadPadded := align16(uint32(aLen))
			dataPadded := align16(uint32(ioSpan))
			need := aadPadded + dataPadded
			canFitSingleSlot := pLen > 0 &&
				aLen <= maxInlineAAD &&
				pLen <= MaxDataLen &&
				aLen+ioSpan <= MaxDataLen &&
				maxDescRegion+need <= slotSize

			if !canFitSingleSlot {
				// Flush any already-packed hardware ops first to preserve strict failure ordering.
				if packed > 0 {
					break
				}
				reason := FallbackOversize
				if pLen == 0 {
					reason = FallbackShortPayload
				}
				if isDecrypt {
					if err := openBatchSoftware(sw, items[idx:idx+1], reason, recordTelemetry); err != nil {
						return err
					}
				} else {
					if err := sealBatchSoftware(sw, items[idx:idx+1], reason, recordTelemetry); err != nil {
						return err
					}
				}
				idx++
				continue
			}

			if cursor+need > slotSize {
				break
			}

			aadRel := cursor
			if aLen > 0 {
				copy(slotBuf[aadRel:aadRel+uint32(aLen)], it.AAD)
			}
			datRel := aadRel + aadPadded
			if isDecrypt {
				copy(slotBuf[datRel:datRel+uint32(ioSpan)], it.Ciphertext)
			} else {
				copy(slotBuf[datRel:datRel+uint32(pLen)], it.Plaintext)
			}

			op := &ops[packed]
			*op = Op{
				SessID:     sessID,
				TagLen:     gcmTagSize,
				AADLen:     uint16(aLen),
				AADOff:     slotOff + aadRel,
				DataOff:    slotOff + datRel,
				PayloadLen: uint32(pLen),
			}
			if isDecrypt {
				op.Dir = DirDecrypt
			} else {
				op.Dir = DirEncrypt
			}
			copy(op.IV[:12], it.Nonce)

			batchIdx[packed] = idx
			dataRelOff[packed] = datRel
			cursor = datRel + dataPadded
			packed++
			idx++
		}

		if packed == 0 {
			continue
		}

		err := submit(slotOff, slotBuf, packed)
		if err != nil {
			// Transient hardware ring busy / ioctl error: complete this chunk transparently in software.
			first := batchIdx[0]
			last := batchIdx[packed-1] + 1
			if isDecrypt {
				if swErr := openBatchSoftware(sw, items[first:last], FallbackIOCTLErr, recordTelemetry); swErr != nil {
					return swErr
				}
			} else {
				if swErr := sealBatchSoftware(sw, items[first:last], FallbackIOCTLErr, recordTelemetry); swErr != nil {
					return swErr
				}
			}
			continue
		}

		if recordTelemetry {
			sdkStats.batch.recordSubmit(packed)
		}

		for k := 0; k < packed; k++ {
			itemIdx := batchIdx[k]
			it := &items[itemIdx]
			st := ops[k].Status
			datRel := dataRelOff[k]
			if isDecrypt {
				pLen := len(it.Ciphertext) - gcmTagSize
				if recordTelemetry {
					sdkStats.aesGCM.rx.recordHW(pLen)
				}
				if st != 0 {
					return ErrAuthFailed
				}
				out := ensureBatchOutSlice(it.Dst, pLen)
				copy(out, slotBuf[datRel:datRel+uint32(pLen)])
				it.Dst = out
			} else {
				pLen := len(it.Plaintext)
				outLen := pLen + gcmTagSize
				if st != 0 {
					if swErr := sealBatchSoftware(sw, items[itemIdx:itemIdx+1], FallbackIOCTLErr, recordTelemetry); swErr != nil {
						return swErr
					}
					continue
				}
				out := ensureBatchOutSlice(it.Dst, outLen)
				copy(out, slotBuf[datRel:datRel+uint32(outLen)])
				it.Dst = out
				if recordTelemetry {
					sdkStats.aesGCM.tx.recordHW(pLen)
				}
			}
		}
	}
	return nil
}
