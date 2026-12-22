//go:build linux

// SPDX-License-Identifier: MIT
package zx279133sec

// SealArenaBatch encrypts a single-goroutine QUIC UDP GSO burst (e.g. 2..64 packets)
// inside one borrowed 64 KiB WC arena slot using ZX_SEC_IOC_SUBMIT_BATCH | ZX_SEC_BATCH_F_ARENA_OPS.
func (g *hwGCM) SealArenaBatch(items []AEADBatchItem) error {
	if len(items) == 0 {
		return nil
	}
	if len(items) == 1 {
		it := &items[0]
		if len(it.Nonce) != gcmStandardNonceSz {
			return ErrInvalidArg
		}
		out := ensureBatchOutSlice(it.Dst, len(it.Plaintext)+gcmTagSize)
		if inexactOverlap(out, it.Plaintext) {
			return ErrInvalidArg
		}
		it.Dst = g.Seal(out[:0], it.Nonce, it.Plaintext, it.AAD)
		return nil
	}
	if g.closed.Load() || g.dev == nil {
		return sealBatchSoftware(g.sw, items, FallbackClosed, true)
	}

	slotOff, slotBuf, ok := g.dev.TryAcquireSlot()
	if !ok {
		return sealBatchSoftware(g.sw, items, FallbackSlotBusy, true)
	}
	defer g.dev.ReleaseSlot(slotOff)

	return executePackedArenaBatch(
		g.sessID,
		false,
		g.sw,
		slotOff,
		slotBuf,
		items,
		func(off uint32, _ []byte, count int) error {
			_, err := g.dev.SubmitArenaBatch(off, uint32(count))
			return err
		},
		true,
	)
}

// OpenArenaBatch decrypts and authenticates a burst of AEAD packets inside one
// borrowed 64 KiB WC arena slot using ZX_SEC_IOC_SUBMIT_BATCH | ZX_SEC_BATCH_F_ARENA_OPS.
func (g *hwGCM) OpenArenaBatch(items []AEADBatchItem) error {
	if len(items) == 0 {
		return nil
	}
	if len(items) == 1 {
		it := &items[0]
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
		res, err := g.Open(out[:0], it.Nonce, it.Ciphertext, it.AAD)
		if err != nil {
			return ErrAuthFailed
		}
		it.Dst = res
		return nil
	}
	if g.closed.Load() || g.dev == nil {
		return openBatchSoftware(g.sw, items, FallbackClosed, true)
	}

	slotOff, slotBuf, ok := g.dev.TryAcquireSlot()
	if !ok {
		return openBatchSoftware(g.sw, items, FallbackSlotBusy, true)
	}
	defer g.dev.ReleaseSlot(slotOff)

	return executePackedArenaBatch(
		g.sessID,
		true,
		g.sw,
		slotOff,
		slotBuf,
		items,
		func(off uint32, _ []byte, count int) error {
			_, err := g.dev.SubmitArenaBatch(off, uint32(count))
			return err
		},
		true,
	)
}
