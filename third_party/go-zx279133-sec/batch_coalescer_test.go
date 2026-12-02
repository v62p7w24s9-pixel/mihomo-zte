// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestBatchCoalescerUncontendedSingleOp(t *testing.T) {
	ResetTelemetry()
	var calls atomic.Int32
	c := newBatchCoalescer(32, func(ops []Op) (bool, error) {
		calls.Add(1)
		if len(ops) != 1 {
			t.Errorf("expected single op when uncontended, got %d", len(ops))
		}
		ops[0].Status = 0
		return true, nil
	})

	op := Op{SessID: 7, PayloadLen: 1024, Status: 99}
	if err := c.Submit(&op); err != nil {
		t.Fatalf("Submit failed: %v", err)
	}
	if op.Status != 0 {
		t.Fatalf("expected Status=0, got %d", op.Status)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 submit call, got %d", calls.Load())
	}

	snap := SnapshotTelemetry()
	if snap.Batch.Submits != 1 || snap.Batch.TotalOps != 1 || snap.Batch.CoalescedBatches != 0 {
		t.Fatalf("unexpected batch stats: %+v", snap.Batch)
	}
}

func TestBatchCoalescerConcurrentCoalescing(t *testing.T) {
	ResetTelemetry()
	gate := make(chan struct{})
	firstEntered := make(chan struct{})
	var submitCount atomic.Int32
	var maxObserved atomic.Int32

	c := newBatchCoalescer(32, func(ops []Op) (bool, error) {
		n := int32(len(ops))
		for {
			cur := maxObserved.Load()
			if n <= cur || maxObserved.CompareAndSwap(cur, n) {
				break
			}
		}
		if submitCount.Add(1) == 1 {
			close(firstEntered)
			<-gate
		}
		for i := range ops {
			// Echo SessID into Status to verify per-op result routing.
			ops[i].Status = int32(ops[i].SessID)
		}
		return true, nil
	})

	const workers = 24
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	// Start leader first so it blocks inside submitFn.
	wg.Add(1)
	go func() {
		defer wg.Done()
		op := Op{SessID: 100}
		if err := c.Submit(&op); err != nil {
			errs <- err
			return
		}
		if op.Status != 100 {
			errs <- errors.New("leader status mismatch")
		}
	}()
	<-firstEntered

	// Launch followers while leader is in flight; they must coalesce.
	for i := 1; i < workers; i++ {
		id := uint32(100 + i)
		wg.Add(1)
		go func(sessID uint32) {
			defer wg.Done()
			op := Op{SessID: sessID}
			if err := c.Submit(&op); err != nil {
				errs <- err
				return
			}
			if op.Status != int32(sessID) {
				errs <- errors.New("follower status mismatch")
			}
		}(id)
	}

	// Wait briefly until followers are queued in c.pending.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		q := len(c.pending)
		c.mu.Unlock()
		if q == workers-1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(gate)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("worker error: %v", err)
	}
	if submitCount.Load() != 2 {
		t.Fatalf("expected 2 total submits (1 leader + 1 coalesced batch), got %d", submitCount.Load())
	}
	if maxObserved.Load() != workers-1 {
		t.Fatalf("expected coalesced batch of %d ops, got %d", workers-1, maxObserved.Load())
	}

	snap := SnapshotTelemetry()
	if snap.Batch.Submits != 2 || snap.Batch.TotalOps != workers ||
		snap.Batch.CoalescedBatches != 1 || snap.Batch.CoalescedOps != workers-1 ||
		snap.Batch.MaxBatchSize != workers-1 {
		t.Fatalf("unexpected batch telemetry: %+v", snap.Batch)
	}
}

func TestBatchCoalescerErrorPropagation(t *testing.T) {
	ResetTelemetry()
	wantErr := errors.New("mock ioctl failure")
	c := newBatchCoalescer(8, func(ops []Op) (bool, error) {
		return false, wantErr
	})
	op := Op{SessID: 1}
	if err := c.Submit(&op); !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got %v", wantErr, err)
	}
}
