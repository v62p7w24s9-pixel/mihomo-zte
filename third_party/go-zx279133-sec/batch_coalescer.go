// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"os"
	"strings"
	"sync"
)

// EnvNoHWSECBatch disables cross-goroutine SEC micro-batching when set to "1"
// or "true", forcing direct per-operation SubmitOne ioctls for A/B testing.
const EnvNoHWSECBatch = "MIHOMO_NO_HW_SEC_BATCH"

// BatchDisabledByEnv reports whether SEC micro-batching is disabled by env.
func BatchDisabledByEnv() bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(EnvNoHWSECBatch)))
	return v == "1" || v == "true" || v == "yes"
}

type batchReq struct {
	op           Op
	done         chan struct{}
	err          error
	becomeLeader bool
}

var batchReqPool = sync.Pool{
	New: func() any {
		return &batchReq{
			done: make(chan struct{}, 1),
		}
	},
}

// batchCoalescer implements a zero-delay Leader/Follower micro-batcher over a
// single hardware SEC queue (e.g. ZX279133 PD0 1Q-Mux).
//
// When no ioctl is in flight, the arriving goroutine executes immediately as
// the Leader with zero timer/sleep latency. Any concurrent goroutines arriving
// while the Leader is inside the kernel ioctl automatically queue into pending
// and are submitted together in a single SubmitBatch ioctl by the promoted next
// Leader, reducing user/kernel context-switch overhead under load.
type batchCoalescer struct {
	mu       sync.Mutex
	inflight bool
	pending  []*batchReq
	maxBatch int
	submitFn func(ops []Op) (bool, error)
}

func newBatchCoalescer(maxBatch int, submitFn func(ops []Op) (bool, error)) *batchCoalescer {
	if maxBatch <= 0 || maxBatch > MaxBatch {
		maxBatch = MaxBatch
	}
	return &batchCoalescer{
		maxBatch: maxBatch,
		submitFn: submitFn,
		pending:  make([]*batchReq, 0, maxBatch),
	}
}

func (c *batchCoalescer) Submit(op *Op) error {
	if op == nil {
		return ErrInvalidArg
	}
	if c == nil || c.submitFn == nil {
		return ErrUnavailable
	}

	c.mu.Lock()
	if !c.inflight {
		c.inflight = true
		c.mu.Unlock()
		return c.runAsLeader(op, nil)
	}

	req := batchReqPool.Get().(*batchReq)
	req.op = *op
	req.err = nil
	req.becomeLeader = false
	c.pending = append(c.pending, req)
	c.mu.Unlock()

	<-req.done
	if req.becomeLeader {
		err := c.runAsLeader(op, req)
		batchReqPool.Put(req)
		return err
	}

	*op = req.op
	err := req.err
	batchReqPool.Put(req)
	return err
}

func (c *batchCoalescer) runAsLeader(firstOp *Op, selfReq *batchReq) error {
	var opsBuf [MaxBatch]Op
	var reqsBuf [MaxBatch]*batchReq

	opsBuf[0] = *firstOp
	reqsBuf[0] = selfReq
	n := 1

	if selfReq != nil {
		// Promoted leader: drain any followers that accumulated while the
		// previous ioctl was in flight, up to c.maxBatch.
		c.mu.Lock()
		avail := c.maxBatch - 1
		if avail > len(c.pending) {
			avail = len(c.pending)
		}
		for i := 0; i < avail; i++ {
			r := c.pending[i]
			opsBuf[n] = r.op
			reqsBuf[n] = r
			n++
		}
		if avail > 0 {
			copy(c.pending, c.pending[avail:])
			clear(c.pending[len(c.pending)-avail:])
			c.pending = c.pending[:len(c.pending)-avail]
		}
		c.mu.Unlock()
	}

	_, err := c.submitFn(opsBuf[:n])
	sdkStats.batch.recordSubmit(n)

	// Hand off leadership (or release inflight) BEFORE waking completed
	// followers so the next queued batch starts immediately on another core.
	var nextLeader *batchReq
	c.mu.Lock()
	if len(c.pending) > 0 {
		nextLeader = c.pending[0]
		copy(c.pending, c.pending[1:])
		c.pending[len(c.pending)-1] = nil
		c.pending = c.pending[:len(c.pending)-1]
		nextLeader.becomeLeader = true
	} else {
		c.inflight = false
	}
	c.mu.Unlock()

	if nextLeader != nil {
		nextLeader.done <- struct{}{}
	}

	for i := 1; i < n; i++ {
		r := reqsBuf[i]
		r.op = opsBuf[i]
		r.err = err
		r.done <- struct{}{}
	}

	*firstOp = opsBuf[0]
	return err
}
