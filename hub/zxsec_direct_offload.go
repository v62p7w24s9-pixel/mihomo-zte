// SPDX-License-Identifier: MIT
package hub

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mdlayher/netlink"

	"zte/zx279133sec"
)

const (
	directOffloadLRUCapacity   = 2048
	directOffloadQueueCapacity = 256
	directOffloadBatchMaxElems = 64

	directOffloadRefreshTTL = 15 * time.Minute
	directOffloadSetTimeout = 30 * time.Minute
	npuDirectHTTimeoutSec   = uint16(30 * 60)

	directOffloadBackoffMissing = 2 * time.Second
	directOffloadBackoffFull    = 15 * time.Second

	prismNFTTableName     = "prism"
	prismNFTDirectSetV4   = "dynamic_direct_v4"
	prismNFTDirectSetV6   = "dynamic_direct_v6"
	directOffloadNullIdx  = int32(-1)
	nftSetElemTimeoutMS   = uint64(30 * 60 * 1000) // 30m in ms
	nfnlVersion0          = uint8(0)
	nfprotoInet           = uint8(1)
	nfnlSubsysNFTables    = uint16(10)
	nfnlMsgBatchBegin     = netlink.HeaderType(0x10)
	nfnlMsgBatchEnd       = netlink.HeaderType(0x11)
	nftMsgNewSetElem      = netlink.HeaderType((uint16(10) << 8) | 12)
	nftaListElem          = uint16(1)
	nftaDataValue         = uint16(1)
	nftaSetElemListTable  = uint16(1)
	nftaSetElemListSet    = uint16(2)
	nftaSetElemListElems  = uint16(3)
	nftaSetElemKey        = uint16(1)
	nftaSetElemTimeout    = uint16(4)
	nftaSetElemExpiration = uint16(5)
)

// DirectOffloadTelemetry exposes runtime counters for dynamic DIRECT Real-IP
// dual-channel offload to NPU `tun_direct_ht` (0x0e) + `inet prism @dynamic_direct_v4/@dynamic_direct_v6`.
type DirectOffloadTelemetry struct {
	Supported           bool   `json:"supported"`
	ActiveEntries       int    `json:"active_lru_entries"`
	Candidates          uint64 `json:"candidates"`
	Enqueued            uint64 `json:"enqueued"`
	DedupSkipped        uint64 `json:"dedup_skipped"`
	QueueDropped        uint64 `json:"queue_dropped"`
	FilteredIP          uint64 `json:"filtered_ip"`
	FilteredRule        uint64 `json:"filtered_rule"`
	LRUEvictions        uint64 `json:"lru_evictions"`
	BatchesSent         uint64 `json:"batches_sent"`
	ElementsSynced      uint64 `json:"elements_synced"`
	NetlinkErrors       uint64 `json:"netlink_errors"`
	BackoffSkips        uint64 `json:"backoff_skips"`
	NPUBatchesSent      uint64 `json:"npu_batches_sent"`
	NPUElementsSynced   uint64 `json:"npu_elements_synced"`
	NPUIoctlErrors      uint64 `json:"npu_ioctl_errors"`
	SQMTunnelQoSStamped uint64 `json:"sqm_tunnel_qos_stamped"`
}

// directIPKey is a 100% pointer-free (GC noscan) canonical 128-bit IP key.
type directIPKey struct {
	b   [16]byte
	is6 bool
}

func (k directIPKey) toAddr() netip.Addr {
	if k.is6 {
		return netip.AddrFrom16(k.b)
	}
	var b4 [4]byte
	copy(b4[:], k.b[:4])
	return netip.AddrFrom4(b4)
}

func makeDirectIPKey(addr netip.Addr) directIPKey {
	addr = addr.Unmap()
	var k directIPKey
	if addr.Is4() {
		b4 := addr.As4()
		copy(k.b[:4], b4[:])
		k.is6 = false
		return k
	}
	k.b = addr.As16()
	k.is6 = true
	return k
}

type directLRUNode struct {
	key          directIPKey
	pushedAtNano int64
	prev         int32
	next         int32
}

type directOffloadLRU struct {
	mu         sync.Mutex
	refreshTTL int64
	head       int32
	tail       int32
	used       int32
	nodes      [directOffloadLRUCapacity]directLRUNode
	index      map[directIPKey]int32
}

func newDirectOffloadLRU(refreshTTL time.Duration) *directOffloadLRU {
	if refreshTTL <= 0 {
		refreshTTL = directOffloadRefreshTTL
	}
	return &directOffloadLRU{
		refreshTTL: int64(refreshTTL),
		head:       directOffloadNullIdx,
		tail:       directOffloadNullIdx,
		index:      make(map[directIPKey]int32, 256),
	}
}

func (l *directOffloadLRU) moveToFrontLocked(idx int32) {
	if idx == l.head {
		return
	}
	n := &l.nodes[idx]
	if n.prev != directOffloadNullIdx {
		l.nodes[n.prev].next = n.next
	}
	if n.next != directOffloadNullIdx {
		l.nodes[n.next].prev = n.prev
	}
	if idx == l.tail {
		l.tail = n.prev
	}
	n.prev = directOffloadNullIdx
	n.next = l.head
	if l.head != directOffloadNullIdx {
		l.nodes[l.head].prev = idx
	}
	l.head = idx
	if l.tail == directOffloadNullIdx {
		l.tail = idx
	}
}

func (l *directOffloadLRU) admit(key directIPKey, nowNano int64) (shouldPush bool, evicted bool) {
	if nowNano <= 0 {
		nowNano = 1
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if idx, ok := l.index[key]; ok {
		l.moveToFrontLocked(idx)
		last := l.nodes[idx].pushedAtNano
		if last > 0 && (nowNano-last) < l.refreshTTL {
			return false, false
		}
		l.nodes[idx].pushedAtNano = nowNano
		return true, false
	}

	var idx int32
	if l.used < directOffloadLRUCapacity {
		idx = l.used
		l.used++
		l.nodes[idx] = directLRUNode{
			key:          key,
			pushedAtNano: nowNano,
			prev:         directOffloadNullIdx,
			next:         directOffloadNullIdx,
		}
		if l.head == directOffloadNullIdx {
			l.head = idx
			l.tail = idx
		} else {
			l.nodes[idx].next = l.head
			l.nodes[l.head].prev = idx
			l.head = idx
		}
	} else {
		idx = l.tail
		evictKey := l.nodes[idx].key
		delete(l.index, evictKey)
		l.nodes[idx].key = key
		l.nodes[idx].pushedAtNano = nowNano
		l.moveToFrontLocked(idx)
		evicted = true
	}
	l.index[key] = idx
	return true, evicted
}

func (l *directOffloadLRU) clearPushStamp(keys ...directIPKey) {
	l.mu.Lock()
	for _, k := range keys {
		if idx, ok := l.index[k]; ok {
			l.nodes[idx].pushedAtNano = 0
		}
	}
	l.mu.Unlock()
}

func (l *directOffloadLRU) len() int {
	l.mu.Lock()
	n := int(l.used)
	l.mu.Unlock()
	return n
}

type nftBatchTransport interface {
	ExecuteBatch(msgs []netlink.Message) error
	Close() error
}

type npuBatchTransport interface {
	PushDirectBatch(addrs []netip.Addr, ttlSec uint16) error
	Close() error
}

type directOffloadManager struct {
	supported bool
	openConn  func() (nftBatchTransport, error)
	openNPU   func() (npuBatchTransport, error)
	nowFn     func() time.Time

	lru   *directOffloadLRU
	queue chan directIPKey

	startOnce sync.Once
	stopCh    chan struct{}
	doneCh    chan struct{}
	stopOnce  sync.Once

	candidates        atomic.Uint64
	enqueued          atomic.Uint64
	dedupSkipped      atomic.Uint64
	queueDropped      atomic.Uint64
	filteredIP        atomic.Uint64
	filteredRule      atomic.Uint64
	lruEvictions      atomic.Uint64
	batchesSent       atomic.Uint64
	elementsSynced    atomic.Uint64
	netlinkErrors     atomic.Uint64
	backoffSkips      atomic.Uint64
	npuBatchesSent    atomic.Uint64
	npuElementsSynced atomic.Uint64
	npuIoctlErrors    atomic.Uint64
}

func newDualDirectOffloadManager(
	supported bool,
	refreshTTL time.Duration,
	openNFTFn func() (nftBatchTransport, error),
	openNPUFn func() (npuBatchTransport, error),
) *directOffloadManager {
	return &directOffloadManager{
		supported: supported,
		openConn:  openNFTFn,
		openNPU:   openNPUFn,
		nowFn:     time.Now,
		lru:       newDirectOffloadLRU(refreshTTL),
		queue:     make(chan directIPKey, directOffloadQueueCapacity),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
}

var defaultDirectOffload = newDualDirectOffloadManager(
	directOffloadPlatformSupported,
	directOffloadRefreshTTL,
	openDefaultNFTTransport,
	openDefaultNPUTransport,
)

func isDirectOffloadEnvTrue(name string) bool {
	v := strings.TrimSpace(os.Getenv(name))
	return v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
}

func directOffloadDisabledByEnv() bool {
	return isDirectOffloadEnvTrue("MIHOMO_NO_DIRECT_OFFLOAD") ||
		isDirectOffloadEnvTrue("PRISM_NO_DIRECT_OFFLOAD") ||
		isDirectOffloadEnvTrue("SINGBOX_NO_DIRECT_OFFLOAD")
}

var (
	customFakePrefixOnce sync.Once
	customFake4Prefix    netip.Prefix
	customFake6Prefix    netip.Prefix
)

func loadCustomFakePrefixes() {
	customFakePrefixOnce.Do(func() {
		if raw4 := strings.TrimSpace(os.Getenv("PRISM_FAKE4")); raw4 != "" {
			if p, err := netip.ParsePrefix(raw4); err == nil && p.Addr().Is4() {
				customFake4Prefix = p.Masked()
			}
		}
		if raw6 := strings.TrimSpace(os.Getenv("PRISM_FAKE6")); raw6 != "" {
			if p, err := netip.ParsePrefix(raw6); err == nil && p.Addr().Is6() {
				customFake6Prefix = p.Masked()
			}
		}
	})
}

// IsOffloadablePublicUnicastIP returns true strictly for public global-unicast
// IPv4/IPv6 addresses, rejecting Fake-IP (198.18.0.0/15, fc00::/7, PRISM_FAKE*),
// TUN interface subnets (198.18.0.0/30, fdfe:dcba:9876::/126), RFC1918, CGNAT,
// loopback, link-local, multicast, unspecified, zoned, and reserved ranges.
func IsOffloadablePublicUnicastIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	loadCustomFakePrefixes()

	if addr.Is4() {
		if customFake4Prefix.IsValid() && customFake4Prefix.Contains(addr) {
			return false
		}
		b := addr.As4()
		switch {
		case b[0] == 0:
			return false
		case b[0] == 100 && (b[1]&0xc0) == 64:
			return false
		case b[0] == 192 && b[1] == 0 && b[2] == 0:
			return false
		case b[0] == 192 && b[1] == 0 && b[2] == 2:
			return false
		case b[0] == 192 && b[1] == 88 && b[2] == 99:
			return false
		case b[0] == 198 && (b[1]&0xfe) == 18:
			return false
		case b[0] == 198 && b[1] == 51 && b[2] == 100:
			return false
		case b[0] == 203 && b[1] == 0 && b[2] == 113:
			return false
		case b[0] >= 240:
			return false
		default:
			return true
		}
	}

	if customFake6Prefix.IsValid() && customFake6Prefix.Contains(addr) {
		return false
	}
	b := addr.As16()
	if (b[0] & 0xe0) != 0x20 {
		return false
	}
	switch {
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00:
		return false
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x02 && b[4] == 0x00 && b[5] == 0x00:
		return false
	case b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8:
		return false
	default:
		return true
	}
}

func isOffloadableInboundType(inboundType string) bool {
	switch strings.ToLower(strings.TrimSpace(inboundType)) {
	case "tun", "tproxy", "redir", "redirect":
		return true
	default:
		return false
	}
}

func recordZXSecDirectFlow(inboundType string, isFakeIP bool, outboundChainLen int, isDestScoped bool, addrs ...netip.Addr) {
	if directOffloadDisabledByEnv() {
		return
	}
	defaultDirectOffload.record(inboundType, isFakeIP, outboundChainLen, isDestScoped, addrs...)
}

func (m *directOffloadManager) record(inboundType string, isFakeIP bool, outboundChainLen int, isDestScoped bool, addrs ...netip.Addr) {
	if !m.supported || len(addrs) == 0 {
		return
	}
	if isFakeIP || !isOffloadableInboundType(inboundType) || outboundChainLen > 1 || !isDestScoped {
		m.filteredRule.Add(1)
		return
	}

	nowNano := m.nowFn().UnixNano()
	var seen [4]directIPKey
	seenCnt := 0

	for _, rawAddr := range addrs {
		if !rawAddr.IsValid() {
			continue
		}
		m.candidates.Add(1)
		if !IsOffloadablePublicUnicastIP(rawAddr) {
			m.filteredIP.Add(1)
			continue
		}
		key := makeDirectIPKey(rawAddr)
		dupInCall := false
		for i := 0; i < seenCnt; i++ {
			if seen[i] == key {
				dupInCall = true
				break
			}
		}
		if dupInCall {
			continue
		}
		if seenCnt < len(seen) {
			seen[seenCnt] = key
			seenCnt++
		}

		shouldPush, evicted := m.lru.admit(key, nowNano)
		if evicted {
			m.lruEvictions.Add(1)
		}
		if !shouldPush {
			m.dedupSkipped.Add(1)
			continue
		}

		m.ensureWorkerStarted()
		select {
		case m.queue <- key:
			m.enqueued.Add(1)
		default:
			m.lru.clearPushStamp(key)
			m.queueDropped.Add(1)
		}
	}
}

func (m *directOffloadManager) ensureWorkerStarted() {
	m.startOnce.Do(func() {
		go m.runWorker()
	})
}

func (m *directOffloadManager) stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
}

func (m *directOffloadManager) runWorker() {
	defer close(m.doneCh)

	var (
		conn            nftBatchTransport
		npuConn         npuBatchTransport
		backoffUntil    time.Time
		npuBackoffUntil time.Time
		v4Batch         = make([]directIPKey, 0, directOffloadBatchMaxElems)
		v6Batch         = make([]directIPKey, 0, directOffloadBatchMaxElems)
		npuAddrs        = make([]netip.Addr, 0, directOffloadBatchMaxElems*2)
	)
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
		if npuConn != nil {
			_ = npuConn.Close()
		}
	}()

	appendUnique := func(dst []directIPKey, k directIPKey) []directIPKey {
		for i := range dst {
			if dst[i] == k {
				return dst
			}
		}
		return append(dst, k)
	}

	for {
		var first directIPKey
		select {
		case <-m.stopCh:
			return
		case first = <-m.queue:
		}

		v4Batch = v4Batch[:0]
		v6Batch = v6Batch[:0]
		if first.is6 {
			v6Batch = append(v6Batch, first)
		} else {
			v4Batch = append(v4Batch, first)
		}

	drainLoop:
		for len(v4Batch) < directOffloadBatchMaxElems && len(v6Batch) < directOffloadBatchMaxElems {
			select {
			case next := <-m.queue:
				if next.is6 {
					v6Batch = appendUnique(v6Batch, next)
				} else {
					v4Batch = appendUnique(v4Batch, next)
				}
			default:
				break drainLoop
			}
		}

		now := m.nowFn()

		// Channel 1: Direct binary 0x0e ioctl into kernel NPU IDM RX tun_direct_ht (< 5 us, zero fork).
		if m.openNPU != nil && (npuBackoffUntil.IsZero() || !now.Before(npuBackoffUntil)) {
			if npuConn == nil {
				c, err := m.openNPU()
				if err != nil || c == nil {
					m.npuIoctlErrors.Add(1)
					npuBackoffUntil = now.Add(directOffloadBackoffMissing)
				} else {
					npuConn = c
				}
			}
			if npuConn != nil {
				npuAddrs = npuAddrs[:0]
				for _, k := range v4Batch {
					npuAddrs = append(npuAddrs, k.toAddr())
				}
				for _, k := range v6Batch {
					npuAddrs = append(npuAddrs, k.toAddr())
				}
				if len(npuAddrs) > 0 {
					if err := npuConn.PushDirectBatch(npuAddrs, npuDirectHTTimeoutSec); err != nil {
						m.npuIoctlErrors.Add(1)
						_ = npuConn.Close()
						npuConn = nil
						npuBackoffUntil = now.Add(directOffloadBackoffMissing)
					} else {
						m.npuBatchesSent.Add(1)
						m.npuElementsSynced.Add(uint64(len(npuAddrs)))
					}
				}
			}
		}

		// Channel 2: Atomic NFNL_SUBSYS_NFTABLES batch into inet prism @dynamic_direct_v4/v6.
		if !backoffUntil.IsZero() && now.Before(backoffUntil) {
			if len(v4Batch) > 0 {
				m.lru.clearPushStamp(v4Batch...)
			}
			if len(v6Batch) > 0 {
				m.lru.clearPushStamp(v6Batch...)
			}
			m.backoffSkips.Add(uint64(len(v4Batch) + len(v6Batch)))
			continue
		}

		if conn == nil {
			if m.openConn == nil {
				if len(v4Batch) > 0 {
					m.lru.clearPushStamp(v4Batch...)
				}
				if len(v6Batch) > 0 {
					m.lru.clearPushStamp(v6Batch...)
				}
				backoffUntil = now.Add(directOffloadBackoffMissing)
				continue
			}
			c, err := m.openConn()
			if err != nil || c == nil {
				if len(v4Batch) > 0 {
					m.lru.clearPushStamp(v4Batch...)
				}
				if len(v6Batch) > 0 {
					m.lru.clearPushStamp(v6Batch...)
				}
				m.netlinkErrors.Add(1)
				backoffUntil = now.Add(directOffloadBackoffMissing)
				continue
			}
			conn = c
		}

		flushSet := func(setName string, batch []directIPKey) bool {
			if len(batch) == 0 {
				return true
			}
			msgs, err := buildNFTSetElemBatch(prismNFTTableName, setName, batch, nftSetElemTimeoutMS)
			if err != nil {
				m.lru.clearPushStamp(batch...)
				m.netlinkErrors.Add(1)
				return false
			}
			if err := conn.ExecuteBatch(msgs); err != nil {
				m.lru.clearPushStamp(batch...)
				m.netlinkErrors.Add(1)
				_ = conn.Close()
				conn = nil
				backoffUntil = m.nowFn().Add(classifyNFTBackoff(err))
				return false
			}
			m.batchesSent.Add(1)
			m.elementsSynced.Add(uint64(len(batch)))
			return true
		}

		if !flushSet(prismNFTDirectSetV4, v4Batch) {
			if len(v6Batch) > 0 {
				m.lru.clearPushStamp(v6Batch...)
			}
			continue
		}
		_ = flushSet(prismNFTDirectSetV6, v6Batch)
	}
}

func classifyNFTBackoff(err error) time.Duration {
	if errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.ENOMEM) {
		return directOffloadBackoffFull
	}
	return directOffloadBackoffMissing
}

func buildNFTSetElemBatch(tableName, setName string, keys []directIPKey, timeoutMS uint64) ([]netlink.Message, error) {
	ae := netlink.NewAttributeEncoder()
	ae.ByteOrder = binary.BigEndian
	ae.String(nftaSetElemListTable, tableName)
	ae.String(nftaSetElemListSet, setName)

	var timeoutBuf [8]byte
	binary.BigEndian.PutUint64(timeoutBuf[:], timeoutMS)

	ae.Nested(nftaSetElemListElems, func(listAE *netlink.AttributeEncoder) error {
		listAE.ByteOrder = binary.BigEndian
		for _, k := range keys {
			ipBytes := k.b[:4]
			if k.is6 {
				ipBytes = k.b[:16]
			}
			elemKey := ipBytes
			listAE.Nested(nftaListElem, func(elemAE *netlink.AttributeEncoder) error {
				elemAE.ByteOrder = binary.BigEndian
				elemAE.Nested(nftaSetElemKey, func(keyAE *netlink.AttributeEncoder) error {
					keyAE.ByteOrder = binary.BigEndian
					keyAE.Bytes(nftaDataValue, elemKey)
					return nil
				})
				if timeoutMS > 0 {
					elemAE.Bytes(nftaSetElemTimeout, timeoutBuf[:])
					elemAE.Bytes(nftaSetElemExpiration, timeoutBuf[:])
				}
				return nil
			})
		}
		return nil
	})

	attrs, err := ae.Encode()
	if err != nil {
		return nil, err
	}

	batchHdr := [4]byte{0, nfnlVersion0, 0, byte(nfnlSubsysNFTables)}
	elemData := make([]byte, 4+len(attrs))
	elemData[0] = nfprotoInet
	elemData[1] = nfnlVersion0
	copy(elemData[4:], attrs)

	return []netlink.Message{
		{
			Header: netlink.Header{
				Type:  nfnlMsgBatchBegin,
				Flags: netlink.Request,
			},
			Data: append([]byte(nil), batchHdr[:]...),
		},
		{
			Header: netlink.Header{
				Type:  nftMsgNewSetElem,
				Flags: netlink.Request | netlink.Create,
			},
			Data: elemData,
		},
		{
			Header: netlink.Header{
				Type:  nfnlMsgBatchEnd,
				Flags: netlink.Request | netlink.Acknowledge,
			},
			Data: append([]byte(nil), batchHdr[:]...),
		},
	}, nil
}

func (m *directOffloadManager) snapshot() DirectOffloadTelemetry {
	return DirectOffloadTelemetry{
		Supported:           m.supported && !directOffloadDisabledByEnv(),
		ActiveEntries:       m.lru.len(),
		Candidates:          m.candidates.Load(),
		Enqueued:            m.enqueued.Load(),
		DedupSkipped:        m.dedupSkipped.Load(),
		QueueDropped:        m.queueDropped.Load(),
		FilteredIP:          m.filteredIP.Load(),
		FilteredRule:        m.filteredRule.Load(),
		LRUEvictions:        m.lruEvictions.Load(),
		BatchesSent:         m.batchesSent.Load(),
		ElementsSynced:      m.elementsSynced.Load(),
		NetlinkErrors:       m.netlinkErrors.Load(),
		BackoffSkips:        m.backoffSkips.Load(),
		NPUBatchesSent:      m.npuBatchesSent.Load(),
		NPUElementsSynced:   m.npuElementsSynced.Load(),
		NPUIoctlErrors:      m.npuIoctlErrors.Load(),
		SQMTunnelQoSStamped: zx279133sec.SQMTunnelQoSStampedCount(),
	}
}

func (m *directOffloadManager) resetCounters() {
	m.candidates.Store(0)
	m.enqueued.Store(0)
	m.dedupSkipped.Store(0)
	m.queueDropped.Store(0)
	m.filteredIP.Store(0)
	m.filteredRule.Store(0)
	m.lruEvictions.Store(0)
	m.batchesSent.Store(0)
	m.elementsSynced.Store(0)
	m.netlinkErrors.Store(0)
	m.backoffSkips.Store(0)
	m.npuBatchesSent.Store(0)
	m.npuElementsSynced.Store(0)
	m.npuIoctlErrors.Store(0)
}

func currentZXSecDirectOffloadStats() DirectOffloadTelemetry {
	return defaultDirectOffload.snapshot()
}

func resetZXSecDirectOffloadCounters() {
	defaultDirectOffload.resetCounters()
}
