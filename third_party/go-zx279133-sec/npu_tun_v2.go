// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"unsafe"
)

// Exact binary UAPI 0x0e constants & structures mirroring nnp_uapi.h.
const (
	NPUCtlDevPathNNP = "/dev/nnp"
	NPUCtlDevPath    = "/dev/zx279133-ctl"
	NPUCtlVersion    = 2
	NPUCtlMagic      = uintptr('N') // 0x4e (accepted on both /dev/nnp and legacy /dev/zx279133-ctl)

	NPUTunV2OpApplyFull   = 1
	NPUTunV2OpUpdatePorts = 2
	NPUTunV2OpDirectBatch = 3
	NPUTunV2OpDirectFlush = 4
	NPUTunV2OpGetStats    = 5
	NPUTunV2OpDisable     = 6

	NPUTunV2DirectBatchMax = 256

	linuxAFInet  = 2
	linuxAFInet6 = 10

	EnvPrismSQMTunnelQoS = "PRISM_SQM_TUNNEL_QOS"

	DSCPCS0 = 0
	DSCPCS1 = 8  // Bulk / BitTorrent -> SQM-NPU v6.1 Q6
	DSCPCS4 = 32 // DNS / SSH / Conferencing -> SQM-NPU v6.1 Q2
	DSCPCS5 = 40 // Low-latency Gaming UDP -> SQM-NPU v6.1 Q1
	DSCPEF  = 46 // Voice / Expedited Forwarding -> SQM-NPU v6.1 Q1
)

// NPUDirectIPItem mirrors struct zte_npu_direct_ip_item (20 bytes).
type NPUDirectIPItem struct {
	Family uint8    // AF_INET (2) or AF_INET6 (10)
	IsDel  uint8    // 0 = insert/refresh TTL, 1 = delete
	TTLSec uint16   // seconds (0 -> kernel default 600s)
	Addr   [16]byte // network-byte-order IPv4 in [0..3] or IPv6 in [0..15]
}

// NPUTunV2Req mirrors struct zte_npu_tun_v2_req (216 bytes, zero implicit padding).
type NPUTunV2Req struct {
	Version      uint32
	Op           uint32
	Flags        uint32
	RouteFwmark  uint32
	TunName      [16]byte
	LanName      [16]byte
	FakeIP4Net   uint32
	FakeIP4Plen  uint8
	FakeIP6Plen  uint8
	LanMacCount  uint16
	FakeIP6Hi    uint64
	FakeIP6Lo    uint64

	BypassV4Count    uint32
	BypassV6Count    uint32
	LanACLV4Count    uint32
	LanACLV6Count    uint32
	DirectBatchCount uint32
	PortBitmapBytes  uint32

	BypassV4Ptr    uint64
	BypassV6Ptr    uint64
	LanACLV4Ptr    uint64
	LanACLV6Ptr    uint64
	LanMacsPtr     uint64
	PortBitmapPtr  uint64
	DirectBatchPtr uint64

	StatusFlags      uint32
	DirectHTEntries  uint32
	RXFakeIPHits     uint64
	RXRouteHits      uint64
	RXDportBypasses  uint64
	RXCNACLBypasses  uint64
	RXDirectHTHits   uint64
	TXDLDirectPkts   uint64
	TXDLSQMPunts     uint64
}

// Linux _IOWR('N', 0x0e, struct zte_npu_tun_v2_req [216B]) == 0xc0d84e0e.
const NPUCtlIocTunCfgV2 = ((iocRead | iocWrite) << 30) | (unsafe.Sizeof(NPUTunV2Req{}) << 16) | (NPUCtlMagic << 8) | 0x0e

var (
	_ [20 - unsafe.Sizeof(NPUDirectIPItem{})]byte
	_ [unsafe.Sizeof(NPUDirectIPItem{}) - 20]byte
	_ [216 - unsafe.Sizeof(NPUTunV2Req{})]byte
	_ [unsafe.Sizeof(NPUTunV2Req{}) - 216]byte
	_ [0xc0d84e0e - NPUCtlIocTunCfgV2]byte
	_ [NPUCtlIocTunCfgV2 - 0xc0d84e0e]byte
)

// EncodeNPUDirectIPItems converts netip.Addr slices into kernel zte_npu_direct_ip_item
// entries in network byte order.
func EncodeNPUDirectIPItems(addrs []netip.Addr, ttlSec uint16, isDel bool) []NPUDirectIPItem {
	if len(addrs) == 0 {
		return nil
	}
	var delVal uint8
	if isDel {
		delVal = 1
	}
	items := make([]NPUDirectIPItem, 0, len(addrs))
	for _, ip := range addrs {
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap()
		var it NPUDirectIPItem
		it.IsDel = delVal
		it.TTLSec = ttlSec
		if ip.Is4() {
			it.Family = linuxAFInet
			a4 := ip.As4()
			copy(it.Addr[:4], a4[:])
		} else if ip.Is6() {
			it.Family = linuxAFInet6
			it.Addr = ip.As16()
		} else {
			continue
		}
		items = append(items, it)
	}
	return items
}

// SQMTunnelQoSEnabled reports whether outer proxy tunnel sockets should inherit
// inner flow DSCP classifications for SQM-NPU v6.1 hardware Q0..Q7 scheduling.
func SQMTunnelQoSEnabled() bool {
	v := strings.TrimSpace(os.Getenv(EnvPrismSQMTunnelQoS))
	if v == "0" || strings.EqualFold(v, "false") || strings.EqualFold(v, "no") {
		return false
	}
	return true
}

// ClassifyInnerFlowDSCP derives the 6-bit DSCP value (0..63) for an inner proxied
// flow so SQM-NPU v6.1 hardware USCH/SSCH queues isolate interactive/gaming streams
// from bulk downloads sharing the same proxy node.
func ClassifyInnerFlowDSCP(innerDSCP uint8, isUDP bool, dstPort uint16, protocol string) uint8 {
	if innerDSCP != 0 {
		return innerDSCP & 0x3f
	}
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "dns" || dstPort == 53 || dstPort == 853 || dstPort == 123 {
		return DSCPCS4
	}
	if proto == "bittorrent" || (dstPort >= 6881 && dstPort <= 6889) || dstPort == 51413 {
		return DSCPCS1
	}
	if !isUDP && (dstPort == 22 || dstPort == 3389) {
		return DSCPCS4
	}
	if isUDP && dstPort >= 1024 && dstPort != 8080 && dstPort != 8443 {
		return DSCPCS5
	}
	return DSCPCS0
}

var sqmTunnelQoSStamped atomic.Uint64

// SQMTunnelQoSStampedCount returns the number of outer proxy sockets stamped with non-zero DSCP.
func SQMTunnelQoSStampedCount() uint64 {
	return sqmTunnelQoSStamped.Load()
}

// StampOuterConnForFlow classifies an inner flow and stamps IP_TOS / IPV6_TCLASS
// (preserving the low 2 ECN bits = 0) onto an outer proxy net.Conn.
func StampOuterConnForFlow(conn net.Conn, isIPv6 bool, innerDSCP uint8, network string, dstPort uint16, protocol string) bool {
	if conn == nil || !SQMTunnelQoSEnabled() {
		return false
	}
	isUDP := strings.HasPrefix(strings.ToLower(network), "udp")
	dscp := ClassifyInnerFlowDSCP(innerDSCP, isUDP, dstPort, protocol)
	if dscp == 0 {
		return false
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		if nc, hasNC := conn.(interface{ NetConn() net.Conn }); hasNC {
			sc, ok = nc.NetConn().(syscall.Conn)
		}
	}
	if !ok || sc == nil {
		return false
	}
	rawConn, err := sc.SyscallConn()
	if err != nil || rawConn == nil {
		return false
	}
	if StampOuterRawConnDSCP(rawConn, isIPv6, dscp) {
		sqmTunnelQoSStamped.Add(1)
		return true
	}
	return false
}

type flowQoSCtxKey struct{}

type flowQoSMeta struct {
	innerDSCP uint8
	isUDP     bool
	dstPort   uint16
	isDirect  bool
}

// WithFlowQoSContext attaches inner flow QoS metadata to a dial context so
// outer proxy dialers can stamp IP_TOS / IPV6_TCLASS without altering ProxyAdapter APIs.
func WithFlowQoSContext(ctx context.Context, innerDSCP uint8, isUDP bool, dstPort uint16, isDirect bool) context.Context {
	if ctx == nil {
		return nil
	}
	return context.WithValue(ctx, flowQoSCtxKey{}, flowQoSMeta{
		innerDSCP: innerDSCP,
		isUDP:     isUDP,
		dstPort:   dstPort,
		isDirect:  isDirect,
	})
}

// StampOuterConnFromContext stamps IP_TOS / IPV6_TCLASS on an outer socket if ctx
// carries flow QoS metadata. For DIRECT connections, only explicit non-zero innerDSCP
// is propagated so unmarked direct traffic keeps system defaults.
func StampOuterConnFromContext(ctx context.Context, conn net.Conn, isIPv6 bool) bool {
	if ctx == nil || conn == nil {
		return false
	}
	meta, ok := ctx.Value(flowQoSCtxKey{}).(flowQoSMeta)
	if !ok {
		return false
	}
	if meta.isDirect && meta.innerDSCP == 0 {
		return false
	}
	netName := "tcp"
	if meta.isUDP {
		netName = "udp"
	}
	return StampOuterConnForFlow(conn, isIPv6, meta.innerDSCP, netName, meta.dstPort, "")
}
