// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"unsafe"
)

type mockRawSocketConn struct {
	net.Conn
}

func (mockRawSocketConn) SyscallConn() (syscall.RawConn, error) {
	return mockRawControl{}, nil
}

type mockRawControl struct{}

func (mockRawControl) Control(fn func(fd uintptr)) error {
	if fn != nil {
		fn(0)
	}
	return nil
}
func (mockRawControl) Read(func(fd uintptr) bool) error  { return nil }
func (mockRawControl) Write(func(fd uintptr) bool) error { return nil }

// TestNPUTunV2UAPIBinaryLayout verifies byte-exact field offsets of NPUTunV2Req (216 B)
// and NPUDirectIPItem (20 B) against Linux include/uapi/linux/zte_npu_ctl.h.
func TestNPUTunV2UAPIBinaryLayout(t *testing.T) {
	if got := uintptr(NPUCtlIocTunCfgV2); got != 0xc0d84e0e {
		t.Fatalf("NPUCtlIocTunCfgV2 = 0x%x, want 0xc0d84e0e (_IOWR('N', 0x0e, 216))", got)
	}
	var req NPUTunV2Req
	checks := []struct {
		name string
		off  uintptr
		want uintptr
	}{
		{"Version", unsafe.Offsetof(req.Version), 0},
		{"Op", unsafe.Offsetof(req.Op), 4},
		{"Flags", unsafe.Offsetof(req.Flags), 8},
		{"RouteFwmark", unsafe.Offsetof(req.RouteFwmark), 12},
		{"TunName", unsafe.Offsetof(req.TunName), 16},
		{"LanName", unsafe.Offsetof(req.LanName), 32},
		{"FakeIP4Net", unsafe.Offsetof(req.FakeIP4Net), 48},
		{"FakeIP4Plen", unsafe.Offsetof(req.FakeIP4Plen), 52},
		{"FakeIP6Plen", unsafe.Offsetof(req.FakeIP6Plen), 53},
		{"LanMacCount", unsafe.Offsetof(req.LanMacCount), 54},
		{"FakeIP6Hi", unsafe.Offsetof(req.FakeIP6Hi), 56},
		{"FakeIP6Lo", unsafe.Offsetof(req.FakeIP6Lo), 64},
		{"BypassV4Count", unsafe.Offsetof(req.BypassV4Count), 72},
		{"DirectBatchCount", unsafe.Offsetof(req.DirectBatchCount), 88},
		{"PortBitmapBytes", unsafe.Offsetof(req.PortBitmapBytes), 92},
		{"BypassV4Ptr", unsafe.Offsetof(req.BypassV4Ptr), 96},
		{"DirectBatchPtr", unsafe.Offsetof(req.DirectBatchPtr), 144},
		{"StatusFlags", unsafe.Offsetof(req.StatusFlags), 152},
		{"DirectHTEntries", unsafe.Offsetof(req.DirectHTEntries), 156},
		{"RXFakeIPHits", unsafe.Offsetof(req.RXFakeIPHits), 160},
		{"RXDirectHTHits", unsafe.Offsetof(req.RXDirectHTHits), 192},
		{"TXDLDirectPkts", unsafe.Offsetof(req.TXDLDirectPkts), 200},
		{"TXDLSQMPunts", unsafe.Offsetof(req.TXDLSQMPunts), 208},
	}
	for _, c := range checks {
		if c.off != c.want {
			t.Fatalf("NPUTunV2Req.%s offset = %d, want %d", c.name, c.off, c.want)
		}
	}

	items := EncodeNPUDirectIPItems([]netip.Addr{
		netip.MustParseAddr("223.5.5.5"),
		netip.MustParseAddr("2400:3200::1"),
	}, 1800, false)
	if len(items) != 2 {
		t.Fatalf("expected 2 encoded items, got %d", len(items))
	}
	if items[0].Family != 2 || items[0].TTLSec != 1800 || items[0].Addr[0] != 223 || items[0].Addr[3] != 5 {
		t.Fatalf("unexpected IPv4 NPUDirectIPItem: %+v", items[0])
	}
	if items[1].Family != 10 || items[1].Addr[0] != 0x24 || items[1].Addr[1] != 0x00 || items[1].Addr[15] != 0x01 {
		t.Fatalf("unexpected IPv6 NPUDirectIPItem: %+v", items[1])
	}
}

func TestSQMTunnelQoSClassificationAndContextStamping(t *testing.T) {
	if got := ClassifyInnerFlowDSCP(DSCPEF, false, 443, ""); got != DSCPEF {
		t.Fatalf("explicit inner DSCP EF must be preserved, got %d", got)
	}
	if got := ClassifyInnerFlowDSCP(0, true, 53, ""); got != DSCPCS4 {
		t.Fatalf("DNS UDP:53 must map to CS4 (32), got %d", got)
	}
	if got := ClassifyInnerFlowDSCP(0, false, 22, ""); got != DSCPCS4 {
		t.Fatalf("SSH TCP:22 must map to CS4 (32), got %d", got)
	}
	if got := ClassifyInnerFlowDSCP(0, true, 27015, ""); got != DSCPCS5 {
		t.Fatalf("Gaming UDP:27015 must map to CS5 (40), got %d", got)
	}
	if got := ClassifyInnerFlowDSCP(0, false, 6881, ""); got != DSCPCS1 {
		t.Fatalf("BitTorrent TCP:6881 must map to CS1 (8), got %d", got)
	}
	if got := ClassifyInnerFlowDSCP(0, false, 443, ""); got != DSCPCS0 {
		t.Fatalf("HTTPS TCP:443 unmarked must keep CS0 (0), got %d", got)
	}

	var sock net.Conn
	if udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}); err == nil {
		defer udpConn.Close()
		sock = udpConn
	} else {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		sock = mockRawSocketConn{Conn: c1}
	}

	// Proxy flow with gaming UDP port must stamp outer socket.
	ctxProxy := WithFlowQoSContext(context.Background(), 0, true, 27015, false)
	if !StampOuterConnFromContext(ctxProxy, sock, false) {
		t.Fatalf("expected outer proxy socket stamped for gaming UDP flow")
	}

	// Direct flow with 0 innerDSCP must NOT re-mark outer socket.
	ctxDirect := WithFlowQoSContext(context.Background(), 0, true, 27015, true)
	if StampOuterConnFromContext(ctxDirect, sock, false) {
		t.Fatalf("unmarked DIRECT flow must not alter socket DSCP")
	}

	// Env disable PRISM_SQM_TUNNEL_QOS=0 must suppress stamping.
	t.Setenv(EnvPrismSQMTunnelQoS, "0")
	if StampOuterConnFromContext(ctxProxy, sock, false) {
		t.Fatalf("PRISM_SQM_TUNNEL_QOS=0 must disable outer socket DSCP stamping")
	}
}
