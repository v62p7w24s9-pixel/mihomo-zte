// SPDX-License-Identifier: MIT
package hub

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
)

type mockMihomoNPUTransport struct {
	mu      sync.Mutex
	failErr error
	pushed  map[netip.Addr]uint16
}

func (m *mockMihomoNPUTransport) PushDirectBatch(addrs []netip.Addr, ttlSec uint16) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failErr != nil {
		return m.failErr
	}
	if m.pushed == nil {
		m.pushed = make(map[netip.Addr]uint16)
	}
	for _, a := range addrs {
		m.pushed[a] = ttlSec
	}
	return nil
}

func (m *mockMihomoNPUTransport) Close() error { return nil }

type nltestMihomoTransport struct {
	conn *netlink.Conn
}

func (c *nltestMihomoTransport) ExecuteBatch(msgs []netlink.Message) error {
	if _, err := c.conn.SendMessages(msgs); err != nil {
		return err
	}
	_, err := c.conn.Receive()
	return err
}

func (c *nltestMihomoTransport) Close() error { return c.conn.Close() }

func TestZXSecDirectOffloadMihomoDualWriteAndFilters(t *testing.T) {
	for _, s := range []string{"17.253.144.10", "223.5.5.5", "2400:3200::1"} {
		if !IsOffloadablePublicUnicastIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected public IP %s allowed", s)
		}
	}
	for _, s := range []string{"198.18.0.55", "198.19.1.1", "192.168.1.1", "100.64.0.1", "fc00::1234", "fe80::1"} {
		if IsOffloadablePublicUnicastIP(netip.MustParseAddr(s)) {
			t.Fatalf("expected private/Fake-IP %s rejected", s)
		}
	}

	var (
		mu       sync.Mutex
		now      = time.Unix(1_700_200_000, 0)
		nftErr   int32
		nftCount int
		mockNPU  = &mockMihomoNPUTransport{}
	)

	openNFT := func() (nftBatchTransport, error) {
		c := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
			if len(req) != 3 || req[1].Header.Type != nftMsgNewSetElem {
				t.Fatalf("unexpected netlink batch len=%d", len(req))
			}
			mu.Lock()
			code := nftErr
			if code == 0 {
				nftCount++
			}
			mu.Unlock()
			errBuf := make([]byte, 20)
			binary.NativeEndian.PutUint32(errBuf[0:4], uint32(code))
			ackHdr := req[2].Header
			if code < 0 {
				ackHdr = req[1].Header
			}
			binary.NativeEndian.PutUint32(errBuf[4:8], ackHdr.Length)
			binary.NativeEndian.PutUint16(errBuf[8:10], uint16(ackHdr.Type))
			binary.NativeEndian.PutUint16(errBuf[10:12], uint16(ackHdr.Flags))
			binary.NativeEndian.PutUint32(errBuf[12:16], ackHdr.Sequence)
			binary.NativeEndian.PutUint32(errBuf[16:20], ackHdr.PID)
			return []netlink.Message{{
				Header: netlink.Header{Type: netlink.Error, Sequence: ackHdr.Sequence, PID: ackHdr.PID},
				Data:   errBuf,
			}}, nil
		})
		return &nltestMihomoTransport{conn: c}, nil
	}
	openNPU := func() (npuBatchTransport, error) {
		return mockNPU, nil
	}

	mgr := newDualDirectOffloadManager(true, 15*time.Minute, openNFT, openNPU)
	mgr.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	defer func() {
		mgr.stop()
		<-mgr.doneCh
	}()

	ip4 := netip.MustParseAddr("17.253.144.10")
	ip6 := netip.MustParseAddr("2400:3200::1")

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			mgr.record("Tun", false, 1, true, ip4, ip6)
			mgr.record("TProxy", false, 1, true, netip.MustParseAddr(fmt.Sprintf("223.5.5.%d", id+1)))
			// Filtered cases: Fake-IP, Selector group (chainLen=2), non-dest rule (Port/Process/Mode=Direct), HTTP inbound, RFC1918
			mgr.record("Tun", true, 1, true, netip.MustParseAddr("1.1.1.1"))
			mgr.record("Tun", false, 2, true, netip.MustParseAddr("1.1.1.2"))
			mgr.record("Tun", false, 1, false, netip.MustParseAddr("1.1.1.3"))
			mgr.record("HTTP", false, 1, true, netip.MustParseAddr("1.1.1.4"))
			mgr.record("Redir", false, 1, true, netip.MustParseAddr("198.18.0.88"), netip.MustParseAddr("192.168.5.1"))
		}(g)
	}
	wg.Wait()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := mgr.snapshot()
		if st.ElementsSynced >= 10 && st.NPUElementsSynced >= 10 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	st := mgr.snapshot()
	if st.ElementsSynced != 10 || st.NPUElementsSynced != 10 {
		t.Fatalf("expected 10 elements synced to both NPU & Netlink, got %+v", st)
	}
	mockNPU.mu.Lock()
	got4 := mockNPU.pushed[ip4]
	got6 := mockNPU.pushed[ip6]
	totalPushed := len(mockNPU.pushed)
	mockNPU.mu.Unlock()
	if totalPushed != 10 || got4 != npuDirectHTTimeoutSec || got6 != npuDirectHTTimeoutSec {
		t.Fatalf("unexpected NPU pushed map len=%d ttl4=%d ttl6=%d", totalPushed, got4, got6)
	}
}
