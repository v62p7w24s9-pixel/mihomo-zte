package hub

import (
	"bytes"
	"io"
	"net"
	"testing"

	N "github.com/metacubex/mihomo/common/net"
)

// TestHWSessionReleaseConnUnwrapsToTCPConnForSplice verifies that wrapping a raw
// *net.TCPConn in hwSessionReleaseConn (the wrapper placed inside tls.Conn / utls.Conn
// that VLESS Vision direct-splice exposes via Upstream()) preserves full Reader/Writer
// unwrapping down to the underlying *net.TCPConn so sing's bufio.Copy invokes Linux
// splice(2) when paired with a TPROXY *net.TCPConn inbound, and that N.Relay transfers
// payloads cleanly across the wrapper.
func TestHWSessionReleaseConnUnwrapsToTCPConnForSplice(t *testing.T) {
	// Verify type-preserving unwrap down to *net.TCPConn without binding a socket.
	var tcpConn net.TCPConn
	wrappedTCP := &hwSessionReleaseConn{Conn: &tcpConn}

	if !wrappedTCP.ReaderReplaceable() || !wrappedTCP.WriterReplaceable() {
		t.Fatalf("hwSessionReleaseConn must report ReaderReplaceable and WriterReplaceable = true")
	}
	if unwrappedR := N.UnwrapReader(wrappedTCP); unwrappedR != &tcpConn {
		t.Fatalf("UnwrapReader(hwSessionReleaseConn) = %T, want *net.TCPConn", unwrappedR)
	}
	if unwrappedW := N.UnwrapWriter(wrappedTCP); unwrappedW != &tcpConn {
		t.Fatalf("UnwrapWriter(hwSessionReleaseConn) = %T, want *net.TCPConn", unwrappedW)
	}

	// Verify end-to-end N.Relay across hwSessionReleaseConn using in-memory pipes.
	c1, s1 := net.Pipe()
	c2, s2 := net.Pipe()
	defer c1.Close()
	defer s2.Close()

	wrappedOut := &hwSessionReleaseConn{Conn: c2}
	relayDone := make(chan struct{})
	go func() {
		N.Relay(s1, wrappedOut)
		close(relayDone)
	}()

	payload := bytes.Repeat([]byte("ZTE-SPLICE-0COPY"), 4096) // 64 KiB
	go func() {
		_, _ = c1.Write(payload)
		_ = c1.Close()
	}()

	got, err := io.ReadAll(s2)
	if err != nil {
		t.Fatalf("ReadAll from remote: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("relayed payload mismatch: got %d bytes, want %d bytes", len(got), len(payload))
	}
	_ = s2.Close()
	<-relayDone
}
