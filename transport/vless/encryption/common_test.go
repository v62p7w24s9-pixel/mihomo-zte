package encryption

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
)

func newTestPair(useAES bool) (clientConn, serverConn *CommonConn) {
	c1, c2 := net.Pipe()
	key := bytes.Repeat([]byte{0x42}, 32)
	ctxA := bytes.Repeat([]byte{0x11}, 32)
	ctxB := bytes.Repeat([]byte{0x22}, 32)

	clientConn = NewCommonConn(c1, useAES)
	clientConn.UnitedKey = key
	clientConn.AEAD = NewAEAD(ctxA, key, useAES)
	clientConn.PeerAEAD = NewAEAD(ctxB, key, useAES)

	serverConn = NewCommonConn(c2, useAES)
	serverConn.UnitedKey = key
	serverConn.AEAD = NewAEAD(ctxB, key, useAES)
	serverConn.PeerAEAD = NewAEAD(ctxA, key, useAES)
	return clientConn, serverConn
}

func TestCommonConnWriteAndReadAfterClose(t *testing.T) {
	for _, useAES := range []bool{true, false} {
		client, server := newTestPair(useAES)
		defer server.Close()

		if err := client.Close(); err != nil {
			t.Fatalf("Close failed: %v", err)
		}
		if _, err := client.Write([]byte("hello")); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("useAES=%v: expected net.ErrClosed on Write after Close, got %v", useAES, err)
		}
		buf := make([]byte, 32)
		if _, err := client.Read(buf); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("useAES=%v: expected net.ErrClosed on Read after Close, got %v", useAES, err)
		}
	}
}

func TestCommonConnConcurrentCloseDuringWriteAndRead(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), 1200)

	for _, useAES := range []bool{true, false} {
		for iter := 0; iter < 100; iter++ {
			client, server := newTestPair(useAES)

			var wg sync.WaitGroup
			wg.Add(3)

			// Writer racing with Close on client
			go func() {
				defer wg.Done()
				for i := 0; i < 8; i++ {
					if _, err := client.Write(payload); err != nil {
						return
					}
				}
			}()

			// Reader racing with Close on client
			go func() {
				defer wg.Done()
				buf := make([]byte, 2048)
				for i := 0; i < 8; i++ {
					if _, err := client.Read(buf); err != nil {
						return
					}
				}
			}()

			// Peer feeding frames while client closes concurrently
			go func() {
				defer wg.Done()
				defer server.Close()
				for i := 0; i < 4; i++ {
					if _, err := server.Write(payload[:256]); err != nil {
						return
					}
				}
			}()

			_ = client.Close()
			wg.Wait()
		}
	}
}
