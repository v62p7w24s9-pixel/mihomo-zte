//go:build !linux

// SPDX-License-Identifier: MIT
package zx279133sec

import (
	"io"
	"syscall"
)

func (w *SSArenaWriter) writeChunksPlatform(nonce []byte, src []byte, dst io.Writer, _ syscall.RawConn) (int, error) {
	return w.writeChunksSoftware(nonce, src, dst)
}

func (r *SSArenaReader) readIntoPlatform(nonce []byte, dst []byte, src io.Reader, _ syscall.RawConn) (int, error) {
	return r.readIntoSoftware(nonce, dst, src)
}

type fpgaAsyncRXSlot struct{}

func (r *SSArenaReader) readDirectPlatform(nonce []byte, src io.Reader, _ syscall.RawConn) ([]byte, bool, error) {
	if cap(r.directSWBuf) < 32768 {
		r.directSWBuf = make([]byte, 32768)
	}
	buf := r.directSWBuf[:32768]
	n, err := r.readIntoSoftware(nonce, buf, src)
	return buf[:n], false, err
}

func (r *SSArenaReader) closePlatform() {}
