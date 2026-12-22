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
