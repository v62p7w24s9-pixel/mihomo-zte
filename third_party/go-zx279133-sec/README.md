# `go-zx279133-sec`: Pure-Go Zero-Copy BTTL SEC & kTLS Offload for ZTE SR1010 (`ZX279133`)

Zero-`cgo` (`CGO_ENABLED=0`) Go package unlocking the ZTE ZX279133 `BTTL SEC` (`200 MHz` dual-engine `EUC0+EUC1`) hardware crypto accelerator on Cortex-A53 silicon without ARMv8 `FEAT_AES` / `FEAT_PMULL` instructions:

1. **`NewAESGCM(key []byte) (cipher.AEAD, error)` (`/dev/zx279133-sec` Queue 1 Zero-Copy)**:
   - Uses isolated hardware Queue 1 (`PD1`), hardware-resident `ctxStatic` session keys (zero per-packet key copy), per-process Write-Combining (`WC`) `mmap` arena (`32 * 64 KiB`), and `15 µs` adaptive spin-polling (`0` IRQs / `0` context switches on `1.4 KB` packets).
   - Automatically keeps tiny control packets (`< 256 B`) on stdlib software `cipher.NewGCM` (`0` syscall overhead) and offloads bulk `256 B .. 65,280 B` chunks (`1.4 KB` / `16 KB` Shadowsocks-2022, VMess, Trojan, QUIC/Hysteria payloads) to `PD1`.
   - Implements `io.Closer` so long-lived proxy connections can release hardware session slots (`256` total on `PD1`) deterministically in `Conn.Close()` without waiting for GC finalizers.
   - Exposes `Device.TryAcquireSlot()` / `Device.ReleaseSlot()` + `Device.SubmitBatch(ops)` for zero-copy multi-chunk `64 KiB` batch submission (`1` `ioctl` for up to `64` chunks).
   - Falls back transparently to stdlib `cipher.NewGCM` on non-SR1010 hosts.
2. **`EnableKTLS(conn *net.TCPConn, ...)` (Native Linux `SOL_TLS` Hardware Offload)**:
   - Attaches Linux `kTLS` (`kmod-tls` -> `gcm-aes-zx279133` / `ccm-aes-zx279133` multi-segment SG zero-copy on Queue 0) to established TCP TLS 1.2 / 1.3 connections (Trojan / HTTPS / TLS tunnels), enabling `io.Copy` / `splice()` zero-copy forwarding in kernel space.

## Drop-In `mihomo` (`Clash.Meta`) Integration Example

1. In `mihomo/go.mod`, add a local `replace` directive:
```go
require zte/zx279133sec v0.0.0
replace zte/zx279133sec => ./third_party/go-zx279133-sec
```

2. Replace `cipher.NewGCM` in Shadowsocks / Shadowsocks-2022 / VMess AEAD cipher constructors (and call `Close()` on connection teardown):
```go
import (
	"crypto/cipher"
	"io"
	"zte/zx279133sec"
)

func newHardwareOrSoftwareGCM(key []byte) (cipher.AEAD, error) {
	return zx279133sec.NewAESGCM(key)
}

func releaseCipher(aead cipher.AEAD) {
	if c, ok := aead.(io.Closer); ok {
		_ = c.Close()
	}
}
```

3. Cross-compile `mihomo` for SR1010 (`CGO_ENABLED=0`, no ARMv8 Crypto Extensions required):
```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags "with_gvisor,zx279133" -trimpath -ldflags="-s -w" ./
```
