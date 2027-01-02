# Mihomo-ZTE — Triple-Engine Hardware-Accelerated Clash.Meta Core

<p align="left">
  <a href="README.md"><strong>English</strong></a> · <a href="README_zh-CN.md"><strong>简体中文</strong></a> · <a href="https://github.com/huah6571/zwrt-fpga-crypto-feed"><strong>⚡ ZWRT Artix-7 FPGA Feed & Firmware</strong></a>
</p>

<p align="left">
  <img src="https://img.shields.io/badge/Core-Mihomo%20Meta%20v1.19.34-00b4f0?style=flat-square" alt="Mihomo">
  <img src="https://img.shields.io/badge/FPGA-Xilinx%20Artix--7%20XC7A100T%20(125MHz)-0084c7?style=flat-square" alt="FPGA">
  <img src="https://img.shields.io/badge/SoC-ZTE%20ZX279132%20%2F%20ZX279133-10b981?style=flat-square" alt="SoC">
  <img src="https://img.shields.io/badge/Offload-FPGA%20%2B%20BTTL%20SEC%20%2B%20NPU-6366f1?style=flat-square" alt="Offload">
</p>

`mihomo-zte` is a hardware-accelerated fork of [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) engineered specifically for **ZTE ZX279132 / ZX279133** ARM64 10G PON gateways running [ZWRT](https://github.com/fxfall/ZWRT) (such as **ZTE ZXHN G100, G7615 v1, G7615A, G301, HX5-FM1Pro, and CMDC HX5-FM1Pro**).

It integrates the **`go-zx279133-sec`** Triple-Engine Hardware Acceleration SDK to offload Shadowsocks / VMess / Trojan / TLS 1.3 AEAD encryption & decryption and TUN packet forwarding across three onboard silicon blocks simultaneously:

1. **Xilinx Artix-7 `XC7A100T` FPGA (`Mode B 0x88B5`, `/dev/zte-fpga-crypto`)**:
   - 125 MHz hardware AEAD pipeline connected over the internal 2500BASE-X (`fpga0`) SerDes link.
   - `v3.0.0` (`0xa7e50005`): `io_uring`-style **2 MiB Lockless `SQ/CQ` Shared-Memory Ring** (`3.72 µs` single-packet latency, `1,659 Mbps` single-MTU, exclusive multi-process `arena_owner` guard), **Single-Pass RFC 9001 §5.4 `QUIC 1-RTT` (`Hysteria2` / `TUIC v5`) Header Protection + Packet-Number Decode + AEAD** (`2,023 Mbps` GSO / `940 Mbps` single-pass, constant-HP across §6.1 KeyUpdate), **Silicon Short-Packet VIP Express Lane (`<= 512 B`)**, Size-Aware 3-Tier Routing (`< 256 B` L1 bypass), **On-Die `XADC` Temperature & 3-Rail Voltage Telemetry**, 500 BRAM key slots, and up to `64 KiB` multi-fragment continuation.
   - Full hardware offload for **`ChaCha20-Poly1305`**, **`AES-128-GCM`**, and **`AES-256-GCM`**, with hitless software AEAD fallback during live FPGA bitstream hot-reloads.
2. **ZTE BTTL SEC Crypto Engine (`/dev/zx279133-sec`)**:
   - Dedicated multi-PD hardware queue pool (`PD1` / `PD2`), 1024 persistent hardware session slots, fragmentation-safe DMA arena sizing (`512 KiB` order-7 on 512 MB RAM routers, `2 MiB` on 1 GB RAM routers), kernel `kTLS TX/RX` offload, and dynamic **3:1 dual-engine load balancing** alongside the Artix-7 FPGA.
3. **ZTE NPU Network Processor (`/dev/nnp`)**:
   - Hardware L3/NAT flowtable synchronization, dynamic direct-flow offloading, and `utun` fast-path packet forwarding.

---

## Live Hardware Telemetry (`GET /zxsec`)

`mihomo-zte` exposes a real-time hardware telemetry endpoint on the Clash REST controller (`http://127.0.0.1:9090/zxsec`), consumed directly by **`luci-app-openclash-fpga`** and **`luci-app-prism`**:

```bash
curl -s http://127.0.0.1:9090/zxsec | jq .
```

Reports live active FPGA key slots (`active_slots / 500`), coalesced Mode B batches, per-cipher (`aes_gcm`, `chacha20_poly1305`) TX/RX hardware byte & packet buckets, BTTL SEC active sessions (`active_sessions / 1024`), kTLS upgrade counters, and NPU direct-offload LRU statistics.

---

## Environment Variables & Tuning

| Variable | Default | Description |
|---|---|---|
| `PRISM_FPGA_OFFLOAD` / `ZXSEC_FPGA_OFFLOAD` | `auto` | `auto`: ChaCha20-Poly1305 on FPGA + 3:1 SEC/FPGA load-sharing for AES-GCM; `1` / `force`: prefer FPGA for all AEAD; `0` / `off`: disable FPGA and use BTTL SEC only |
| `ZXSEC_OFFLOAD` | `1` | Enable (`1`) or disable (`0`) `/dev/zx279133-sec` BTTL SEC hardware engine |
| `ZXSEC_KTLS` | `1` | Enable (`1`) or disable (`0`) kernel TLS 1.3 `kTLS` socket offload |
| `ZXSEC_ARENA_KIB` | Auto (`512` / `2048`) | Override per-queue DMA Arena size in KiB (`512` on 512 MB routers, `2048` on 1 GB G100) |

> **Read-Only CLI Safety**: Invoking `mihomo -v`, `mihomo -t` (config test), or `mihomo -h` automatically skips opening `/dev/zx279133-sec` and `/dev/zte-fpga-crypto` so config validation never disturbs an active daemon's hardware queues or key slots.

---

## Cross-Compiling for ZWRT (`linux/arm64`)

Requires **Go 1.26+**:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -tags "with_gvisor" \
  -ldflags "-s -w -checklinkname=0 \
    -X 'github.com/metacubex/mihomo/constant.Version=v1.19.34-zxsec-fpga' \
    -X 'github.com/metacubex/mihomo/constant.BuildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)'" \
  -o mihomo .
```

## Companion Repositories & Firmware

- **[`huah6571/zwrt-fpga-crypto-feed`](https://github.com/huah6571/zwrt-fpga-crypto-feed)** — Complete FPGA SystemVerilog RTL, `kmod-zte-fpga-accel` driver, `luci-app-openclash-fpga`, `luci-app-zte-fpga`, and **[6-Board Prebuilt ZWRT Firmware Releases](https://github.com/huah6571/zwrt-fpga-crypto-feed/releases/latest)**.
- **[`huah6571/sing-box-zte`](https://github.com/huah6571/sing-box-zte)** — Companion Triple-Engine hardware-accelerated `sing-box` core.

## License

Released under **GPL-3.0-or-later**, consistent with upstream [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo).