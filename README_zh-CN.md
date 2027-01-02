# Mihomo-ZTE — 中兴 ZX279132/279133 三擎硬件加速版 Clash.Meta 内核

<p align="left">
  <a href="README.md"><strong>English</strong></a> · <a href="README_zh-CN.md"><strong>简体中文</strong></a> · <a href="https://github.com/huah6571/zwrt-fpga-crypto-feed"><strong>⚡ ZWRT Artix-7 FPGA 主仓库与 6 机型固件下载</strong></a>
</p>

<p align="left">
  <img src="https://img.shields.io/badge/内核基线-Mihomo%20Meta%20v1.19.34-00b4f0?style=flat-square" alt="Mihomo">
  <img src="https://img.shields.io/badge/FPGA-Xilinx%20Artix--7%20XC7A100T%20(125MHz)-0084c7?style=flat-square" alt="FPGA">
  <img src="https://img.shields.io/badge/主控-ZTE%20ZX279132%20%2F%20ZX279133-10b981?style=flat-square" alt="SoC">
  <img src="https://img.shields.io/badge/硬件卸载-FPGA%20%2B%20BTTL%20SEC%20%2B%20NPU-6366f1?style=flat-square" alt="Offload">
</p>

`mihomo-zte` 是基于 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 深度定制的三擎硬件加速代理内核，专为运行 [ZWRT](https://github.com/fxfall/ZWRT) 系统的 **中兴 ZX279132 / ZX279133** 万兆光猫网关打造（支持 **中兴 G100、G7615 v1、G7615A、G301、HX5-FM1Pro 以及中移铁通 CMDC HX5-FM1Pro**）。

本内核内置 **`go-zx279133-sec`** 硬件加速调度层，可将 Shadowsocks / VMess / Trojan / TLS 1.3 等协议的 AEAD 加解密与 TUN 数据面转发同时卸载至主板上三颗独立的硬件硅片单元：

1. **Xilinx Artix-7 `XC7A100T` 独立 FPGA（`Mode B 0x88B5`，`/dev/zte-fpga-crypto`）**：
   - 通过主板内部 `2500BASE-X` (`fpga0`) 高速 SerDes 总线直连 125 MHz 硬件 AEAD 流水线。
   - `v3.0.0`（`0xa7e50005`）：升级 **2 MiB 仿 `io_uring` 无锁 `SQ/CQ` 共享内存环**（空载单包往返 **`3.72 µs`**、单包 MTU **`1,659 Mbps`**、内核 `arena_owner` 多进程独占保护）、**`QUIC 1-RTT`（`Hysteria2` / `TUIC v5`）RFC 9001 §5.4 包头掩码 + 包号还原 + AEAD 单趟一体化硬件卸载**（GSO 批吞吐 **`2,023 Mbps`** / 单趟 **`940 Mbps`**，完整兼容 §6.1 `KeyUpdate` 密钥轮转）、**`<= 512 B` 独立短包 VIP 硅片快车道** + 三级包长智能分流（`< 256 B` L1 栈内直算）、**片上 `XADC` 实时核心温度与三路电压遥测**、500 硬件密钥槽及 `64 KiB` 超大包续传。
   - 全硬件加速 **`ChaCha20-Poly1305`**、**`AES-128-GCM`** 与 **`AES-256-GCM`**，并支持在线热重载 FPGA 比特流时自动无缝回退软解密（0 断流）。
2. **中兴 BTTL SEC 硬件密码引擎（`/dev/zx279133-sec`）**：
   - 多 PD 独立硬件队列池（`PD1` / `PD2`）、1024 个持久硬件会话槽、防内存碎片自适应 DMA Arena（512MB 机型自动选用 `512 KiB` order-7，1GB 内存 G100 自动选用 `2 MiB`）、内核 `kTLS TX/RX` 卸载，并与 Artix-7 FPGA 按 **3:1 动态双擎协同分流** AES-GCM 流量。
3. **中兴 NPU 网络处理器（`/dev/nnp`）**：
   - 硬件 L3/NAT 流表直通同步、动态直连流硬件旁路卸载与 `utun` 极速收发快转。

---

## 实时硬件遥测接口（`GET /zxsec`）

`mihomo-zte` 在 REST 控制端口上暴露了实时硬件加速遥测接口（`http://127.0.0.1:9090/zxsec`），可直接被 **`luci-app-openclash-fpga`** 与 **`luci-app-prism`** 概览面板实时轮询展示：

```bash
curl -s http://127.0.0.1:9090/zxsec | jq .
```

可实时查看 FPGA 活跃密钥槽（`active_slots / 500`）、聚帧批次数、各算法（`aes_gcm`、`chacha20_poly1305`）收发硬件卸载字节与包长分布、BTTL SEC 活跃会话数（`active_sessions / 1024`）、kTLS 升级统计及 NPU 直连卸载计数。

---

## 环境变量与加速策略配置

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `PRISM_FPGA_OFFLOAD` / `ZXSEC_FPGA_OFFLOAD` | `auto` | `auto`：ChaCha20-Poly1305 全走 FPGA + AES-GCM 由 SEC 与 FPGA 双擎智能协同；`1` / `force`：强制全部 AEAD 优先走 FPGA；`0` / `off`：禁用 FPGA 仅用 BTTL SEC |
| `ZXSEC_OFFLOAD` | `1` | 启用（`1`）或禁用（`0`）`/dev/zx279133-sec` BTTL SEC 硬件加密 |
| `ZXSEC_KTLS` | `1` | 启用（`1`）或禁用（`0`）Linux 内核 TLS 1.3 `kTLS` 硬件套接字卸载 |
| `ZXSEC_ARENA_KIB` | 自动（`512` / `2048`） | 手动指定单队列 DMA 共享内存大小（KiB） |

> **只读命令行安全保护**：执行 `mihomo -v`（查版本）、`mihomo -t`（OpenClash 配置文件校验）或 `mihomo -h` 时会自动跳过硬件设备初始化，绝不抢占正在运行的主进程 PD 队列或覆盖 FPGA 0 号密钥槽。

---

## 交叉编译指南（`linux/arm64`）

需使用 **Go 1.26+** 工具链：

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -tags "with_gvisor" \
  -ldflags "-s -w -checklinkname=0 \
    -X 'github.com/metacubex/mihomo/constant.Version=v1.19.34-zxsec-fpga' \
    -X 'github.com/metacubex/mihomo/constant.BuildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)'" \
  -o mihomo .
```

## 配套仓库与完整固件下载

- **[`huah6571/zwrt-fpga-crypto-feed`](https://github.com/huah6571/zwrt-fpga-crypto-feed)** — 完整 FPGA SystemVerilog RTL 源码、`kmod-zte-fpga-accel` 驱动、`luci-app-openclash-fpga`、`luci-app-zte-fpga` 以及 **[6 款机型预编译完整刷机固件下载](https://github.com/huah6571/zwrt-fpga-crypto-feed/releases/latest)**。
- **[`huah6571/sing-box-zte`](https://github.com/huah6571/sing-box-zte)** — 配套三擎硬件加速版 `sing-box` 内核仓库。

## 开源协议

遵循上游 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 的 **GPL-3.0-or-later** 协议开源。