<div align="center">

# Dubhe

**基于 Rust 构建的单进程模块化多协议代理服务端内核**

[![CI](https://github.com/NyxAuden/Dubhe/actions/workflows/ci.yml/badge.svg)](https://github.com/NyxAuden/Dubhe/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-1.91%2B%20(Edition%202024)-dea584.svg)](rust-toolchain.toml)
[![Schema](https://img.shields.io/badge/Config%20Schema-v2-0ea5e9.svg)](docs/architecture.md)
[![License](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS-64748b.svg)](docs/reproducibility.md)
[![Control Plane](https://img.shields.io/badge/Control%20Plane-NyxAuden%2FDubhe--tui-4f46e5.svg)](https://github.com/NyxAuden/Dubhe-tui)

[概述与边界](#概述与设计边界) · [系统架构](#系统架构与工作区结构) · [协议与传输矩阵](#协议与传输能力矩阵) · [安装与构建](#安装与构建) · [快速开始与命令行](#快速开始与命令行参考) · [热更新与可观测性](#运行期语义与可观测性) · [质量保障](#质量保障与测试基线) · [安全与许可](#安全模型与许可证)

</div>

---

> [!NOTE]
> **版本定位与验收口径**：Dubhe 当前处于活跃开发阶段，不提供长期支持（LTS）分支或商业 SLA。项目坚持按证据分级公开能力状态：所有协议的第三方固定版本客户端互通结果、已知限制及适用边界均在 [服务端兼容矩阵](docs/compatibility-matrix.md) 与 [生产可用性评估](docs/production-readiness.md) 中逐项记录。

---

## 概述与设计边界

Dubhe 是一个面向服务端部署的独立代理内核，采用单一静态/原生可执行文件承接多种现代代理协议、正交传输层、加密安全层、路由分流引擎、加密 DNS 解析与运行期控制接口。

### 核心设计原则

1. **三层正交配置模型（Schema v2）**：将应用代理协议（`inbounds[].type` / `outbounds[].type`）、传输承载层（`transport`）与安全层（`security`：`tls` / `reality`）严格解耦，并通过 Cargo Feature 在编译期按需裁剪。
2. **默认失败关闭（Fail-Closed）**：配置加载阶段执行完整静态校验（协议/传输合法性、TLS/ECH/REALITY 凭据、路由引用与地理数据集）；无认证的 SOCKS5 / HTTP 入站默认拒绝非回环地址监听；REALITY 支持 `strict_fallback_sni` 阻止未认证的跨域名 SNI 回落。
3. **无外部进程编排**：核心协议栈、用户态 WireGuard（`smoltcp` + Noise_IKpsk2）、TLS/ECH/REALITY、地理规则匹配及 Admin API 均在单进程内原生实现，不封装外部代理内核子进程。

### 明确的非目标（Out of Scope）

以下能力不在 Dubhe 内核职责范围内（完整说明见 [开源补齐计划](docs/oss-checklist.md) 与 [试用边界](docs/trial-boundary.md)）：

- 终端桌面/移动客户端实现及内置 Web 运营面板（多节点管理、用户账期配额、多格式 URL 订阅与 WebUI/TUI 请使用官方配套控制面 [`NyxAuden/Dubhe-tui`](https://github.com/NyxAuden/Dubhe-tui)）；
- 系统级透明代理（TUN / TPROXY / Redirect）与出站 `BIND`；
- 运行时隐式兼容第三方配置格式（从 Xray 迁移需通过 `dubhe convert` 显式转换并拒绝静默丢弃未支持字段）；
- 官方 APT / DNF 软件源维护。

---

## 系统架构与工作区结构

### 数据面与控制面架构

```mermaid
flowchart LR
    CLIENTS["客户端生态<br/>Xray-core · sing-box · Mihomo/FlClash · Anywhere · WireGuard"]

    subgraph KERNEL["Dubhe 单进程内核 (Config Schema v2)"]
        direction LR
        IN["Inbounds (18 种协议)<br/>× Transport (7 具名 + raw)<br/>× Security (TLS / ECH / kTLS / REALITY)"]
        CORE["Sniffer (TLS / HTTP / QUIC)<br/>Router (GeoSite / GeoIP / MMDB / SRS)<br/>Admission · Per-User Stats & Quotas"]
        OUT["Outbounds (21 种类型)<br/>Direct / Reject · 16 代理协议 · Chaining<br/>selector · urltest · reverse"]
        AUX["Control & Services<br/>DNS (UDP/DoT/DoH) · Loopback Admin API<br/>Services (nw3_egress / reverse_bridge)"]
        IN --> CORE --> OUT
        CORE -.-> AUX
    end

    CLIENTS --> IN
    OUT --> UPSTREAM["Internet / Upstream Proxies<br/>(RFC 8305 Happy Eyeballs 双栈拨号)"]
```

### Cargo 工作区结构

仓库由根包 `dubhe` 与 8 个内部工作区 Crate 组成（全部采用 Rust Edition 2024、MSRV 1.91、`GPL-3.0-only`）：

| Crate | 路径 | 职责说明 |
| :--- | :--- | :--- |
| `dubhe` | `src/` | 服务端主程序、协议编解码、传输层、出站链、路由执行、热重载与回环 Admin API |
| `dubhe-config` | `crates/dubhe-config` | Configuration Schema v2 数据模型与静态失败关闭校验器 |
| `dubhe-core` | `crates/dubhe-core` | 协议无关原语：会话生命周期、地址抽象、准入/并发限流、遥测与用户会话撤销 |
| `dubhe-tls` | `crates/dubhe-tls` | TLS 1.2/1.3、受控记录层（Vision）、Linux kTLS、RFC 9849 服务端 ECH、REALITY（X25519 / X25519MLKEM768 / ML-DSA-65） |
| `dubhe-dns` | `crates/dubhe-dns` | 异步 DNS 解析器（UDP / DoT / DoH）、Singleflight 去重、乐观缓存与后缀树规则 |
| `dubhe-geo` | `crates/dubhe-geo` | 外部 GeoIP / GeoSite / MaxMind MMDB 与 sing-box 规则集源 JSON 匹配引擎 |
| `dubhe-mux` | `crates/dubhe-mux` | Xray Mux.Cool 帧编解码与多路复用会话原语 |
| `dubhe-wg` | `crates/dubhe-wg` | 纯用户态 WireGuard 服务端与客户端（`smoltcp` + Noise_IKpsk2 + AmneziaWG） |
| `dubhe-tools` | `crates/dubhe-tools` | 离线配置迁移（`convert`）与多客户端配置导出（`export`） |

> 仓库内另有 `vendor/nowhere`（Nowhere v3.6.2，`GPL-3.0-only`）与受控补丁目录 `vendor/`（详述见 [依赖基线](docs/dependency-baseline.md) 与 [THIRD-PARTY.md](THIRD-PARTY.md)）。

---

## 协议与传输能力矩阵

### 入站协议（18 种）

| 协议类型 (`type`) | 核心能力与支持边界 | 技术文档 |
| :--- | :--- | :--- |
| `vless` | XTLS Vision (`xtls-rprx-vision`)、VLESS Encryption (`mlkem768x25519plus`)、XUDP、Mux.Cool、Reverse；支持正交传输与 `tls` / `reality` | [vless-baseline.md](docs/vless-baseline.md) · [vless-encryption.md](docs/vless-encryption.md) |
| `vmess` | AEAD、XUDP、`packetaddr`、Mux.Cool；支持正交传输与 `tls` / `reality` | [vmess.md](docs/vmess.md) |
| `trojan` | TCP + UDP 转发；支持正交传输、`tls` / `reality` 与 RAW TLS `fallbacks` | [compatibility-matrix.md](docs/compatibility-matrix.md) |
| `shadowsocks` | AEAD 2017（`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305`）与 AEAD 2022（含 AES-128/256 单层 EIH 多用户） | [shadowsocks.md](docs/shadowsocks.md) |
| `hysteria2` | QUIC / HTTP3、Salamander 与 Gecko 混淆、Brutal / BBR 拥塞控制档位、Masquerade（`string` / `file` / `proxy`）、TLS ECH | [hysteria2.md](docs/hysteria2.md) |
| `tuic` | TUIC v5 over QUIC、`cubic` / `new_reno` / `bbr` 拥塞控制、显式 `0-RTT`、自定义 ALPN、TLS ECH | [tuic.md](docs/tuic.md) |
| `anytls` | Padding Scheme 协商、空闲会话池、多用户鉴权、RAW TLS `fallbacks`、TLS ECH、Linux kTLS | [anytls.md](docs/anytls.md) |
| `snell` | Snell v4 / v5（支持 `http` / `tls` 混淆）、Snell v6（`default` / `unshaped` / `unsafe-raw` 模式与按用户 `userkey`） | [snell.md](docs/snell.md) |
| `shadowtls` | ShadowTLS v3、`strict_mode`、SNI 映射与 `wildcard_sni`；`detour` 仅支持同配置内明文 TCP 入站（`shadowsocks` / `snell` / `socks5` / `http` / `mixed` / 明文 `vmess`） | [shadowtls.md](docs/shadowtls.md) |
| `naive` | HTTP/1.1（可选 `h1_padding` + UoT）、HTTP/2、HTTP/3 (QUIC)、TLS ECH、Linux kTLS | [naive-h3-development.md](docs/naive-h3-development.md) |
| `trusttunnel` | HTTP/2 over TLS 与同端口 HTTP/3 (QUIC) CONNECT、`_udp2` 四元组多路复用 UDP、`_check` 探活、TLS ECH、Linux kTLS、官方 `tt://` Deep Link 导出 | [trusttunnel.md](docs/trusttunnel.md) |
| `sudoku` | 4×4 数独表低熵 / ASCII / 自定义布局混淆、Ed25519 分裂私钥、KIP + AEAD 记录层、PackedDownlink、UoT UDP、Multiplex、HTTPMask（`legacy`/`stream`/`poll`/`auto`/`ws`）与主动探测回落 | [sudoku.md](docs/sudoku.md) |
| `wireguard` | 纯用户态 `smoltcp` + Noise_IKpsk2，零内核 TUN 依赖；支持 AmneziaWG（AWG v1.0 / v1.5 / v2.0）混淆参数 | [wireguard-server.md](docs/wireguard-server.md) |
| `nw3` | Nowhere v3.6.2 Portal（Morph `grade` / `cipher`）；`out: "direct"` 默认经内置回环中继进入 `route`/`limits`/`/stats`<sup>1</sup> | [nw3.md](docs/nw3.md) |
| `socks5` | CONNECT、UDP ASSOCIATE、BIND；支持用户名密码认证 | [usage.md](docs/usage.md) |
| `http` | HTTP/1.1 CONNECT 与普通代理、HTTP/2 over TLS、可选 Basic 认证与 TLS ECH / kTLS | [http.md](docs/http.md) |
| `mixed` | 同端口自动识别 SOCKS5 与 HTTP，支持可选 TLS ECH / kTLS | [usage.md](docs/usage.md) |
| `dokodemo-door` | 固定目标 TCP / UDP / TCP+UDP 端口转发，支持首包嗅探 | [dokodemo.md](docs/dokodemo.md) |

<sup>1</sup> 当 `nw3` Portal 使用 `out: "egress"`、显式外部 SOCKS5 上游或顶层 `nw3_egress` 后台服务时，流量由 Nowhere 自行直出，不经内核 `route`/`limits`/`/stats`（且在存在非空 `route.rules` 时触发失败关闭）；详见 [docs/nw3.md](docs/nw3.md)。

### 正交传输层、安全扩展与出站类型

| 维度 | 完整清单与约束说明 |
| :--- | :--- |
| **入站传输层**（7 种具名 + 隐式 `raw` TCP = 8 种承载） | `raw`（默认 TCP）、`ws`（含 early data）、`grpc`（单流/多流）、`xhttp`（H1 / H2 / H3；`stream-one` / `stream-up` / `packet-up` / `auto`）、`httpupgrade`、`kcp`（mKCP over UDP）、`http`（V2Ray H2）、`quic`（V2Ray QUIC） |
| **出站传输层**（6 种具名 + 隐式 `raw` TCP = 7 种承载） | `raw`、`ws`、`grpc`、`httpupgrade`、`xhttp`（含 `download_settings`）、`kcp`、`quic`（不含 V2Ray `http` 出站） |
| **TLS / ECH / kTLS / REALITY** | - **TLS 1.2/1.3**（`rustls` + `aws-lc-rs`），支持 `SIGHUP` 热轮换<br>- **RFC 9849 服务端 ECH**：支持 `previous_keys` 平滑轮换与 `dubhe ech-keygen`<br>- **Linux kTLS**（`kernel_tx`/`kernel_rx`）：仅适用于非 RAW-VLESS、非 NW3 的 TCP+TLS 入站<br>- **REALITY**：支持 `X25519` + 后量子混合 `X25519MLKEM768`、可选 **ML-DSA-65** 签名校验与 `strict_fallback_sni`；仅支持 `raw`、`grpc` 与非 H3 `xhttp`<br>- **明文 `fallbacks`**：仅适用于 RAW TCP + TLS 的 `vless` / `trojan` / `anytls`（不与 Vision、VLESS Encryption 或 REALITY 混用） |
| **出站类型（21 种）** | - **内建（2）**：`direct`（支持 `bind_address` / Linux `IP_BIND_ADDRESS_NO_PORT`）、`reject`<br>- **代理协议（16）**：`socks5`、`http`、`vless`、`vmess`、`trojan`、`shadowsocks`、`anytls`、`snell`、`naive`、`trusttunnel`、`sudoku`、`shadowtls`、`hysteria2`、`tuic`、`nw3-vector`、`wireguard`（单/多 peer LPM 路由）<br>- **策略与反向（3）**：`selector`、`urltest`、`reverse`（反向 Mux Portal）<br>- **多跳链式出站（`via`）**：支持 TCP 代理出站链式串联（不含 UDP 底层出站） |
| **后台服务（2 种）** | 顶层 `services` 支持 `nw3_egress` 与 `reverse_bridge`（`dns` 与 `api` 为独立顶层配置段） |
| **路由、嗅探与 DNS** | 首包嗅探（多记录 TLS / HTTP / RFC 9000 QUIC）、外部地理数据集（`geosite:` / `geoip:` / `mmdb:` / `rule_set:`）、加密 DNS（UDP / DoT / DoH + Singleflight + 乐观缓存）、PROXY Protocol v1/v2、RFC 8305 Happy Eyeballs 双栈竞速 |

### 能力证据分级口径

| 级别 | 判定标准 |
| :--- | :--- |
| **已验收** | 固定版本第三方参考客户端自动化互通测试全绿，方向、业务载荷、负向用例及构建环境均可复现 |
| **已实现待验收** | 核心逻辑与本机闭环测试通过，尚待补齐第三方固定版本客户端自动化互通证据 |
| **实验** | 依赖上游实验规范或存在契约变更可能，详述见 [experimental.md](docs/experimental.md) |

---

## 安装与构建

### 环境要求

- **操作系统**：Linux（`x86_64` / `aarch64`，推荐内核 ≥ 5.10 以使用 kTLS 与 `SO_REUSEPORT`）或 macOS（`aarch64`）
- **编译工具链**：Rust **1.91.0+**（Edition 2024，版本由 [`rust-toolchain.toml`](rust-toolchain.toml) 锁定）

### 方式一：预构建发布包

从 GitHub Releases 下载对应架构的归档包（附带 `dubhe.sha256`、`LICENSE`、`NOTICE`、`THIRD-PARTY.md`、`licenses/`、`systemd/dubhe.service` 与示例配置）：

```bash
sha256sum -c dubhe.sha256
tar -xzf dubhe-*.tar.gz
./dubhe version
```

### 方式二：容器镜像

仓库包含多阶段构建 [`Dockerfile`](Dockerfile)，并由 [`.github/workflows/container.yml`](.github/workflows/container.yml) 在版本标签发布时推送至 GHCR（`ghcr.io/nyxauden/dubhe`）：

```bash
docker build -t dubhe:local .
docker run --rm -v /etc/dubhe:/etc/dubhe:ro dubhe:local check -c /etc/dubhe/config.json
```

### 方式三：从源码构建

```bash
git clone https://github.com/NyxAuden/Dubhe.git
cd Dubhe
cargo build --locked --release --bin dubhe
```

**按 Feature 裁剪构建**：默认构建启用全部 20 个生产 Feature；如需精简二进制，可使用 `--no-default-features` 按需组合：

```bash
# 仅启用基础入站（SOCKS5 / HTTP / Mixed / Dokodemo-door）
cargo build --locked --release --bin dubhe --no-default-features --features standard

# 仅启用 AnyTLS + Hysteria2 + 导出工具
cargo build --locked --release --bin dubhe --no-default-features --features standard,anytls,hysteria2,tools
```

---

## 快速开始与命令行参考

### 最小本地验证

```bash
./target/release/dubhe version
./target/release/dubhe check -c examples/socks5.json
./target/release/dubhe run   -c examples/socks5.json
```

> `examples/` 目录提供 **63 个**配置模板（其中 8 个无需外部证书或占位符即可直接通过 `dubhe check`，其余模板用于演示证书、地理数据、REALITY、ECH 及策略组配置，部署至公网前必须替换其中的凭据与路径占位符）。

### 命令行子命令（8 项）

| 子命令 | 说明 | 所需 Feature |
| :--- | :--- | :--- |
| `dubhe check -c <config>` | 校验配置 Schema v2、凭据资产、地理数据集与路由编译 | 默认内置 |
| `dubhe run -c <config>` | 启动服务端内核，处理优雅停机与热重载信号 | 默认内置 |
| `dubhe export -c <config> --host <host> -o <dir> [--target all\|xray\|sing-box\|mihomo\|anywhere] [--force]` | 从服务端配置导出客户端配置（产物权限自动设为 `0600`） | `tools` |
| `dubhe convert --from xray --input <in> --output <out>` | 从 Xray JSON 显式迁移至 Dubhe Schema v2（拒绝静默丢弃字段） | `tools` |
| `dubhe ech-keygen --public-name <domain> [--config-id <u8>]` | 生成 RFC 9849 ECH HPKE 密钥对与 `ECHConfigList` | 默认内置 |
| `dubhe mldsa65-keygen` | 生成 REALITY ML-DSA-65 服务端种子与客户端校验公钥 | 默认内置 |
| `dubhe sudoku-keygen [--split-from <master_key>]` | 生成 Sudoku Ed25519 主密钥、服务端公钥与客户端分裂私钥 | `sudoku` |
| `dubhe version` | 输出构建版本与启用的编译期 Feature 列表 | 默认内置 |

### 生产配置示例：REALITY 防回源探测 (`strict_fallback_sni`)

<details>
<summary>展开查看 VLESS + REALITY 生产级入站片段</summary>

```json
{
  "type": "vless",
  "tag": "vless-reality-443",
  "listen": "[::]:443",
  "users": [
    {
      "name": "alice",
      "uuid": "00112233-4455-6677-8899-aabbccddeeff",
      "flow": "xtls-rprx-vision"
    }
  ],
  "security": {
    "type": "reality",
    "target": { "host": "www.openssl.org", "port": 443 },
    "private_key": "<base64url-x25519-private-key>",
    "server_names": ["www.openssl.org"],
    "short_ids": ["01020304"],
    "strict_fallback_sni": true
  }
}
```

- `strict_fallback_sni: true`：仅允许 ClientHello SNI 命中 `server_names` 的未认证流量回落至 `target`，其他任意 SNI 在拨号上游前直接拒绝，避免第三方利用服务端回落路径进行未授权代理或回源探测。
- 若使用 RAW TLS `fallbacks`，回放内容为 TLS 解密后的明文流，目标仅可指向接受明文流量的本地服务（如本地 HTTP 伪装站点、Unix Domain Socket 或明文代理端口）。

</details>

### 客户端导出与上游迁移

```bash
# 从 Xray 配置迁移并校验
dubhe convert --from xray --input xray-config.json --output dubhe.json
dubhe check -c dubhe.json

# 导出多客户端配置（支持 xray / sing-box / mihomo / anywhere）
dubhe export -c dubhe.json --host node.example.com -o ./client

# 使用固定版本参考客户端内核验证导出产物语法
python3 tools/fetch_reference_clients.py
python3 tools/verify_export.py ./client
```

---

## 运行期语义与可观测性

- **优雅停机（`SIGINT` / `SIGTERM`）**：停止接收新连接并在 `limits.shutdown_timeout_ms` 期限内排空存量连接，超时后强制回收。
- **热重载与零中断轮换（Unix `SIGHUP`）**：
  - 配置文件内容未变化时，原地热轮换磁盘上的 TLS 证书与 ECH 密钥，不中断存量连接；
  - 监听集合未变化时，原子热更新路由规则、出站、用户列表、DNS、资源限额与证书/ECH 资产；
  - 监听集合变化时，在 Linux 上借助 `SO_REUSEPORT` 执行重叠监听平滑切换。
- **回环 Admin API 与指标**：支持配置仅监听回环地址的 Bearer 认证管理 API，提供实时连接列表/按 ID 或按用户强制断连、按用户累计流量查询/软限额下发/计数器重置及 `/status`、`/stats`、`/healthz`（完整契约见 [docs/api.md](docs/api.md)）。
- **配套多节点控制面**：如需集中管理多台 Dubhe 节点、持久化流量账本、WebUI / TUI 控制台及多客户端 URL 订阅服务，请参考 **[NyxAuden/Dubhe-tui](https://github.com/NyxAuden/Dubhe-tui)**。

---

## 质量保障与测试基线

本地执行完整质量门槛（与 [`tools/ci.sh`](tools/ci.sh) 对齐）：

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo deny check
```

### 持续集成覆盖（[`.github/workflows/ci.yml`](.github/workflows/ci.yml)）

- **跨平台构建与测试**：`ubuntu-24.04`（x86_64）、`ubuntu-24.04-arm`（aarch64）、`macos-15`（aarch64），运行 11 个集成测试套件及全量单元测试；
- **裁剪矩阵与最新稳定版检查**：`--no-default-features`、`standard`、`fuzzing`、8 个独立工作区 Crate 测试与 `+stable` Clippy；
- **供应链与脚本审计**：`cargo-deny 0.20.2`（漏洞公告、许可证、禁用依赖与源白名单）与脚本静态守卫；
- **地理数据、模糊测试与参考客户端互通**：真实 GeoIP/GeoSite 集成测试、20 个 `cargo-fuzz` 协议解析目标（定期/手动触发）以及固定版本 Xray / sing-box / Mihomo 客户端互通验证。

---

## 安全模型与许可证

- **威胁模型与失败关闭清单**：详见 [docs/threat-model.md](docs/threat-model.md) 与 [docs/fail-closed-matrix.md](docs/fail-closed-matrix.md)。
- **安全漏洞披露**：如发现安全隐患，请**勿**公开提交 Issue，请严格按照 [SECURITY.md](SECURITY.md) 指引私密报告。
- **许可证**：本项目整体以 **[GNU General Public License v3.0 only (GPL-3.0-only)](LICENSE)** 许可发布（详见 [NOTICE](NOTICE) 与 [THIRD-PARTY.md](THIRD-PARTY.md)）。因 NW3 Portal/Egress 模块集成了采用 GPL-3.0-only 许可的 [Nowhere](https://github.com/NodePassProject/Nowhere)（vendored 版本 **v3.6.2**），整个项目及二次分发产物均须遵守 GPL-3.0-only 条款并保留完整许可与版权声明。

---

## 文档索引

| 分类 | 文档链接 |
| :--- | :--- |
| **入门、架构与配置** | [构建与运行指南](docs/usage.md) · [架构概览](docs/architecture.md) · [Xray 迁移指南](docs/migration.md) · [地理数据集](docs/geo.md) · [出站与策略组](docs/outbound.md) · [常见问题](docs/faq.md) · [术语表](CONTEXT.md) |
| **协议与传输规范** | [VLESS 基线](docs/vless-baseline.md) · [VLESS Encryption](docs/vless-encryption.md) · [VMess](docs/vmess.md) · [Shadowsocks](docs/shadowsocks.md) · [Hysteria2](docs/hysteria2.md) · [TUIC](docs/tuic.md) · [AnyTLS](docs/anytls.md) · [Snell](docs/snell.md) · [ShadowTLS](docs/shadowtls.md) · [Naive H3](docs/naive-h3-development.md) · [WireGuard](docs/wireguard-server.md) · [NW3](docs/nw3.md) · [REALITY](docs/reality.md) · [XHTTP](docs/xhttp.md) · [Fallbacks](docs/fallback.md) |
| **状态与验证证据** | [服务端兼容矩阵](docs/compatibility-matrix.md) · [实验能力清单](docs/experimental.md) · [生产可用性评估](docs/production-readiness.md) · [参考客户端互通](docs/reference-clients.md) · [上游事实核对](docs/upstream-facts.md) · [协议归属](docs/protocol-ownership.md) |
| **安全、运维与合规** | [威胁模型](docs/threat-model.md) · [失败关闭矩阵](docs/fail-closed-matrix.md) · [运维基线](docs/operations.md) · [Admin API 契约](docs/api.md) · [模糊测试](docs/fuzzing.md) · [可复现构建](docs/reproducibility.md) · [依赖基线](docs/dependency-baseline.md) · [SBOM](docs/sbom.md) |
