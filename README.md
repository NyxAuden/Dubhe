<div align="center">

# Dubhe

**高性能 Rust 单进程多协议代理服务端内核**

*One Rust binary, one clean orthogonal schema, all modern proxy protocols — built for Clash / Mihomo, sing-box, Xray & Anywhere clients.*

[![CI](https://github.com/NyxAuden/Dubhe/actions/workflows/ci.yml/badge.svg)](https://github.com/NyxAuden/Dubhe/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.91%2B-orange.svg?logo=rust)](rust-toolchain.toml)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS-lightgrey.svg)](docs/reproducibility.md)
[![Companion Panel](https://img.shields.io/badge/panel-dubhe--tui-7c3aed.svg)](https://github.com/NyxAuden/dubhe-tui)

[核心特性](#核心特性) · [架构概览](#架构概览) · [协议矩阵](#协议与传输矩阵) · [快速开始](#快速开始) · [迁移与导出](#客户端导出与上游迁移) · [文档索引](#文档索引)

</div>

---

> [!NOTE]
> **开发状态与证据口径**：Dubhe 当前为活跃开发版本（非长期支持发行版）。本项目拒绝笼统的「全支持」声明，每项协议的第三方客户端互通证据与验收边界均在 [兼容矩阵](docs/compatibility-matrix.md) 与 [生产可用性评估](docs/production-readiness.md) 中逐项公开。

## 核心特性

- **单进程替代多内核并列部署** — 一台服务器仅需维护一个低内存占用的 Rust 进程，原生承接 VLESS / Trojan / VMess / Shadowsocks 2022 / Hysteria2 / TUIC v5 / AnyTLS / Snell v4–v6 / ShadowTLS v3 / NaiveProxy / WireGuard / Nowhere NW3 等 16 种入站协议。
- **Schema v2 三层正交架构** — 彻底解耦 `protocol`（纯协议）× `transport`（7 种传输层）× `security`（`tls` / `reality`），编译期按 Feature 裁剪模块，未启用协议不进入最终二进制。
- **深度 REALITY 与现代抗封锁加固** — 原生支持 REALITY（兼容纯 `X25519` 与 `X25519MLKEM768` 混合握手、可选 `ML-DSA-65` 证书校验）、`strict_fallback_sni` 服务端防偷流量与防回源暴露守卫（无需绕道 `dokodemo-door`）、VLESS Encryption、XHTTP（H1/H2/H3）、Hysteria2 Salamander/Gecko 混淆及 Nowhere NW3 v3.6 Morph。
- **生产级热更新与精细观测** — 内置回环 Admin API 与 `SIGHUP` 零中断证书轮换、Linux 重叠监听热重载、按用户实时流量统计与软限额、RFC 8305 Happy Eyeballs 双栈竞速拨号，以及多记录 TLS / RFC 9000 QUIC 首包嗅探。
- **配套工具链与多节点控制面** — 内置 `dubhe export`（导出并校验 Xray / sing-box / Mihomo / Anywhere 配置）与 `dubhe convert`（Xray / sing-box 配置迁移）；需要多节点管理、URL 订阅、账期配额与终端 TUI 请搭配官方配套项目 **[`dubhe-tui`](https://github.com/NyxAuden/dubhe-tui)**。

---

## 架构概览

```mermaid
flowchart LR
    subgraph Clients["客户端生态"]
        C1["FlClash / Mihomo / Clash Verge"]
        C2["sing-box 1.12+"]
        C3["Xray-core / v2rayN"]
        C4["Anywhere / Shadowrocket"]
    end

    subgraph Dubhe["Dubhe 单进程内核 (Schema v2)"]
        direction LR
        IN["Inbounds (16 协议)<br/>× Transport (7 承载)<br/>× Security (TLS / REALITY / kTLS)"]
        CORE["Sniffer (TLS/HTTP/QUIC)<br/>+ Router (GeoSite / GeoIP / SRS)<br/>+ Per-User Stats & Quotas"]
        OUT["Outbounds (16 协议 / 链式)<br/>+ selector / urltest / reverse<br/>+ Services (DNS / Admin API)"]
        IN --> CORE --> OUT
    end

    Clients --> IN
    OUT --> NET["Internet / Upstream<br/>(Happy Eyeballs IPv4/IPv6)"]
```

**明确的设计边界**：
- **专注服务端**：不开发终端客户端、不内置 Web 运营面板、不包装其他内核子进程。
- **清晰的配置契约**：运行时仅维护统一的 Schema v2，从 Xray / sing-box 迁移由独立命令 `dubhe convert` 显式完成并拒绝静默丢弃字段。
- **明确不做**：系统级 TUN / TPROXY / Redirect 透明代理、出站 `BIND`、官方 APT/DNF 源与 LTS 分支（详述见 [开源补齐计划](docs/oss-checklist.md)）。

---

## 协议与传输矩阵

### 入站协议（16 种）

| 协议 | 关键能力与正交组合 | 文档 |
| :--- | :--- | :--- |
| **VLESS** | Vision · VLESS Encryption · XUDP · 正交搭配 7 种 `transport` 与 `tls` / `reality` | [vless.md](docs/vless.md) |
| **VMess** | AEAD · XUDP · `packetaddr` · 正交搭配 `transport` 与 `security` | [vmess.md](docs/vmess.md) |
| **Trojan** | 正交搭配 `transport`、`tls` / `reality` 与 `fallbacks` | [compatibility-matrix.md](docs/compatibility-matrix.md) |
| **Shadowsocks** | AEAD 2017 · AEAD 2022（含单层 EIH 多用户） | [shadowsocks.md](docs/shadowsocks.md) |
| **Hysteria2** | QUIC / HTTP3 · Salamander & Gecko 混淆 · Brutal / BBR 档位 · Masquerade | [hysteria2.md](docs/hysteria2.md) |
| **TUIC v5** | QUIC · `cubic` / `new_reno` / `bbr` 拥塞控制 · 显式 `0-RTT` | [tuic.md](docs/tuic.md) |
| **AnyTLS** | Padding scheme 协商 · 空闲会话池 · 多用户鉴权 | [anytls.md](docs/anytls.md) |
| **Snell** | v4 / v5（obfs）· v6（`default` / `shaped` / `unshaped` / `unsafe-raw`） | [snell.md](docs/snell.md) |
| **ShadowTLS** | v3 · 严格模式 · SNI 映射与 Wildcard SNI · 任意内层 `detour` | [shadowtls.md](docs/shadowtls.md) |
| **NaiveProxy** | HTTP/1.1 · HTTP/2 · HTTP/3（QUIC）· Padding 层 | [naive-h3-development.md](docs/naive-h3-development.md) |
| **WireGuard** | 纯用户态 `smoltcp` 协议栈 + 原生 Noise_IKpsk2，零内核 TUN 依赖 | [wireguard-server.md](docs/wireguard-server.md) |
| **Nowhere NW3** | v3.6.1 Portal（Morph `grade`/`cipher`、`direct`/`egress`/SOCKS5 独立出口）* | [nw3.md](docs/nw3.md) |
| **通用入站** | SOCKS5（CONNECT / UDP / BIND）· HTTP · Mixed · `dokodemo-door` | [dokodemo.md](docs/dokodemo.md) |

> *注：NW3 Portal 自行管理出站，不经本内核 `route` / `reject` / 用户统计与限额，详见 [docs/nw3.md](docs/nw3.md)。

### 正交传输、安全与出站

- **正交传输层（7 种）**：`raw` (TCP) · `ws` · `grpc`（单流/多流）· `xhttp`（H1 / H2 / H3）· `httpupgrade` · `kcp`（mKCP）· `http`（V2Ray H2）· `quic`
- **安全与扩展**：TLS 1.2/1.3 · `kTLS`（`kernel_tx`/`kernel_rx`）· REALITY（`X25519` + `X25519MLKEM768`、`ML-DSA-65`、`strict_fallback_sni`）· Vision · Mux.Cool · UoT v1/v2 · PROXY Protocol v1/v2 · `fallbacks`
- **出站与策略组**：SOCKS5 · HTTP CONNECT · VLESS · VMess · Trojan · Shadowsocks · AnyTLS · Snell · Naive · ShadowTLS detour · Hysteria2 · TUIC · WireGuard · NW3 Vector · `selector` · `urltest` · `reverse`（反向 Mux Portal），支持多跳链式出站。

### 证据分级口径

| 等级 | 判定标准 |
| :--- | :--- |
| **已验收** | 六列全绿：固定版本官方客户端互通测试、方向、业务载荷、负向用例、平台与构建均可自动复现 |
| **已实现待验收** | 代码完成且本机回环测试通过，尚缺第三方固定版本客户端自动化互通证据 |
| **实验** | 上游规范仍处于实验阶段或存在破坏性变更可能 |

当前 Trojan / VLESS（含 XUDP）/ Shadowsocks 已具备 `tests/reference_clients.rs` 可复现的第三方客户端互通测试，其余协议进度见 [docs/compatibility-matrix.md](docs/compatibility-matrix.md)。

---

## 快速开始

### 从源码构建

需要 Rust **1.91.0+**（见 [`rust-toolchain.toml`](rust-toolchain.toml)）：

```bash
git clone https://github.com/NyxAuden/Dubhe.git
cd Dubhe
cargo build --locked --release --bin dubhe

./target/release/dubhe version
./target/release/dubhe check -c examples/socks5.json
./target/release/dubhe run   -c examples/socks5.json
```

> `examples/` 内置 58 个配置模板，其中 18 个可直接 `dubhe check` 通过；含证书路径或凭据占位符的模板请先替换为真实值再用于公网。

### 从发布包运行

解压发布包后即可直接运行（包内附带 `NOTICE`、`LICENSE`、`THIRD-PARTY.md`、`licenses/`、`examples/socks5.json` 与 `systemd/dubhe.service`，二次分发请遵循 GPL-3.0 保留全部许可文件）：

```bash
./dubhe version
./dubhe check -c /etc/dubhe/config.json
./dubhe run   -c /etc/dubhe/config.json
```

**运行期信号语义**：`Ctrl+C` / `SIGTERM` 触发有期限连接排空；Unix 下 `SIGHUP` 在配置未变时原地热轮换 TLS 证书，不断开存量连接。

<details>
<summary><b>展开查看：REALITY 防偷流量 (<code>strict_fallback_sni</code>) 与 <code>fallbacks</code> 配置示例</b></summary>

```json
{
  "type": "vless",
  "tag": "reality-443",
  "listen": "[::]:443",
  "users": [
    { "name": "alice", "uuid": "00112233-4455-6677-8899-aabbccddeeff", "flow": "xtls-rprx-vision" }
  ],
  "security": {
    "type": "reality",
    "target": { "host": "www.openssl.org", "port": 443 },
    "private_key": "<base64url-private-key>",
    "server_names": ["www.openssl.org"],
    "short_ids": ["01020304"],
    "strict_fallback_sni": true
  }
}
```

- `strict_fallback_sni: true`：仅允许 SNI 命中 `server_names` 的未认证连接回落到 `target`，任意外部恶意 SNI（如 CF 隧道偷流量 / Issue #5807 回源探测）在拨号上游前直接拒绝。
- **明文 `fallbacks` 说明**：`fallbacks` 回放的是 TLS 解密后的明文，仅可指向接受明文的本机入口（如 `http` / `mixed` / `socks5` / 普通 Web / Unix Socket），不可指向另一个 TLS 入口。

</details>

---

## 客户端导出与上游迁移

### 生成并校验多客户端配置 (`dubhe export`)

```bash
# 首次：拉取固定版本的官方参考客户端用于校验
python3 tools/fetch_reference_clients.py

# 一键导出 Xray / sing-box / Mihomo / Anywhere AJSON
dubhe export -c config.json --host example.com -o ./client

# 使用真实客户端内核校验导出产物 (xray run -test / sing-box check / mihomo -t)
python3 tools/verify_export.py ./client
```

### 从 Xray / sing-box 迁移 (`dubhe convert`)

```bash
dubhe convert --from xray --input xray-config.json --output dubhe.json
dubhe check -c dubhe.json
```

支持入站、出站、静态路由、DNS 与地理数据集（`geosite:` / `geoip:` / `mmdb:` / `rule_set:`，详述见 [docs/geo.md](docs/geo.md) 与 [docs/migration.md](docs/migration.md)）。

### 配套多节点控制面与 TUI

如需多节点管理、用户流量账期配额、URL 多格式订阅（FlClash / Mihomo / sing-box / Anywhere / Xray / WireGuard）以及 REALITY 伪装目标动态优选，推荐使用官方配套控制面 **[NyxAuden/dubhe-tui](https://github.com/NyxAuden/dubhe-tui)**。

---

## 工程门槛与质量基线

所有提交均经过三平台 CI（`ubuntu-24.04` / `ubuntu-24.04-arm` / `macos-15`）、Feature 矩阵、`latest-stable`、`geo-real` 与 `cargo-deny` 供应链审计：

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo deny check
```

也可直接执行 `./tools/ci.sh`。

---

## 文档索引

| 分类 | 文档 |
| :--- | :--- |
| **入门与配置** | [构建与运行](docs/usage.md) · [架构概览](docs/architecture.md) · [迁移指南](docs/migration.md) · [地理数据集](docs/geo.md) · [常见问题](docs/faq.md) · [术语表](CONTEXT.md) |
| **状态与证据** | [服务端兼容矩阵](docs/compatibility-matrix.md) · [实验能力清单](docs/experimental.md) · [生产可用性评估](docs/production-readiness.md) · [上游事实核对](docs/upstream-facts.md) · [协议归属](docs/protocol-ownership.md) |
| **安全与运维** | [威胁模型](docs/threat-model.md) · [失败关闭矩阵](docs/fail-closed-matrix.md) · [运维基线](docs/operations.md) · [Admin API 契约](docs/api.md) · [可复现构建](docs/reproducibility.md) · [依赖基线](docs/dependency-baseline.md) · [SBOM](docs/sbom.md) |

---

## 安全与许可

- **安全披露**：发现安全漏洞请**勿**提交公开 Issue，请按 [SECURITY.md](SECURITY.md) 私密报告。无认证的 SOCKS5 / HTTP 默认拒绝非回环监听（需显式 `allow_insecure`）。
- **开源许可**：本项目采用 **[GPL-3.0-only](LICENSE)** 许可（详述见 [NOTICE](NOTICE) 与 [THIRD-PARTY.md](THIRD-PARTY.md)）。因 NW3 Portal/Egress 复用 GPL-3.0-only 许可的 [Nowhere](https://github.com/NodePassProject/Nowhere)（当前 vendored 版本 **v3.6.1**），整体程序遵循 GPL-3.0-only 分发。
- **定位说明**：本项目为社区开源项目，不承诺商业 SLA；用于受控内测之外的生产环境前请先阅读 [生产可用性评估](docs/production-readiness.md)。
