# 第三方组件与许可

本项目整体采用 **GPL-3.0-only**（见 `LICENSE`）。以下为本仓库直接内嵌（vendored）的第三方源码及其原许可。各目录内保留原始版权头与许可文件，本地修改记录在该目录的补丁/门禁文档中。

| 目录 | 组件 | 版本/基线 | 许可 | 本地修改 |
|---|---|---|---|---|
| `vendor/rustls` | rustls | 固定 `=0.23.49` | Apache-2.0 OR ISC OR MIT | 固定且含已记录的 REALITY/SID 加性补丁（含 `KeyShares::reality_key_share` 适配 0.23.49 `PostQuantumAndClassical`）、RFC 9849 服务端 TLS ECH（多密钥平滑轮换/热切换）与 Linux kTLS 接点（见 `vendor/rustls/PATCHED.json` 与 `REALITY-SOURCE.txt`） |
| `vendor/shadowsocks` | shadowsocks-rust 协议层 | 固定 `=1.25.0` | MIT | 见 `vendor/shadowsocks/PATCH.md`、`UPSTREAM.json` |
| `vendor/h3` | h3 | `0.0.9` | MIT | 仅暴露 `RequestStream::quic_stream()` / `BufRecvStream::quic_stream()` 供 XHTTP H3 观察底层取消（见 `vendor/h3/PATCH.md`） |
| `vendor/h3-quinn` | h3-quinn | `0.0.12` | MIT | 仅暴露 `BidiStream::stopped()` / `SendStream::stopped()`（见 `vendor/h3-quinn/PATCH.md`） |
| `vendor/h3-datagram` | h3-datagram | `0.0.3` | MIT | 上游已正式吸收 Quarter Stream ID 修复，无本地修改（见 `vendor/h3-datagram/PATCH.md`） |
| `vendor/nowhere` | Nowhere | 3.7.1 (upstream release `v3.7.1` / `00000df`) | **GPL-3.0-only** | `Cargo.toml` 固定 `quinn = 0.11.12`、`quinn-proto = 0.11.19`、`socket2 = 0.6.7`、TLS 后端统一 `aws_lc_rs` 且移除 `chrono`（`src/common/logger.rs` 零依赖 UTC 时间戳）；`src/portal/runtime/mod.rs` 新增 `Portal::run_with_stop` / `run_inner`；`src/egress/runtime.rs` 新增 `Egress::run_with_stop` / `run_inner`；`src/vector/mod.rs` 公开嵌入式 `VectorClient`（启用 Vector TLS Ember 预热连接池） / `VectorStream`（含 QUIC 断链唤醒） / `VectorDatagram`（见 `vendor/nowhere/KERNEL-ADAPTER.md`） |
| `vendor/blake3` | blake3 | 固定 `1.8.9` | Apache-2.0 OR Apache-2.0 WITH LLVM-exception OR CC0-1.0 | `src/hazmat.rs` 新增任意字节 derive-key 上下文入口（见 `vendor/blake3/PATCH.md`） |
| `vendor/quinn-proto` | quinn-proto | 固定 `=0.11.19`（上游 `quinn-rs/quinn` `8192ed399a26a6e8f0aba43d10ec8badaa5b905e`） | MIT OR Apache-2.0 | `Controller::on_packet_lost` / `Controller::pacing_rate` 与 `Pacer::delay_with_rate` 最小钩子（供 Hysteria2 Brutal 逐包丢包统计与独立 pacing）；`BbrProfile` 与 BBR 交付速率/pacing/Startup/`min_rtt` 修复；回合上游 `48ce7bb` 的 `StreamsState::set_receive_window` 流控修复并抑制 `rustls 0.23.49` `read_hs` 弃用告警（见 `vendor/quinn-proto/PATCH.md`） |

来源与版本核对记录：

- HTTP/3 系列：`docs/xhttp-h3-dependency-gate.md`
- Nowhere：`docs/nw3.md`
- Hysteria2 Brutal / `quinn-proto`：`docs/hysteria2-brutal-alignment.md`、`vendor/quinn-proto/PATCH.md`

`vendor/nowhere` 为 GPL-3.0-only，因此本项目以 GPL-3.0-only 整体分发；GPL 兼容性由该选择保证，本文件不是法律审计。分发二进制时须同时提供对应源码与上述许可文本。
