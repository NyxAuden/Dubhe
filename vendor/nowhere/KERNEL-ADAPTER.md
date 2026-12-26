# 内核嵌入加性 API 记录

基线：Nowhere 3.6.2（upstream `main` `557b8e9`），GPL-3.0-only；协议编解码、TLS/QUIC、Morph（含 Core Morph 与
AES-128-CTR）、UDP Socket Extension、Vector TLS Ember 预热连接池、认证和 Flow 状态机继续复用本目录上游实现，
不通过启动独立内核实现。

既有适配包含：
- `Cargo.toml`：`quinn` 固定 `0.11.12`、`quinn-proto` 固定 `0.11.19`、`socket2` `0.6.7`（features `["all"]`）；TLS 加密后端使用
  `aws_lc_rs`（不引入 `ring`）；移除 `chrono` 依赖（`src/common/logger.rs` 使用零依赖
  UTC 时间戳）。
- `src/portal/runtime/mod.rs`、`src/egress/runtime.rs`：新增 `run_with_stop(CancellationToken)`。
- `src/vector/mod.rs` & `src/lib.rs`：公开 `VectorClient`（经 `PortalClient::for_service` 自动启用 Vector TLS Ember 预热连接池，`Drop` 取消 `shutdown` 令牌回收 standby 任务）、`VectorStream`（经 `tunnel.connection()` 联动监听 `quinn::Connection::closed()` 以便出站 QUIC 关闭时即时释放 TCP 流）、`VectorDatagram`。
  - `VectorClient::connect_udp(host, port)`：按上游 3.6 UDP Socket Extension 调用
    `client::open_udp` 并在每条数据报前后编码/解码目标地址头（解码复用零拷贝 `protocol::decode_target_ref`）。
  - `VectorDatagram::send/recv/close`：薄封装上游 `UdpTunnelSender`/`UdpTunnelReceiver`；
    区分空数据报和 Flow EOF。

未改变任何线上报文字节、密钥派生、载波选择、重放/认证或队列算法。
根项目 `tests/protocols_suite/nw3.rs` 用真实 Portal 覆盖显式 TLS/QUIC 载波、Morph
默认（`core`+`aes`）与 `full`+`chacha`、双目标、空包和错误密钥。
不把本记录解释为官方 Anywhere/Nowhere 客户端兼容已验收。
