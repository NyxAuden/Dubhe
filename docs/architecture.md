# 架构概览

面向准备读代码或提交 PR 的人。领域术语以 [CONTEXT.md](../CONTEXT.md) 为准。

## 一次连接的路径

```
监听器 (runtime/listener.rs)
  └─ 入站插件实例 InboundInstance / accept 循环 (runtime/inbounds.rs, runtime/accept.rs)
       ├─ TcpHandler / StreamHandler 握手与认证（各协议在 protocol/ 或 transport/ 内）
       └─ 认证后分派 (runtime/serve.rs)
            ├─ 选路 / DNS / 嗅探 (route/, dns.rs, sniff.rs)
            ├─ 出站驱动 OutboundDriver 建上游 (forward/, outbound/drivers.rs)
            └─ 双向转发 (forward/: relay)
```

UDP 走另一条：`udp/` 的 `Association` 负责目标映射、预算和回程来源校验；
各传输层的原生 UDP（Hysteria2/TUIC/Shadowsocks）在各自模块内维护会话。

## Workspace 与模块地图

核心基础设施拆分为 4 个独立 workspace crate（`crates/*`），实现单向依赖分层：

| Crate | 职责 | 依赖边界 |
|---|---|---|
| `crates/dubhe-core` | 地址、连接准入、配置应用状态、`Extensions` 类型映射、会话/流抽象、预算池、遥测、共享工具 | 仅依赖 `tokio`/`serde`/`socket2`/`getrandom`，零加密/TLS/协议依赖 |
| `crates/dubhe-geo` | GeoIP / GeoSite / sing-box SRS 规则集解析与加载预算 | 零 `tokio`/网络/TLS 依赖 |
| `crates/dubhe-mux` | 纯 Xray Mux.Cool 线协议帧编解码 | 仅依赖 `dubhe-core` + `tokio` |
| `crates/dubhe-tls` | 受控 TLS、REALITY（经 `RealityDialer` trait 解耦）、Vision 记录层 | 零 QUIC/WG/NW3/Geo/业务协议依赖 |

主 crate `dubhe` 负责协议实现、传输承载、路由/转发与运行时装配：

| 目录 | 职责 | 不该放什么 |
|---|---|---|
| `runtime.rs` + `runtime/` | `Server` 仅持有 `Vec<Box<dyn InboundInstance>>` 与 `Vec<Box<dyn ServiceInstance>>`、热重载协调 | 具体协议分支 |
| `plugin.rs` | `InboundInstance`、`TcpHandler`、`StreamHandler`、`OutboundDriver`、`ServiceInstance` 插件契约 | 具体协议实现 |
| `config.rs` + `config/` | Schema v2 正交配置结构与静态校验 | 运行时状态 |
| `protocol/` | 线协议编解码与认证（SOCKS5、VLESS、VMess、Trojan、Snell、HTTP、Shadowsocks 适配） | 路由、出站策略 |
| `transport/` | 承载与传输（WS、gRPC、XHTTP、HTTPUpgrade、Hysteria2、TUIC、AnyTLS、ShadowTLS、WireGuard、Naive、mKCP、QUIC） | 业务转发决策 |
| `outbound/` | 出站协议实现与 `OutboundDriver` 工厂装配（`drivers.rs`、`vless.rs`、`socks_http.rs`） | 监听与入站状态 |
| `udp/` | 共享 UDP 关联、UoT v1/v2 与各协议 UDP 承载 | 协议认证 |
| `forward/` | 路由后的拨号、中继、`urltest` 探测、热重载上下文（通过 `Extensions` 与 `BudgetPool` 挂载插件状态） | 具体协议细节 |
| `route/` / `dns.rs` | 规则匹配与解析 | 协议状态 |
| `admin.rs` | 只读管理 API（以 `ServiceInstance` 挂接） | 配置写入 |

## Schema v2：正交入站、出站与通用服务

配置采用正交的 **Schema v2**（`version: 2`）：

- **入站正交**：`Inbound { tag, listen, transport, security, spec }`，协议（`type: "vless"` / `"vmess"` / `"trojan"` 等 17 种纯协议）与承载（`transport: {"type": "ws" | "grpc" | "xhttp" | "httpupgrade" | "kcp" | "quic" | "http"}`）、安全层（`security: {"type": "tls" | "reality"}`）彻底解耦，消除了旧版 40 变体笛卡尔积。
- **出站正交**：`Outbound { tag, endpoint, via, transport, security, spec }`，`ProxyOutbound` 通过 `Arc<dyn OutboundDriver>` 动态承载各协议专属凭据与连接池，消除 25 字段 `Option` 袋。
- **通用服务**：`services: [{"type": "admin_api", ...}, {"type": "nw3_egress", ...}, {"type": "reverse_bridge", ...}]` 统一接入 `ServiceInstance` 生命周期，替代顶层硬编码字段。

## 编译期 Feature 裁剪

`Cargo.toml` 默认提供**全功能单内核**（`cargo build --release` 一步包含全部协议、传输、Geo 与 `convert`/`export`），同时底层以细粒度 feature 强制模块解耦（未启用的协议与传输不会被编译进二进制，运行时若配置引用则返回失败关闭提示）：

- 细粒度开关：`standard`、`vless`、`vmess`、`trojan`、`shadowsocks`、`hysteria2`、`tuic`、`anytls`、`snell`、`naive`、`shadowtls`、`transport-http`、`transport-quic`、`transport-kcp`、`wireguard`、`nw3`、`geo`、`tools`。
- 按需裁剪示例：`cargo build --release --no-default-features --features standard,vless,transport-http`（仅编入标准代理 + VLESS + HTTP 族传输）。

## 加一个协议要改哪里

1. `Cargo.toml`：新增可选 feature 与对应可选依赖。
2. `config/`：在 `InboundSpec` / `OutboundSpec` 中新增纯协议结构与校验，必须带 `deny_unknown_fields`。
3. `protocol/<name>.rs` 或 `transport/<name>.rs`：编解码与认证，返回 `session::Request`（带 `user`）。
4. 插件挂接：入站在 `runtime/inbounds.rs` 实现 `InboundInstance` / `TcpHandler` / `StreamHandler`；出站在 `outbound/drivers.rs` 实现 `OutboundDriver`；独立后台服务在 `runtime/services.rs` 实现 `ServiceInstance`。
5. `examples/` 与 `tests/`：提供 Schema v2 模板，并在 `Cargo.toml` 声明集成测试的 `required-features`。

协议改动必须在 PR 里给出上游版本、方向、业务载荷、负向用例、平台与构建摘要。

## 关键不变量

- **失败关闭**：未知字段、未实现能力、认证失败都直接报错，不静默降级。
- **资源有界**：连接、握手、UDP 关联、队列、重放表都有上限；超限拒绝并计数。
- **配置严格**：`deny_unknown_fields` 覆盖全部配置结构。
- **日志脱敏**：不输出密码、私钥、摘要、业务载荷与目标地址。
- **统计只算成功写出的字节**，部分写入不计。

## 测试布局

| 位置 | 内容 |
|---|---|
| `src/**` 内 `#[cfg(test)]` | 单元测试；部分模块通过 `#[path]` 被 `tests/` 复用 |
| `tests/*.rs` | 每个文件一个 test crate，覆盖协议、资源、热重载、官方客户端 |
| `fuzz/` | 15 个解析入口；每周定时冒烟 |
| `tests/reference_clients.rs` | 固定官方客户端互通（需显式授权运行） |

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo deny check
```

## 遗留事项与后续演进

- `transport/xhttp_client.rs` 与 `transport/wireguard_server/mod.rs` 为 2000+ 行单协议实现文件，可按需继续按职责拆分子模块。
- 部分协议没有用户名（WireGuard、Shadowsocks 单密钥），按用户统计不覆盖。
