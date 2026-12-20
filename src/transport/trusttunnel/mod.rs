//! TrustTunnel 协议实现（HTTP/2 over TLS 与 HTTP/3 over QUIC）。
//!
//! 兼容 AdGuard 官方 TrustTunnel 客户端与 Mihomo v1.19.35：
//! - 认证：HTTP Basic（`Proxy-Authorization`），常量时间比对并支持零停机热重载；
//! - TCP：标准 HTTP `CONNECT <host>:<port>` 隧道；
//! - UDP：保留伪主机 `_udp2` 的多路复用帧流（4 元组 NAT 映射，默认 120s 空闲超时）；
//! - 健康检查：`_check` 返回 `200 OK`；
//! - ICMP：`_icmp` 返回 `501 Not Implemented`。

pub(crate) mod client;
pub(crate) mod h2;
pub(crate) mod h3;
mod h3_connect;
pub(crate) mod protocol;
mod udp;
