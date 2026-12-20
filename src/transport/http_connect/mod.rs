//! Naive 与 TrustTunnel 共享的 HTTP CONNECT（H2/H3）服务端与客户端核心设施。

#[cfg(feature = "quic")]
pub(crate) mod h3_io;

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
pub(crate) mod client_core;
#[cfg(any(feature = "naive", feature = "trusttunnel"))]
pub(crate) mod h2_server;
#[cfg(any(feature = "naive", feature = "trusttunnel"))]
pub(crate) mod h3_connect;
#[cfg(any(feature = "naive", feature = "trusttunnel"))]
pub(crate) mod h3_server;
