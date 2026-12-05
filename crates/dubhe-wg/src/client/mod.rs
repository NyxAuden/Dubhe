//! WireGuard 出站客户端用户态协议栈。

mod config;
mod routing;
mod stack;
mod stream;
#[cfg(test)]
mod tests;

pub use config::{WireguardConfig, WireguardPeerConfig};
#[cfg(feature = "fuzzing")]
pub use routing::fuzz_lpm_acl;
pub use stack::Stack;
pub use stream::WireguardStream;

/// 单个隧道内 TCP 连接的收发缓冲。
pub(super) const TCP_BUFFER: usize = 64 * 1024;
/// WireGuard 明文/密文缓冲上限：最大 UDP 载荷加封装开销。
pub(super) const DATAGRAM: usize = 65_535 + 64;
/// 隧道内 TCP socket 的空闲/重传上限。
pub(super) const TCP_TIMEOUT_MS: u64 = 60_000;
pub(super) const MAX_TUNNEL_QUEUE: usize = 256;
