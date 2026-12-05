//! WireGuard 出站：boringtun 负责 Noise 握手与数据封装，smoltcp 提供
//! 用户态 IPv4/IPv6 与 TCP 栈。
//!
//! 本模块只作为**出站**：内核 TCP 连接映射为一条经隧道传输的 smoltcp TCP
//! 连接；UDP 使用同一用户态栈中的独立固定目标 socket，保持数据报边界。

use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::forward::{Context, Upstream};
use crate::session::Target;

mod config;
mod routing;
mod stack;
mod stream;
#[cfg(test)]
mod tests;

pub(crate) use config::WireguardConfig;
#[cfg(test)]
pub(super) use config::WireguardPeerConfig;
#[cfg(feature = "fuzzing")]
pub(crate) use routing::fuzz_lpm_acl;

use stack::Stack;

/// 单个隧道内 TCP 连接的收发缓冲。
pub(super) const TCP_BUFFER: usize = 64 * 1024;
/// boringtun 明文/密文缓冲上限：最大 UDP 载荷加封装开销。
pub(super) const DATAGRAM: usize = 65_535 + 64;
/// 隧道内 TCP socket 的空闲/重传上限。
pub(super) const TCP_TIMEOUT_MS: u64 = 60_000;
pub(super) const MAX_TUNNEL_QUEUE: usize = 256;

/// 一个 `wireguard` 出站的共享运行期状态。
pub(crate) struct WireguardOutbound {
    config: Arc<WireguardConfig>,
    stack: tokio::sync::OnceCell<Arc<Stack>>,
}

impl WireguardOutbound {
    pub(crate) fn new(config: WireguardConfig) -> Self {
        Self {
            config: Arc::new(config),
            stack: tokio::sync::OnceCell::new(),
        }
    }

    /// 建立到目标的一条隧道内 TCP 连接。
    pub(crate) async fn connect(&self, context: &Context, target: &Target) -> io::Result<Upstream> {
        let stack = self.stack(context).await?;
        let remote = context.dns.resolve(target).await?;
        let address = remote
            .iter()
            .copied()
            .find(|address| stack.supports(address.ip()) && stack.has_route(address.ip()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "目标地址与隧道地址族或 allowed_ips 路由不匹配",
                )
            })?;
        let stream = stack.connect(address).await?;
        Ok(Upstream::new(Box::new(stream), None))
    }

    pub(crate) async fn open_udp(
        &self,
        context: &Context,
        target: &Target,
    ) -> io::Result<Box<dyn super::tunnel_udp::DatagramSession>> {
        let stack = self.stack(context).await?;
        let remote = context
            .dns
            .resolve(target)
            .await?
            .into_iter()
            .find(|address| stack.supports(address.ip()) && stack.has_route(address.ip()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "WireGuard UDP 地址族或 allowed_ips 路由不匹配",
                )
            })?;
        stack
            .wait_handshake_for(
                remote.ip(),
                Duration::from_millis(context.limits.dial_timeout_ms),
            )
            .await?;
        let local = stack.local_ip(remote.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "WireGuard UDP 缺少本地地址",
            )
        })?;
        Ok(Box::new(super::tunnel_udp::Session::open(
            stack,
            local,
            remote,
            self.config.mtu,
        )?))
    }

    /// 关闭已建立的 WireGuard 驱动循环，释放外层 UDP 套接字与后台任务。
    pub(crate) fn close(&self) {
        if let Some(stack) = self.stack.get() {
            stack.shutdown();
        }
    }

    /// 首次使用时解析全部 peer 端点并建立 UDP/隧道驱动；失败可从 `OnceCell` 重试。
    async fn stack(&self, context: &Context) -> io::Result<Arc<Stack>> {
        self.stack
            .get_or_try_init(|| async {
                let mut resolved_peers = Vec::with_capacity(self.config.peers.len());
                for peer in &self.config.peers {
                    let target = peer.endpoint.as_ref().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "wireguard peer 缺少 endpoint")
                    })?;
                    let addresses = context.dns.resolve(target).await?;
                    let address = addresses.first().copied().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "wireguard 对端地址无可用解析结果",
                        )
                    })?;
                    resolved_peers.push(Some(address));
                }
                Stack::start_peers_with_lifecycle(
                    self.config.clone(),
                    resolved_peers,
                    None,
                    context.outbound_stop.child_token(),
                    Some(&context.children),
                )
                .await
            })
            .await
            .cloned()
    }
}

impl std::fmt::Debug for WireguardOutbound {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireguardOutbound")
            .field("config", &self.config)
            .finish()
    }
}
