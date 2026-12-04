//! 各代理出站协议的 `OutboundDriver` 实现与工厂装配。
//!
//! 每种出站协议自持专属凭据、连接池与客户端状态，彻底消除 `ProxyOutbound`
//! 的 25 字段 `Option` 袋与 `forward.rs` / `outbound.rs` / `route.rs` 中的
//! 协议类型分发。

#[cfg(any(
    feature = "anytls",
    feature = "snell",
    feature = "naive",
    feature = "shadowtls"
))]
use std::time::Duration;
use std::{any::Any, fmt, io, net::IpAddr, sync::Arc};

use anyhow::{Result, anyhow};
#[cfg(any(
    feature = "anytls",
    feature = "snell",
    feature = "naive",
    feature = "shadowtls"
))]
use tokio::time::timeout;
#[cfg(any(feature = "anytls", feature = "quic"))]
use tokio_util::sync::CancellationToken;

#[cfg(feature = "shadowsocks")]
use crate::config::ShadowsocksMethod;
#[cfg(feature = "snell")]
use crate::config::SnellClientOptions;
#[cfg(feature = "tuic")]
use crate::config::TuicUdpRelayMode;
#[cfg(feature = "vless")]
use crate::config::VlessFlow;
#[cfg(feature = "naive")]
use crate::config::{NaiveClientOptions, NaiveHttpVersion};
#[cfg(any(
    feature = "anytls",
    feature = "snell",
    feature = "naive",
    feature = "shadowtls",
    feature = "hysteria2",
    feature = "tuic",
    feature = "nw3",
    feature = "wireguard"
))]
use crate::forward::Context;
#[cfg(any(
    feature = "anytls",
    feature = "snell",
    feature = "naive",
    feature = "shadowtls"
))]
use crate::forward::OpenStream;
#[cfg(feature = "vmess")]
use crate::protocol::vmess::{body as vmess_body, client as vmess_client};
use crate::{
    config::{Outbound, OutboundKind, OutboundSpec, OutboundTransport},
    forward::Upstream,
    plugin::{BoxFuture, OutboundDriver},
    route::ProxyOutbound,
    session::{Host, Target},
};

#[cfg(feature = "vmess")]
use super::SkipPrefix;
#[cfg(any(
    feature = "vless",
    feature = "vmess",
    feature = "anytls",
    feature = "snell",
    feature = "naive",
    feature = "shadowtls",
    feature = "hysteria2",
    feature = "tuic",
    feature = "nw3",
    feature = "wireguard"
))]
use super::protocol_error;
#[cfg(feature = "shadowsocks")]
use super::shadowsocks_connect;
#[cfg(feature = "trojan")]
use super::trojan_connect;
use super::{http_connect, socks5_connect};
#[cfg(feature = "vless")]
use super::{vless_connect, vless_vision_connect, wrap_vless_encryption};

// ---------------------------------------------------------------------------
// 14 个强类型 OutboundDriver 实现
// ---------------------------------------------------------------------------

pub(crate) struct Socks5Driver {
    pub(crate) credentials: Option<(Arc<str>, Arc<str>)>,
}

impl fmt::Debug for Socks5Driver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Driver")
            .field("authenticated", &self.credentials.is_some())
            .finish()
    }
}

impl OutboundDriver for Socks5Driver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        mut stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            socks5_connect(&mut stream, proxy, target).await?;
            Ok(stream)
        })
    }
}

pub(crate) struct HttpDriver {
    pub(crate) credentials: Option<(Arc<str>, Arc<str>)>,
}

impl fmt::Debug for HttpDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpDriver")
            .field("authenticated", &self.credentials.is_some())
            .finish()
    }
}

impl OutboundDriver for HttpDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        mut stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let leftover = http_connect(&mut stream, proxy, target).await?;
            if leftover.is_empty() {
                Ok(stream)
            } else {
                let (inner, local_addr, session) = stream.into_parts();
                Ok(Upstream::from_parts(
                    Box::new(super::PrependStream {
                        prefix: leftover,
                        offset: 0,
                        inner,
                    }),
                    local_addr,
                    session,
                ))
            }
        })
    }
}

#[cfg(feature = "vless")]
pub(crate) struct VlessDriver {
    pub(crate) uuid: Option<[u8; 16]>,
    pub(crate) flow: VlessFlow,
    pub(crate) encryption: Option<Arc<crate::transport::vless_encryption::ClientPrepared>>,
}

#[cfg(feature = "vless")]
impl fmt::Debug for VlessDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessDriver")
            .field("flow", &self.flow)
            .field("encrypted", &self.encryption.is_some())
            .finish()
    }
}

#[cfg(feature = "vless")]
impl OutboundDriver for VlessDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn uses_controlled_tls(&self) -> bool {
        self.flow == VlessFlow::Vision
    }

    fn handshake_prepared<'a>(
        &'a self,
        stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            if self.flow == VlessFlow::Vision {
                return vless_vision_connect(stream, proxy, target).await;
            }
            let stream = wrap_vless_encryption(stream, proxy).await?;
            match vless_connect(stream, proxy, target).await {
                Ok(stream) => Ok(stream),
                Err(error) => {
                    if let Some(encryption) = &self.encryption {
                        encryption.invalidate();
                    }
                    Err(error)
                }
            }
        })
    }
}

#[cfg(feature = "vmess")]
pub(crate) struct VmessDriver {
    pub(crate) uuid: Option<[u8; 16]>,
    pub(crate) cipher: Option<u8>,
    pub(crate) packet_encoding: Option<crate::config::VmessPacketEncoding>,
}

#[cfg(feature = "vmess")]
impl fmt::Debug for VmessDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmessDriver")
            .field("cipher", &self.cipher)
            .field("packet_encoding", &self.packet_encoding)
            .finish()
    }
}

#[cfg(feature = "vmess")]
impl OutboundDriver for VmessDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        mut stream: Upstream,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let uuid = self
                .uuid
                .ok_or_else(|| protocol_error("VMess 出站缺少 uuid"))?;
            let state = vmess_client::handshake_request(
                &mut stream,
                &uuid,
                target,
                self.cipher.unwrap_or(3),
                1,
            )
            .await?;
            let (inner, local_addr, session) = stream.into_parts();
            let wrapped = vmess_body::Stream::new_client(
                SkipPrefix::new(inner, 38),
                state.security,
                state.options,
                state.key,
                state.iv,
            )?;
            Ok(Upstream::from_parts(Box::new(wrapped), local_addr, session))
        })
    }
}

#[cfg(feature = "trojan")]
pub(crate) struct TrojanDriver {
    pub(crate) digest: [u8; 56],
}

#[cfg(feature = "trojan")]
impl fmt::Debug for TrojanDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrojanDriver")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[cfg(feature = "trojan")]
impl OutboundDriver for TrojanDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        mut stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            trojan_connect(&mut stream, proxy, target).await?;
            Ok(stream)
        })
    }
}

#[cfg(feature = "shadowsocks")]
pub(crate) struct ShadowsocksDriver {
    pub(crate) method: ShadowsocksMethod,
    pub(crate) password: Arc<str>,
    pub(crate) udp_over_tcp: bool,
}

#[cfg(feature = "shadowsocks")]
impl fmt::Debug for ShadowsocksDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksDriver")
            .field("method", &self.method)
            .field("password", &"[REDACTED]")
            .field("udp_over_tcp", &self.udp_over_tcp)
            .finish()
    }
}

#[cfg(feature = "shadowsocks")]
impl OutboundDriver for ShadowsocksDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn handshake_prepared<'a>(
        &'a self,
        stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move { shadowsocks_connect(stream, proxy, target) })
    }
}

#[cfg(feature = "anytls")]
pub(crate) struct AnyTlsDriver {
    pub(crate) password: Arc<str>,
    pub(crate) padding: Arc<crate::transport::anytls_padding::SharedScheme>,
    pub(crate) pool: Arc<crate::transport::anytls_client::pool::Pool>,
}

#[cfg(feature = "anytls")]
impl fmt::Debug for AnyTlsDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyTlsDriver")
            .field("password", &"[REDACTED]")
            .field("pooled", &true)
            .finish()
    }
}

#[cfg(feature = "anytls")]
impl OutboundDriver for AnyTlsDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            self.pool
                .connect(
                    &self.password,
                    target,
                    ctx.children.clone(),
                    ctx.outbound_stop.clone(),
                    Duration::from_millis(ctx.limits.dial_timeout_ms),
                    || ctx.dial_proxy_transport(proxy, false),
                )
                .await
        })
    }

    fn handshake_prepared<'a>(
        &'a self,
        stream: Upstream,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let (inner, local_addr, session) = stream.into_parts();
            let stream = crate::transport::anytls_client::connect_with_scheme(
                inner,
                target,
                &self.password,
                self.padding.clone(),
            )
            .await?;
            Ok(Upstream::from_parts(Box::new(stream), local_addr, session))
        })
    }

    fn connect_via_hop<'a>(
        &'a self,
        previous: OpenStream,
        _hop: &'a ProxyOutbound,
        target: &'a Target,
        handshake: Duration,
        tracker: tokio_util::task::TaskTracker,
        stop: CancellationToken,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            self.pool
                .connect(&self.password, target, tracker, stop, handshake, || {
                    previous()
                })
                .await
        })
    }

    fn close_pools(&self) {
        self.pool.close();
    }
}

#[cfg(feature = "snell")]
pub(crate) struct SnellDriver {
    pub(crate) options: Arc<SnellClientOptions>,
    pub(crate) pool: Option<Arc<crate::protocol::snell::client::reuse::Pool>>,
}

#[cfg(feature = "snell")]
impl fmt::Debug for SnellDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnellDriver")
            .field("reuse", &self.pool.is_some())
            .finish()
    }
}

#[cfg(feature = "snell")]
impl OutboundDriver for SnellDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            if let Some(pool) = &self.pool {
                return pool
                    .connect(
                        &self.options,
                        target,
                        ctx.children.clone(),
                        ctx.outbound_stop.clone(),
                        || ctx.dial_proxy_transport(proxy, false),
                    )
                    .await;
            }
            let stream = ctx.dial_proxy_transport(proxy, false).await?;
            self.handshake_prepared(stream, proxy, target).await
        })
    }

    fn handshake_prepared<'a>(
        &'a self,
        stream: Upstream,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            if self.pool.is_some() {
                return Err(protocol_error("Snell reuse需要内核运行时连接工厂"));
            }
            let local = stream.local_addr().ok();
            let client =
                crate::protocol::snell::client::connect(stream, &self.options, target).await?;
            Ok(Upstream::new_send(client, local))
        })
    }

    fn connect_via_hop<'a>(
        &'a self,
        previous: OpenStream,
        hop: &'a ProxyOutbound,
        target: &'a Target,
        _handshake: Duration,
        tracker: tokio_util::task::TaskTracker,
        stop: CancellationToken,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            if let Some(pool) = &self.pool {
                return pool
                    .connect(&self.options, target, tracker, stop, || previous())
                    .await;
            }
            let stream = previous().await?;
            self.handshake_prepared(stream, hop, target).await
        })
    }

    fn open_datagram_target<'a>(
        &'a self,
        ctx: &'a Context,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Box<dyn crate::transport::tunnel_udp::DatagramSession>>> {
        Box::pin(async move {
            let flow = timeout(Duration::from_millis(ctx.limits.dial_timeout_ms), async {
                let stream = ctx.dial_proxy_endpoint(proxy).await?;
                crate::protocol::snell::client::open_udp(stream, &self.options, target).await
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Snell UDP握手超时"))??;
            Ok(Box::new(flow) as Box<dyn crate::transport::tunnel_udp::DatagramSession>)
        })
    }

    fn close_pools(&self) {
        if let Some(pool) = &self.pool {
            pool.close();
        }
    }
}

#[cfg(feature = "naive")]
pub(crate) struct NaiveDriver {
    pub(crate) credentials: (Arc<str>, Arc<str>),
    pub(crate) options: Arc<NaiveClientOptions>,
}

#[cfg(feature = "naive")]
impl fmt::Debug for NaiveDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NaiveDriver")
            .field("options", &self.options)
            .finish()
    }
}

#[cfg(feature = "naive")]
impl OutboundDriver for NaiveDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn alpn_override(&self) -> Option<&'static [u8]> {
        Some(match self.options.http_version {
            NaiveHttpVersion::H1 => b"http/1.1",
            NaiveHttpVersion::H2 => b"h2",
            NaiveHttpVersion::H3 => b"h3",
        })
    }

    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(crate::transport::naive_client::connect(ctx, proxy, target))
    }

    fn handshake_prepared<'a>(
        &'a self,
        _stream: Upstream,
        _proxy: &'a ProxyOutbound,
        _target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async { Err(protocol_error("Naive出站需要内核运行时连接工厂")) })
    }

    fn connect_via_hop<'a>(
        &'a self,
        previous: OpenStream,
        hop: &'a ProxyOutbound,
        target: &'a Target,
        handshake: Duration,
        tracker: tokio_util::task::TaskTracker,
        stop: CancellationToken,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let stream = previous().await?;
            crate::transport::naive_client::connect_tcp(
                stream, hop, target, tracker, stop, handshake,
            )
            .await
        })
    }

    fn open_datagram_target<'a>(
        &'a self,
        ctx: &'a Context,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Box<dyn crate::transport::tunnel_udp::DatagramSession>>> {
        Box::pin(async move {
            timeout(
                Duration::from_millis(ctx.limits.dial_timeout_ms),
                crate::transport::naive_client::open_udp(ctx, proxy, target),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Naive UoT握手超时"))?
        })
    }
}

#[cfg(feature = "shadowtls")]
pub(crate) struct ShadowTlsDriver {
    pub(crate) client: Arc<crate::transport::shadowtls::ShadowTlsClient>,
}

#[cfg(feature = "shadowtls")]
impl fmt::Debug for ShadowTlsDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowTlsDriver").finish()
    }
}

#[cfg(feature = "shadowtls")]
impl OutboundDriver for ShadowTlsDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn manages_own_tls(&self) -> bool {
        true
    }

    fn connect_tcp<'a>(
        &'a self,
        _ctx: &'a Context,
        _proxy: &'a ProxyOutbound,
        _target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ShadowTLS 只能作为 via detour",
            ))
        })
    }

    fn handshake_prepared<'a>(
        &'a self,
        _stream: Upstream,
        _proxy: &'a ProxyOutbound,
        _target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async { Err(protocol_error("ShadowTLS 只能作为 via detour")) })
    }

    fn connect_via_hop<'a>(
        &'a self,
        previous: OpenStream,
        hop: &'a ProxyOutbound,
        target: &'a Target,
        _handshake: Duration,
        _tracker: tokio_util::task::TaskTracker,
        _stop: CancellationToken,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            if &hop.endpoint != target {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "ShadowTLS detour 目标与上游端点不一致",
                ));
            }
            let stream = previous().await?;
            self.client.connect(stream).await
        })
    }
}

#[cfg(feature = "hysteria2")]
pub(crate) struct Hysteria2Driver {
    pub(crate) prepared: Arc<crate::transport::hysteria2::ClientPrepared>,
}

#[cfg(feature = "hysteria2")]
impl fmt::Debug for Hysteria2Driver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hysteria2Driver").finish()
    }
}

#[cfg(feature = "hysteria2")]
impl OutboundDriver for Hysteria2Driver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(self.prepared.connect(ctx, target))
    }

    fn handshake_prepared<'a>(
        &'a self,
        _stream: Upstream,
        _proxy: &'a ProxyOutbound,
        _target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async { Err(protocol_error("Hysteria2 需要 QUIC 驱动")) })
    }

    fn close_pools(&self) {
        self.prepared.close();
    }
}

#[cfg(feature = "tuic")]
pub(crate) struct TuicDriver {
    pub(crate) prepared: Arc<crate::transport::tuic_client::ClientPrepared>,
    pub(crate) udp_mode: TuicUdpRelayMode,
}

#[cfg(feature = "tuic")]
impl fmt::Debug for TuicDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TuicDriver")
            .field("udp_mode", &self.udp_mode)
            .finish()
    }
}

#[cfg(feature = "tuic")]
impl OutboundDriver for TuicDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(self.prepared.connect(ctx, target))
    }

    fn handshake_prepared<'a>(
        &'a self,
        _stream: Upstream,
        _proxy: &'a ProxyOutbound,
        _target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async { Err(protocol_error("TUIC 需要 QUIC 驱动")) })
    }

    fn close_pools(&self) {
        self.prepared.close();
    }
}

#[cfg(feature = "nw3")]
pub(crate) struct Nw3VectorDriver {
    pub(crate) client: Arc<nowhere::VectorClient>,
}

#[cfg(feature = "nw3")]
impl fmt::Debug for Nw3VectorDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Nw3VectorDriver").finish()
    }
}

#[cfg(feature = "nw3")]
impl OutboundDriver for Nw3VectorDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn connect_tcp<'a>(
        &'a self,
        _ctx: &'a Context,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let host = match &target.host {
                Host::Ip(ip) => ip.to_string(),
                Host::Domain(domain) => domain.clone(),
            };
            let stream = self
                .client
                .connect_tcp(&host, target.port)
                .await
                .map_err(|error| io::Error::other(format!("NW3 Vector 连接失败: {error}")))?;
            Ok(Upstream::new_send(stream, None))
        })
    }

    fn handshake_prepared<'a>(
        &'a self,
        _stream: Upstream,
        _proxy: &'a ProxyOutbound,
        _target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async { Err(protocol_error("NW3 Vector 需要独立客户端")) })
    }

    fn open_datagram_target<'a>(
        &'a self,
        _ctx: &'a Context,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Box<dyn crate::transport::tunnel_udp::DatagramSession>>> {
        Box::pin(async move {
            let host = match &target.host {
                Host::Ip(ip) => ip.to_string(),
                Host::Domain(name) => name.clone(),
            };
            let flow = self
                .client
                .connect_udp(&host, target.port)
                .await
                .map_err(|error| io::Error::other(format!("NW3 UDP Flow 打开失败: {error}")))?;
            Ok(Box::new(flow) as Box<dyn crate::transport::tunnel_udp::DatagramSession>)
        })
    }
}

#[cfg(feature = "wireguard")]
pub(crate) struct WireguardDriver {
    pub(crate) outbound: Arc<crate::transport::wireguard::WireguardOutbound>,
}

#[cfg(feature = "wireguard")]
impl fmt::Debug for WireguardDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireguardDriver").finish()
    }
}

#[cfg(feature = "wireguard")]
impl OutboundDriver for WireguardDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(self.outbound.connect(ctx, target))
    }

    fn handshake_prepared<'a>(
        &'a self,
        _stream: Upstream,
        _proxy: &'a ProxyOutbound,
        _target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async { Err(protocol_error("WireGuard 需要隧道驱动")) })
    }

    fn open_datagram_target<'a>(
        &'a self,
        ctx: &'a Context,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Box<dyn crate::transport::tunnel_udp::DatagramSession>>> {
        Box::pin(self.outbound.open_udp(ctx, target))
    }

    fn close_pools(&self) {
        self.outbound.close();
    }
}

// ---------------------------------------------------------------------------
// 代理出站工厂（从 src/route.rs 迁出，彻底解除 route.rs 对各协议/传输的依赖）
// ---------------------------------------------------------------------------

pub(crate) fn build_proxy(
    outbound: &Outbound,
    via: Option<Arc<ProxyOutbound>>,
) -> Result<Arc<ProxyOutbound>> {
    let kind = outbound.kind();
    let (host, port) = if let OutboundSpec::Nw3Vector(nw3) = &outbound.spec {
        let parsed =
            url::Url::parse(&nw3.url).map_err(|_| anyhow!("出站 {} 的 url 无效", outbound.tag))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("出站 {} 的 url 缺少主机", outbound.tag))?;
        let host = match host.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(host.to_owned()),
        };
        let port = parsed
            .port()
            .or_else(|| {
                let mut parts = parsed.path().trim_start_matches('/').split(':');
                let carrier = parts.next()?;
                if !matches!(carrier, "tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6") {
                    return None;
                }
                parts.next()?.parse::<u16>().ok().filter(|port| *port != 0)
            })
            .ok_or_else(|| anyhow!("出站 {} 的 url 缺少有效载波端口", outbound.tag))?;
        (host, port)
    } else {
        let endpoint = outbound
            .endpoint()
            .ok_or_else(|| anyhow!("出站 {} 缺少 endpoint", outbound.tag))?;
        crate::session::parse_endpoint(endpoint)
            .ok_or_else(|| anyhow!("出站 {} 的 endpoint 无效", outbound.tag))?
    };

    let transport = match kind {
        OutboundKind::Vless | OutboundKind::Vmess | OutboundKind::Trojan => {
            outbound.transport.clone()
        }
        _ => None,
    };

    let needs_vision_tls = kind == OutboundKind::ShadowTls
        || matches!(
            &outbound.spec,
            OutboundSpec::Vless(v) if v.flow.unwrap_or_default() == crate::config::VlessFlow::Vision
        );

    let tls = match outbound.tls() {
        None => None,
        Some(tls) => {
            let name = match &tls.server_name {
                Some(name) => name.clone(),
                None => match &host {
                    Host::Ip(ip) => ip.to_string(),
                    Host::Domain(domain) => domain.clone(),
                },
            };
            let client = crate::tls::client_with_options(
                tls.ca_file.as_deref().map(std::path::Path::new),
                &tls.certificate_sha256,
                &name,
                needs_vision_tls,
            )
            .map_err(|error| anyhow!("出站 {} 的 TLS 配置无效: {error}", outbound.tag))?;
            Some(Arc::new(client))
        }
    };

    #[cfg(feature = "transport-kcp")]
    let kcp = match transport.as_ref() {
        Some(OutboundTransport::Kcp(kcp_cfg)) => {
            let prepared = crate::transport::kcp::prepare(kcp_cfg)
                .map_err(|_| anyhow!("出站 {} 的 mKCP 参数无效", outbound.tag))?;
            Some(Arc::new(crate::transport::kcp_client::Client::new(
                prepared,
            )))
        }
        _ => None,
    };
    #[cfg(not(feature = "transport-kcp"))]
    if matches!(transport.as_ref(), Some(OutboundTransport::Kcp(_))) {
        return Err(anyhow!(
            "出站 {} 需要 transport-kcp 功能（编译时需启用 --features transport-kcp）",
            outbound.tag
        ));
    }

    #[cfg(feature = "quic")]
    let quic = match transport.as_ref() {
        Some(OutboundTransport::Quic(quic_cfg)) => {
            #[cfg(feature = "transport-quic")]
            {
                let client = tls.as_ref().ok_or_else(|| anyhow!("QUIC 出站缺少 TLS"))?;
                let name = outbound
                    .tls()
                    .and_then(|tls| tls.server_name.clone())
                    .unwrap_or_else(|| match &host {
                        Host::Ip(ip) => ip.to_string(),
                        Host::Domain(domain) => domain.clone(),
                    });
                Some(Arc::new(
                    crate::transport::v2ray_quic_client::ClientPrepared::with_quic(
                        client.config.clone(),
                        name,
                        quic_cfg,
                    ),
                ))
            }
            #[cfg(not(feature = "transport-quic"))]
            {
                let _ = quic_cfg;
                return Err(anyhow!(
                    "出站 {} 需要 transport-quic 功能（编译时需启用 --features transport-quic）",
                    outbound.tag
                ));
            }
        }
        Some(OutboundTransport::Xhttp(xhttp))
            if xhttp.http_version() == crate::config::OutboundHttpVersion::Http3 =>
        {
            #[cfg(feature = "transport-http")]
            {
                let client = tls.as_ref().ok_or_else(|| anyhow!("QUIC 出站缺少 TLS"))?;
                let name = outbound
                    .tls()
                    .and_then(|tls| tls.server_name.clone())
                    .unwrap_or_else(|| match &host {
                        Host::Ip(ip) => ip.to_string(),
                        Host::Domain(domain) => domain.clone(),
                    });
                Some(Arc::new(
                    crate::transport::v2ray_quic_client::ClientPrepared::with_quic(
                        client.config.clone(),
                        name,
                        &xhttp.quic.clone().unwrap_or_default(),
                    ),
                ))
            }
            #[cfg(not(feature = "transport-http"))]
            {
                return Err(anyhow!(
                    "出站 {} 需要 transport-http 功能（编译时需启用 --features transport-http）",
                    outbound.tag
                ));
            }
        }
        _ => None,
    };
    #[cfg(not(feature = "quic"))]
    match transport.as_ref() {
        Some(OutboundTransport::Quic(_)) => {
            return Err(anyhow!(
                "出站 {} 需要 transport-quic 功能（编译时需启用 --features transport-quic）",
                outbound.tag
            ));
        }
        Some(OutboundTransport::Xhttp(xhttp))
            if xhttp.http_version() == crate::config::OutboundHttpVersion::Http3 =>
        {
            return Err(anyhow!(
                "出站 {} 的 XHTTP/3 需要 quic 与 transport-http 功能",
                outbound.tag
            ));
        }
        _ => {}
    }
    #[cfg(not(feature = "transport-http"))]
    if matches!(
        transport.as_ref(),
        Some(
            OutboundTransport::Ws(_)
                | OutboundTransport::Grpc(_)
                | OutboundTransport::HttpUpgrade(_)
                | OutboundTransport::Xhttp(_)
        )
    ) {
        return Err(anyhow!(
            "出站 {} 需要 transport-http 功能（编译时需启用 --features transport-http）",
            outbound.tag
        ));
    }

    let reality = match outbound.reality() {
        Some(options) => Some(
            crate::tls::reality_client::RealityClient::from_config(options)
                .map_err(|error| anyhow!("出站 {} 的 REALITY 配置无效: {error}", outbound.tag))?,
        ),
        None => None,
    };

    let target_endpoint = Target {
        host: host.clone(),
        port,
    };

    let xhttp_download = match transport.as_ref() {
        Some(OutboundTransport::Xhttp(xhttp)) => match &xhttp.download_settings {
            Some(dl) => {
                let (dl_endpoint, inherit_security) = match &dl.endpoint {
                    Some(raw) => {
                        let (dl_host, dl_port) =
                            crate::session::parse_endpoint(raw).ok_or_else(|| {
                                anyhow!("出站 {} 的 download_settings.endpoint 无效", outbound.tag)
                            })?;
                        (
                            Target {
                                host: dl_host,
                                port: dl_port,
                            },
                            false,
                        )
                    }
                    None => (target_endpoint.clone(), true),
                };
                let dl_version = dl.http_version.unwrap_or_else(|| xhttp.http_version());
                let (dl_tls, dl_reality, dl_server_name) = match &dl.security {
                    Some(crate::config::OutboundSecurity::Tls(tls_cfg)) => {
                        let name = match &tls_cfg.server_name {
                            Some(name) => name.clone(),
                            None => match &dl_endpoint.host {
                                Host::Ip(ip) => ip.to_string(),
                                Host::Domain(domain) => domain.clone(),
                            },
                        };
                        let client = crate::tls::client_with_options(
                            tls_cfg.ca_file.as_deref().map(std::path::Path::new),
                            &tls_cfg.certificate_sha256,
                            &name,
                            false,
                        )
                        .map_err(|error| {
                            anyhow!(
                                "出站 {} 的 download_settings TLS 配置无效: {error}",
                                outbound.tag
                            )
                        })?;
                        (Some(Arc::new(client)), None, Some(name))
                    }
                    Some(crate::config::OutboundSecurity::Reality(reality_cfg)) => {
                        let client =
                            crate::tls::reality_client::RealityClient::from_config(reality_cfg)
                                .map_err(|error| {
                                    anyhow!(
                                        "出站 {} 的 download_settings REALITY 配置无效: {error}",
                                        outbound.tag
                                    )
                                })?;
                        (None, Some(client), None)
                    }
                    None if inherit_security => {
                        let name = outbound.tls().map(|t| {
                            t.server_name
                                .clone()
                                .unwrap_or_else(|| match &dl_endpoint.host {
                                    Host::Ip(ip) => ip.to_string(),
                                    Host::Domain(domain) => domain.clone(),
                                })
                        });
                        (tls.clone(), reality.clone(), name)
                    }
                    None => (None, None, None),
                };
                #[cfg(feature = "quic")]
                let dl_quic = if dl_version == crate::config::OutboundHttpVersion::Http3 {
                    #[cfg(feature = "transport-http")]
                    {
                        let client = dl_tls.as_ref().ok_or_else(|| {
                            anyhow!("出站 {} 的 download_settings HTTP/3 缺少 TLS", outbound.tag)
                        })?;
                        let name = dl_server_name.unwrap_or_else(|| match &dl_endpoint.host {
                            Host::Ip(ip) => ip.to_string(),
                            Host::Domain(domain) => domain.clone(),
                        });
                        let quic_cfg = dl
                            .quic
                            .clone()
                            .or_else(|| xhttp.quic.clone())
                            .unwrap_or_default();
                        Some(Arc::new(
                            crate::transport::v2ray_quic_client::ClientPrepared::with_quic(
                                client.config.clone(),
                                name,
                                &quic_cfg,
                            ),
                        ))
                    }
                    #[cfg(not(feature = "transport-http"))]
                    {
                        let _ = &dl_server_name;
                        return Err(anyhow!(
                            "出站 {} 的 download_settings HTTP/3 需要 transport-http 功能",
                            outbound.tag
                        ));
                    }
                } else {
                    None
                };
                #[cfg(not(feature = "quic"))]
                if dl_version == crate::config::OutboundHttpVersion::Http3 {
                    let _ = &dl_server_name;
                    return Err(anyhow!(
                        "出站 {} 的 download_settings HTTP/3 需要 quic 与 transport-http 功能",
                        outbound.tag
                    ));
                }
                let dl_host = dl
                    .host
                    .clone()
                    .or_else(|| xhttp.host.clone())
                    .unwrap_or_else(|| match &dl_endpoint.host {
                        Host::Ip(std::net::IpAddr::V6(ip)) => {
                            format!("[{ip}]:{}", dl_endpoint.port)
                        }
                        Host::Ip(ip) => format!("{ip}:{}", dl_endpoint.port),
                        Host::Domain(domain) => format!("{domain}:{}", dl_endpoint.port),
                    });
                let dl_alpn: Option<&[u8]> = match dl_version {
                    crate::config::OutboundHttpVersion::Http1 => Some(b"http/1.1"),
                    crate::config::OutboundHttpVersion::Http2 => Some(b"h2"),
                    crate::config::OutboundHttpVersion::Http3 => Some(b"h3"),
                };
                let dl_tls_connector = dl_tls.as_ref().map(|tls| match dl_alpn {
                    Some(alpn) => {
                        let mut cfg = (*tls.config).clone();
                        cfg.alpn_protocols = vec![alpn.to_vec()];
                        tokio_rustls::TlsConnector::from(Arc::new(cfg))
                    }
                    None => tokio_rustls::TlsConnector::from(tls.config.clone()),
                });
                Some(Arc::new(crate::route::XhttpDownloadPrepared {
                    endpoint: dl_endpoint,
                    http_version: dl_version,
                    path: dl
                        .path
                        .clone()
                        .or_else(|| xhttp.path.clone())
                        .unwrap_or_else(|| "/".into()),
                    host: dl_host,
                    headers: if dl.headers.is_empty() {
                        xhttp.headers.clone()
                    } else {
                        dl.headers.clone()
                    },
                    x_padding: dl.x_padding.or(xhttp.x_padding),
                    tls: dl_tls,
                    tls_connector: dl_tls_connector,
                    reality: dl_reality,
                    #[cfg(feature = "quic")]
                    quic: dl_quic,
                }))
            }
            None => None,
        },
        _ => None,
    };

    let driver: Arc<dyn OutboundDriver> = match &outbound.spec {
        OutboundSpec::Socks5(s) => Arc::new(Socks5Driver {
            credentials: match (&s.username, &s.password) {
                (Some(u), Some(p)) => {
                    Some((Arc::<str>::from(u.as_str()), Arc::<str>::from(p.as_str())))
                }
                _ => None,
            },
        }),
        OutboundSpec::Http(s) => Arc::new(HttpDriver {
            credentials: match (&s.username, &s.password) {
                (Some(u), Some(p)) => {
                    Some((Arc::<str>::from(u.as_str()), Arc::<str>::from(p.as_str())))
                }
                _ => None,
            },
        }),
        OutboundSpec::Vless(s) => {
            #[cfg(feature = "vless")]
            {
                let encryption = match &s.encryption {
                    Some(value) => {
                        let parsed = crate::config::vless_encryption::parse_client(value)
                            .map_err(|error| {
                                anyhow!(
                                    "出站 {} 的 vless encryption 配置无效: {error}",
                                    outbound.tag
                                )
                            })?
                            .ok_or_else(|| {
                                anyhow!("出站 {} 的 vless encryption 不得为空", outbound.tag)
                            })?;
                        Some(Arc::new(
                            crate::transport::vless_encryption::ClientPrepared::new(&parsed)
                                .map_err(|error| {
                                    anyhow!(
                                        "出站 {} 的 vless encryption 初始化失败: {error}",
                                        outbound.tag
                                    )
                                })?,
                        ))
                    }
                    None => None,
                };
                Arc::new(VlessDriver {
                    uuid: crate::config::parse_uuid(&s.uuid),
                    flow: s.flow.unwrap_or_default(),
                    encryption,
                })
            }
            #[cfg(not(feature = "vless"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 vless 功能（编译时需启用 --features vless）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Vmess(s) => {
            #[cfg(feature = "vmess")]
            {
                Arc::new(VmessDriver {
                    uuid: crate::config::parse_uuid(&s.uuid),
                    cipher: s.cipher,
                    packet_encoding: s.packet_encoding,
                })
            }
            #[cfg(not(feature = "vmess"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 vmess 功能（编译时需启用 --features vmess）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Trojan(s) => {
            #[cfg(feature = "trojan")]
            {
                Arc::new(TrojanDriver {
                    digest: crate::protocol::trojan::password_digest(&s.password),
                })
            }
            #[cfg(not(feature = "trojan"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 trojan 功能（编译时需启用 --features trojan）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Shadowsocks(s) => {
            #[cfg(feature = "shadowsocks")]
            {
                Arc::new(ShadowsocksDriver {
                    method: s.method,
                    password: Arc::<str>::from(s.password.as_str()),
                    udp_over_tcp: s.udp_over_tcp,
                })
            }
            #[cfg(not(feature = "shadowsocks"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 shadowsocks 功能（编译时需启用 --features shadowsocks）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Anytls(s) => {
            #[cfg(feature = "anytls")]
            {
                let padding = Arc::new(crate::transport::anytls_padding::SharedScheme::default());
                let pool = Arc::new(crate::transport::anytls_client::pool::Pool::new(
                    s.to_options(),
                    padding.clone(),
                ));
                Arc::new(AnyTlsDriver {
                    password: Arc::<str>::from(s.password.as_str()),
                    padding,
                    pool,
                })
            }
            #[cfg(not(feature = "anytls"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 anytls 功能（编译时需启用 --features anytls）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Snell(s) => {
            #[cfg(feature = "snell")]
            {
                let options = Arc::new(s.to_options());
                let pool = s
                    .reuse
                    .then(|| Arc::new(crate::protocol::snell::client::reuse::Pool::default()));
                Arc::new(SnellDriver { options, pool })
            }
            #[cfg(not(feature = "snell"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 snell 功能（编译时需启用 --features snell）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Naive(s) => {
            #[cfg(feature = "naive")]
            {
                Arc::new(NaiveDriver {
                    credentials: (
                        Arc::<str>::from(s.username.as_str()),
                        Arc::<str>::from(s.password.as_str()),
                    ),
                    options: Arc::new(s.to_options()),
                })
            }
            #[cfg(not(feature = "naive"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 naive 功能（编译时需启用 --features naive）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::ShadowTls(s) => {
            #[cfg(feature = "shadowtls")]
            {
                let tls = tls
                    .clone()
                    .ok_or_else(|| anyhow!("出站 {} 缺少 TLS 配置", outbound.tag))?;
                let client = crate::transport::shadowtls::ShadowTlsClient::new(&s.password, tls)
                    .map_err(|error| {
                        anyhow!(
                            "出站 {} 的 ShadowTLS 客户端初始化失败: {error}",
                            outbound.tag
                        )
                    })?;
                Arc::new(ShadowTlsDriver { client })
            }
            #[cfg(not(feature = "shadowtls"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 shadowtls 功能（编译时需启用 --features shadowtls）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Hysteria2(s) => {
            #[cfg(feature = "hysteria2")]
            {
                let tls = outbound
                    .tls()
                    .ok_or_else(|| anyhow!("出站 {} 缺少 TLS 配置", outbound.tag))?;
                let tls_cfg = crate::tls::client_config_with_options(
                    tls.ca_file.as_deref().map(std::path::Path::new),
                    &tls.certificate_sha256,
                    rustls::DEFAULT_VERSIONS,
                    &[b"h3"],
                )
                .map_err(|error| anyhow!("出站 {} 的 TLS 配置无效: {error}", outbound.tag))?;
                let server_name = outbound
                    .tls()
                    .and_then(|tls| tls.server_name.clone())
                    .unwrap_or_else(|| match &host {
                        Host::Ip(ip) => ip.to_string(),
                        Host::Domain(domain) => domain.clone(),
                    });
                let obfs =
                    crate::transport::hysteria2::client_obfs(s.obfs.as_ref()).map_err(|error| {
                        anyhow!("出站 {} 的 hysteria2 obfs 无效: {error}", outbound.tag)
                    })?;
                let bandwidth =
                    crate::transport::hysteria2::Bandwidth::from_mbps(s.up_mbps, s.down_mbps)
                        .map_err(|error| {
                            anyhow!("出站 {} 的 hysteria2 bandwidth 无效: {error}", outbound.tag)
                        })?;
                let congestion_control =
                    crate::transport::hysteria2::FallbackCongestion::parse_with_profile(
                        s.congestion_control.as_deref(),
                        s.bbr_profile.as_deref(),
                    )
                    .map_err(|error| {
                        anyhow!(
                            "出站 {} 的 hysteria2 congestion_control 无效: {error}",
                            outbound.tag
                        )
                    })?;
                Arc::new(Hysteria2Driver {
                    prepared: Arc::new(crate::transport::hysteria2::ClientPrepared::new(
                        target_endpoint.clone(),
                        tls_cfg,
                        server_name,
                        s.password.clone(),
                        obfs,
                        bandwidth,
                        congestion_control,
                        s.disable_loss_compensation,
                    )),
                })
            }
            #[cfg(not(feature = "hysteria2"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 hysteria2 功能（编译时需启用 --features hysteria2）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Tuic(s) => {
            #[cfg(feature = "tuic")]
            {
                let tls = outbound
                    .tls()
                    .ok_or_else(|| anyhow!("出站 {} 缺少 TLS 配置", outbound.tag))?;
                let tls_cfg = crate::tls::client_config_with_options(
                    tls.ca_file.as_deref().map(std::path::Path::new),
                    &tls.certificate_sha256,
                    rustls::DEFAULT_VERSIONS,
                    &[],
                )
                .map_err(|error| anyhow!("出站 {} 的 TLS 配置无效: {error}", outbound.tag))?;
                let server_name = outbound
                    .tls()
                    .and_then(|tls| tls.server_name.clone())
                    .unwrap_or_else(|| match &host {
                        Host::Ip(ip) => ip.to_string(),
                        Host::Domain(domain) => domain.clone(),
                    });
                let uuid = crate::config::parse_uuid(&s.uuid)
                    .ok_or_else(|| anyhow!("出站 {} 的 uuid 无效", outbound.tag))?;
                let prepared = crate::transport::tuic_client::ClientPrepared::new(
                    target_endpoint.clone(),
                    tls_cfg,
                    server_name,
                    uuid,
                    s.password.clone(),
                    s.to_options(),
                )
                .map_err(|error| anyhow!("出站 {} 的TUIC策略无效: {error}", outbound.tag))?;
                Arc::new(TuicDriver {
                    prepared: Arc::new(prepared),
                    udp_mode: s.udp_relay_mode,
                })
            }
            #[cfg(not(feature = "tuic"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 tuic 功能（编译时需启用 --features tuic）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Nw3Vector(s) => {
            #[cfg(feature = "nw3")]
            {
                let parsed = url::Url::parse(&s.url)
                    .map_err(|error| anyhow!("出站 {} 的 url 无效: {error}", outbound.tag))?;
                let client =
                    nowhere::VectorClient::new(parsed, nowhere::Logger).map_err(|error| {
                        anyhow!("出站 {} 的 Vector 配置无效: {error}", outbound.tag)
                    })?;
                Arc::new(Nw3VectorDriver {
                    client: Arc::new(client),
                })
            }
            #[cfg(not(feature = "nw3"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 nw3 功能（编译时需启用 --features nw3）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Wireguard(s) => {
            #[cfg(feature = "wireguard")]
            {
                let config = crate::transport::wireguard::WireguardConfig::from_outbound(s)
                    .map_err(|error| {
                        anyhow!("出站 {} 的 wireguard 配置无效: {error}", outbound.tag)
                    })?;
                Arc::new(WireguardDriver {
                    outbound: Arc::new(crate::transport::wireguard::WireguardOutbound::new(config)),
                })
            }
            #[cfg(not(feature = "wireguard"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 wireguard 功能（编译时需启用 --features wireguard）",
                    outbound.tag
                ));
            }
        }
        _ => return Err(anyhow!("出站 {} 不是上游代理", outbound.tag)),
    };

    let tls_connector = tls.as_ref().map(|tls| {
        let alpn = crate::forward::transport_alpn_parts(driver.as_ref(), transport.as_ref());
        match alpn {
            Some(alpn) => {
                let mut config = (*tls.config).clone();
                config.alpn_protocols = vec![alpn.to_vec()];
                tokio_rustls::TlsConnector::from(Arc::new(config))
            }
            None => tokio_rustls::TlsConnector::from(tls.config.clone()),
        }
    });

    Ok(Arc::new(ProxyOutbound {
        kind,
        endpoint: target_endpoint,
        transport,
        xhttp_download,
        #[cfg(feature = "transport-kcp")]
        kcp,
        #[cfg(feature = "quic")]
        quic,
        tls,
        tls_connector,
        reality,
        via,
        driver,
    }))
}
