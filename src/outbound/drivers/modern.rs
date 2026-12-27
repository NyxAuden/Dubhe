//! 现代 TCP/TLS 代理出站驱动（AnyTLS / Snell / Naive / ShadowTLS）。

use std::{any::Any, fmt, io, sync::Arc, time::Duration};

#[cfg(any(feature = "snell", feature = "naive"))]
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

#[cfg(feature = "snell")]
use crate::config::SnellClientOptions;
#[cfg(feature = "naive")]
use crate::config::{NaiveClientOptions, NaiveHttpVersion};
use crate::{
    forward::{Context, OpenStream, Upstream},
    outbound::ProxyOutbound,
    plugin::{BoxFuture, OutboundDriver},
    session::Target,
};

#[cfg(any(
    feature = "snell",
    feature = "naive",
    feature = "trusttunnel",
    feature = "shadowtls"
))]
use super::super::protocol_error;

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
        tracker: crate::forward::TaskTracker,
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
        tracker: crate::forward::TaskTracker,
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
        tracker: crate::forward::TaskTracker,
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

#[cfg(feature = "trusttunnel")]
pub(crate) struct TrustTunnelDriver {
    pub(crate) credentials: (Arc<str>, Arc<str>),
    pub(crate) quic: bool,
    pub(crate) health_check: bool,
    pub(crate) pool: Arc<crate::transport::trusttunnel::client::TrustTunnelPool>,
}

#[cfg(feature = "trusttunnel")]
impl TrustTunnelDriver {
    #[allow(dead_code)]
    pub(crate) async fn health_check(
        &self,
        ctx: &Context,
        proxy: &ProxyOutbound,
    ) -> io::Result<()> {
        crate::transport::trusttunnel::client::health_check(ctx, proxy).await
    }
}

#[cfg(feature = "trusttunnel")]
impl fmt::Debug for TrustTunnelDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustTunnelDriver")
            .field("quic", &self.quic)
            .field("health_check", &self.health_check)
            .field("pooled", &true)
            .finish()
    }
}

#[cfg(feature = "trusttunnel")]
impl OutboundDriver for TrustTunnelDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn alpn_override(&self) -> Option<&'static [u8]> {
        Some(if self.quic { b"h3" } else { b"h2" })
    }

    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(crate::transport::trusttunnel::client::connect(
            ctx, proxy, target,
        ))
    }

    fn handshake_prepared<'a>(
        &'a self,
        _stream: Upstream,
        _proxy: &'a ProxyOutbound,
        _target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async {
            Err(protocol_error("TrustTunnel 出站需要内核运行时连接工厂"))
        })
    }

    fn connect_via_hop<'a>(
        &'a self,
        previous: OpenStream,
        hop: &'a ProxyOutbound,
        target: &'a Target,
        handshake: Duration,
        tracker: crate::forward::TaskTracker,
        stop: CancellationToken,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let stream = previous().await?;
            crate::transport::trusttunnel::client::connect_via_hop(
                stream, hop, target, tracker, stop, handshake,
            )
            .await
        })
    }

    fn close_pools(&self) {
        self.pool.close();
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
        _tracker: crate::forward::TaskTracker,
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
