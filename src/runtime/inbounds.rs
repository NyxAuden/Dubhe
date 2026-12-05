//! 各入站协议/传输的 `InboundInstance`、`TcpHandler` 与 `StreamHandler` 实现。
//!
//! 每种入站只持有自身所需的 `Prepared` / `Tls` 状态，消灭集中式 `Listener`
//! 9-Option 状态袋、`UdpListener` 8 路枚举与 `Detour` 6 路枚举。

use super::*;
use crate::{
    admission::HandshakePermits,
    plugin::{
        BoxFuture, InboundInstance, InboundRunContext, StreamHandler, TcpConnectionContext,
        TcpHandler,
    },
};

// ---------------------------------------------------------------------------
// Detour StreamHandler 实现（取代原 6 路 Detour 枚举）
// ---------------------------------------------------------------------------

#[cfg(feature = "shadowsocks")]
pub(super) struct ShadowsocksStreamHandler {
    pub(super) tag: String,
    pub(super) prepared: Arc<shadowsocks::Prepared>,
}

#[cfg(feature = "shadowsocks")]
impl StreamHandler for ShadowsocksStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            shadowsocks::serve_generic(stream, self.prepared.clone(), ctx, &self.tag, handshake)
                .await
        })
    }
}

#[cfg(feature = "snell")]
#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(super) struct SnellStreamHandler {
    pub(super) tag: String,
    pub(super) prepared: Arc<snell::Prepared>,
}

#[cfg(feature = "snell")]
impl StreamHandler for SnellStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            snell::serve_stream(stream, self.prepared.clone(), ctx, &self.tag, handshake).await
        })
    }
}

#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(super) struct Socks5StreamHandler {
    pub(super) tag: String,
    pub(super) users: Vec<crate::config::User>,
}

impl StreamHandler for Socks5StreamHandler {
    fn serve_stream<'a>(
        &'a self,
        stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            serve_socks5_detoured(stream, &self.tag, &self.users, ctx, deadline, handshake).await
        })
    }
}

#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(super) struct HttpStreamHandler {
    pub(super) tag: String,
    pub(super) users: Vec<crate::config::User>,
}

impl StreamHandler for HttpStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            serve_http(
                stream,
                &self.tag,
                &self.users,
                None,
                ctx.clone(),
                deadline,
                handshake,
                ctx.shutdown.clone(),
                ctx.shutdown.clone(),
            )
            .await
        })
    }
}

#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(super) struct MixedStreamHandler {
    pub(super) tag: String,
    pub(super) users: Vec<crate::config::User>,
}

impl StreamHandler for MixedStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        mut stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            let mut first = [0u8; 1];
            timeout(deadline, stream.read_exact(&mut first))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mixed 首字节超时"))??;
            let stream = dubhe_core::stream::PrefixReader::new(first.to_vec(), stream);
            if first[0] == 5 {
                serve_socks5_detoured(stream, &self.tag, &self.users, ctx, deadline, handshake)
                    .await
            } else {
                serve_http(
                    stream,
                    &self.tag,
                    &self.users,
                    None,
                    ctx.clone(),
                    deadline,
                    handshake,
                    ctx.shutdown.clone(),
                    ctx.shutdown.clone(),
                )
                .await
            }
        })
    }
}

#[cfg(feature = "vmess")]
#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(super) struct PlainVmessStreamHandler {
    pub(super) tag: String,
    pub(super) prepared: Arc<vmess::Prepared>,
}

#[cfg(feature = "vmess")]
impl StreamHandler for PlainVmessStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        mut stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            let (stream, accepted) = timeout(deadline, async {
                let accepted = self.prepared.handshake(&mut stream, false).await?;
                Ok::<_, io::Error>((stream, accepted))
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "VMess 认证超时"))??;
            let allow_udp = self.prepared.allow_udp();
            drop(handshake);
            serve_vmess(stream, accepted, &self.tag, ctx, deadline, allow_udp).await
        })
    }
}

// ---------------------------------------------------------------------------
// 非 TCP / UDP / 自定义 InboundInstance 实现（取代原 UdpListener 与 portals）
// ---------------------------------------------------------------------------

#[cfg(feature = "wireguard")]
pub(super) struct WireguardInbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) server: Arc<crate::transport::wireguard_server::WireguardServer>,
}

#[cfg(feature = "wireguard")]
impl InboundInstance for WireguardInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(async move {
            let initial = self.server.stats();
            tracing::info!(
                event = "inbound_ready",
                inbound = self.tag,
                rx = initial.received_datagrams,
                tx = initial.sent_datagrams,
                queued = initial.queued_datagrams
            );
            let local_stop = runtime.stop.child_token();
            let sampler = self.server.clone();
            let global = runtime.context.stats.clone();
            let interval = Duration::from_millis(runtime.context.limits.stats_interval_ms);
            let sampler_stop = local_stop.clone();
            let sampler_task = async move {
                let mut last = sampler.stats();
                loop {
                    tokio::select! {
                        biased;
                        _ = sampler_stop.cancelled() => break,
                        _ = tokio::time::sleep(interval) => {}
                    }
                    let now = sampler.stats();
                    let auth = (now.invalid_packets + now.unknown_peers)
                        .saturating_sub(last.invalid_packets + last.unknown_peers);
                    global.reject_many(auth);
                    last = now;
                }
            };
            let server = self.server;
            let stop = runtime.stop;
            let force = runtime.force;
            let driver_task = async move {
                let driver = server.clone().run();
                tokio::pin!(driver);
                let result = tokio::select! {
                    biased;
                    result = &mut driver => result,
                    _ = stop.cancelled() => {
                        server.shutdown();
                        driver.await
                    }
                    _ = force.cancelled() => {
                        server.shutdown();
                        driver.await
                    }
                };
                local_stop.cancel();
                result
            };
            let ((), result) = tokio::join!(sampler_task, driver_task);
            result
        })
    }
}

#[cfg(feature = "hysteria2")]
pub(super) struct Hysteria2Inbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) socket: UdpSocket,
    pub(super) tls: Arc<rustls::ServerConfig>,
    pub(super) options: crate::transport::hysteria2::Options,
}

#[cfg(feature = "hysteria2")]
impl InboundInstance for Hysteria2Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(crate::transport::hysteria2::serve(
            self.socket,
            self.tls,
            self.options,
            runtime.context,
            runtime.shared,
            runtime.stop,
            runtime.force,
        ))
    }
}

#[cfg(feature = "tuic")]
pub(super) struct TuicInbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) socket: std::net::UdpSocket,
    pub(super) prepared: crate::transport::tuic::Prepared,
}

#[cfg(feature = "tuic")]
impl InboundInstance for TuicInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(crate::transport::tuic::serve(
            self.socket,
            self.prepared,
            runtime.context,
            runtime.shared,
            runtime.stop,
            runtime.force,
        ))
    }
}

#[cfg(feature = "nw3")]
pub(super) struct Nw3PortalInbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) portal: nowhere::Portal,
}

#[cfg(feature = "nw3")]
impl InboundInstance for Nw3PortalInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn blocks_hot_reload(&self) -> bool {
        true
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(async move {
            tracing::info!(event = "inbound_ready", inbound = self.tag);
            tokio::select! {
                result = transport::nw3::serve(self.portal, runtime.stop) => result,
                _ = runtime.force.cancelled() => Ok(()),
            }
        })
    }
}

#[cfg(all(feature = "transport-http", feature = "quic"))]
pub(super) struct XhttpH3Inbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) socket: UdpSocket,
    pub(super) tls: Arc<rustls::ServerConfig>,
    pub(super) config: Arc<Inbound>,
    #[cfg(feature = "vmess")]
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
    pub(super) pool: Arc<crate::transport::xhttp::Pool>,
}

#[cfg(all(feature = "transport-http", feature = "quic"))]
impl InboundInstance for XhttpH3Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(crate::transport::xhttp::serve_quic(
            self.socket,
            self.tls,
            self.config,
            self.vmess,
            runtime.context,
            runtime.shared,
            self.pool,
            runtime.stop,
            runtime.force,
        ))
    }
}

pub(super) struct DokodemoUdpInbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) socket: UdpSocket,
    pub(super) config: Arc<Inbound>,
}

impl InboundInstance for DokodemoUdpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn blocks_hot_reload(&self) -> bool {
        true
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(crate::transport::dokodemo::serve_udp(
            self.socket,
            self.config,
            runtime.context,
            runtime.stop,
            runtime.force,
        ))
    }
}

#[cfg(feature = "transport-quic")]
pub(super) struct V2rayQuicInbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) socket: UdpSocket,
    pub(super) tls: Arc<rustls::ServerConfig>,
    pub(super) config: Arc<Inbound>,
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-quic")]
impl InboundInstance for V2rayQuicInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(crate::transport::v2ray_quic::serve(
            self.socket,
            self.tls,
            self.config,
            self.vmess,
            runtime.context,
            runtime.shared,
            runtime.stop,
            runtime.force,
        ))
    }
}

#[cfg(feature = "transport-kcp")]
pub(super) struct KcpInbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) socket: UdpSocket,
    pub(super) prepared: Arc<crate::transport::kcp::Prepared>,
    pub(super) tls: Option<TlsAcceptor>,
    pub(super) config: Arc<Inbound>,
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-kcp")]
impl InboundInstance for KcpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(crate::transport::kcp::serve(
            self.socket,
            self.prepared,
            self.tls,
            self.config,
            self.vmess,
            runtime.context,
            runtime.shared,
            runtime.stop,
            runtime.force,
        ))
    }
}

#[cfg(feature = "naive")]
pub(super) struct NaiveH3Inbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) socket: UdpSocket,
    pub(super) tls: Arc<rustls::ServerConfig>,
    pub(super) config: Arc<Inbound>,
    pub(super) handshakes: Arc<Semaphore>,
}

#[cfg(feature = "naive")]
impl InboundInstance for NaiveH3Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(crate::transport::naive_h3::serve(
            self.socket,
            self.tls,
            self.config,
            runtime.context,
            runtime.shared,
            runtime.slots,
            self.handshakes,
            runtime.grpc_slots,
            runtime.stop,
            runtime.force,
        ))
    }
}

#[cfg(feature = "shadowsocks")]
pub(super) struct ShadowsocksUdpInbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) socket: UdpSocket,
    pub(super) prepared: Arc<shadowsocks::Prepared>,
}

#[cfg(feature = "shadowsocks")]
impl InboundInstance for ShadowsocksUdpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(udp::shadowsocks::serve(
            self.socket,
            self.prepared,
            runtime.context,
            runtime.shared,
            self.tag,
            runtime.stop,
            runtime.force,
        ))
    }
}

// ---------------------------------------------------------------------------
// TCP TcpHandler 实现（取代 accept_loop 中 14 路 if/else 协议分派）
// ---------------------------------------------------------------------------

#[cfg(feature = "transport-http")]
pub(super) struct GrpcTcpHandler {
    pub(super) config: Arc<Inbound>,
    pub(super) security: Option<tls::InboundSecurity>,
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for GrpcTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::grpc::serve(
            stream,
            self.config.clone(),
            self.security.clone(),
            self.vmess.clone(),
            conn.ctx,
            conn.handshake,
            conn.grpc_slots,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "naive")]
pub(super) struct NaiveTcpHandler {
    pub(super) config: Arc<Inbound>,
    pub(super) tls: Option<tls::ServerTls>,
}

#[cfg(feature = "naive")]
impl TcpHandler for NaiveTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::naive::serve(
            stream,
            self.config.clone(),
            self.tls.clone(),
            conn.ctx,
            conn.handshake,
            conn.grpc_slots,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "anytls")]
pub(super) struct AnyTlsTcpHandler {
    pub(super) prepared: Arc<crate::transport::anytls::Prepared>,
    pub(super) tls: Option<tls::ServerTls>,
}

#[cfg(feature = "anytls")]
impl TcpHandler for AnyTlsTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::anytls::serve(
            stream,
            self.prepared.clone(),
            self.tls.clone(),
            conn.ctx,
            conn.handshake,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "transport-http")]
pub(super) struct HttpUpgradeTcpHandler {
    pub(super) config: Arc<Inbound>,
    pub(super) security: Option<tls::InboundSecurity>,
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for HttpUpgradeTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::httpupgrade::serve(
            stream,
            self.config.clone(),
            self.security.clone(),
            self.vmess.clone(),
            conn.ctx,
            conn.handshake,
            conn.stop,
            conn.force,
        ))
    }
}

pub(super) struct DokodemoTcpHandler {
    pub(super) config: Arc<Inbound>,
}

impl TcpHandler for DokodemoTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            crate::transport::dokodemo::serve(
                stream,
                self.config.clone(),
                conn.ctx,
                conn.handshake,
                deadline,
            )
            .await
        })
    }
}

#[cfg(feature = "transport-http")]
pub(super) struct V2rayHttpTcpHandler {
    pub(super) config: Arc<Inbound>,
    pub(super) tls: Option<tls::ServerTls>,
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for V2rayHttpTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::v2ray_http::serve(
            stream,
            self.config.clone(),
            self.tls.clone(),
            self.vmess.clone(),
            conn.ctx,
            conn.handshake,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "transport-http")]
pub(super) struct XhttpTcpHandler {
    pub(super) config: Arc<Inbound>,
    pub(super) security: Option<tls::InboundSecurity>,
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
    pub(super) pool: Arc<crate::transport::xhttp::Pool>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for XhttpTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::xhttp::serve(
            stream,
            self.config.clone(),
            self.security.clone(),
            self.vmess.clone(),
            conn.ctx,
            self.pool.clone(),
            conn.handshake,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "transport-http")]
pub(super) struct WsTcpHandler {
    pub(super) config: Arc<Inbound>,
    pub(super) security: Option<tls::InboundSecurity>,
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for WsTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            handle_websocket(
                stream,
                &self.config,
                self.security.clone(),
                self.vmess.clone(),
                conn.ctx,
                conn.handshake,
            )
            .await
        })
    }
}

#[cfg(feature = "snell")]
pub(super) struct SnellTcpHandler {
    pub(super) tag: String,
    pub(super) prepared: Arc<snell::Prepared>,
}

#[cfg(feature = "snell")]
impl TcpHandler for SnellTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            snell::serve(
                stream,
                self.prepared.clone(),
                conn.ctx,
                &self.tag,
                conn.handshake,
            )
            .await
        })
    }
}

#[cfg(feature = "shadowtls")]
pub(super) struct ShadowTlsTcpHandler {
    pub(super) prepared: Arc<crate::transport::shadowtls::Prepared>,
    pub(super) detour: Arc<dyn StreamHandler>,
}

#[cfg(feature = "shadowtls")]
impl TcpHandler for ShadowTlsTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            match crate::transport::shadowtls::accept(
                stream,
                self.prepared.clone(),
                conn.ctx.clone(),
                conn.handshake,
            )
            .await?
            {
                crate::transport::shadowtls::AuthOutcome::Authenticated { stream, permit } => {
                    self.detour
                        .serve_stream(Box::new(stream), conn.ctx, permit)
                        .await
                }
                crate::transport::shadowtls::AuthOutcome::Fallback => Ok(()),
            }
        })
    }
}

#[cfg(feature = "vmess")]
pub(super) struct VmessRealityTcpHandler {
    pub(super) tag: String,
    pub(super) vmess: Arc<vmess::Prepared>,
    pub(super) reality: Arc<tls::reality::Prepared>,
}

#[cfg(feature = "vmess")]
impl TcpHandler for VmessRealityTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            handle_vmess_reality(
                stream,
                &self.tag,
                self.vmess.clone(),
                self.reality.clone(),
                conn.ctx,
                conn.handshake,
            )
            .await
        })
    }
}

#[cfg(feature = "vmess")]
pub(super) struct VmessTcpHandler {
    pub(super) tag: String,
    pub(super) tls: Option<tls::ServerTls>,
    pub(super) vmess: Arc<vmess::Prepared>,
}

#[cfg(feature = "vmess")]
impl TcpHandler for VmessTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            handle_vmess(
                stream,
                &self.tag,
                self.tls.clone(),
                self.vmess.clone(),
                conn.ctx,
                conn.handshake,
            )
            .await
        })
    }
}

pub(super) struct Socks5TcpHandler {
    pub(super) tag: String,
    pub(super) users: Vec<crate::config::User>,
}

impl TcpHandler for Socks5TcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            serve_socks5(
                stream,
                &self.tag,
                &self.users,
                conn.ctx,
                deadline,
                conn.handshake,
            )
            .await
        })
    }
}

pub(super) struct HttpTcpHandler {
    pub(super) tag: String,
    pub(super) users: Vec<crate::config::User>,
    pub(super) tls: Option<tls::ServerTls>,
}

impl TcpHandler for HttpTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            serve_http_tcp(
                stream,
                &self.tag,
                &self.users,
                self.tls.clone(),
                conn.ctx,
                deadline,
                conn.handshake,
                conn.stop,
                conn.force,
            )
            .await
        })
    }
}

pub(super) struct MixedTcpHandler {
    pub(super) tag: String,
    pub(super) users: Vec<crate::config::User>,
    pub(super) tls: Option<tls::ServerTls>,
}

impl TcpHandler for MixedTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let absolute = tokio::time::Instant::now() + deadline;
            let (stream, socks5): (Box<dyn tls::Io>, bool) = match self.tls.clone() {
                Some(tls) => {
                    let mut stream: Box<dyn tls::Io> = Box::new(
                        tokio::time::timeout_at(absolute, tls.accept_tcp(stream))
                            .await
                            .map_err(|_| {
                                io::Error::new(io::ErrorKind::TimedOut, "Mixed TLS 握手超时")
                            })??,
                    );
                    let mut first = [0u8; 1];
                    tokio::time::timeout_at(absolute, stream.read_exact(&mut first))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "Mixed 首字节超时")
                        })??;
                    let stream = dubhe_core::stream::PrefixReader::new(first.to_vec(), stream);
                    (Box::new(stream), first[0] == 5)
                }
                None => {
                    let mut first = [0u8; 1];
                    tokio::time::timeout_at(absolute, stream.peek(&mut first))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "Mixed 首字节超时")
                        })??;
                    (Box::new(stream), first[0] == 5)
                }
            };
            if socks5 {
                serve_socks5_stream(
                    stream,
                    &self.tag,
                    &self.users,
                    conn.ctx,
                    deadline,
                    conn.handshake,
                )
                .await
            } else {
                serve_http(
                    stream,
                    &self.tag,
                    &self.users,
                    None,
                    conn.ctx,
                    deadline,
                    conn.handshake,
                    conn.stop,
                    conn.force,
                )
                .await
            }
        })
    }
}

#[cfg(feature = "shadowsocks")]
pub(super) struct ShadowsocksTcpHandler {
    pub(super) tag: String,
    pub(super) prepared: Arc<shadowsocks::Prepared>,
}

#[cfg(feature = "shadowsocks")]
impl TcpHandler for ShadowsocksTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            shadowsocks::serve_tcp(
                stream,
                self.prepared.clone(),
                conn.ctx,
                &self.tag,
                conn.handshake,
            )
            .await
        })
    }
}

#[cfg(feature = "trojan")]
pub(super) struct TrojanTcpHandler {
    pub(super) tag: String,
    pub(super) users: Arc<trojan::PreparedUsers>,
    pub(super) fallbacks: Vec<crate::config::Fallback>,
    pub(super) tls: tls::ServerTls,
}

#[cfg(feature = "trojan")]
impl TcpHandler for TrojanTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let peer = stream.peer_addr()?;
            let local = stream.local_addr()?;
            let tls_stream = timeout(deadline, self.tls.accept_tcp(stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS超时"))??;
            let sni = tls_stream.server_name().map(str::to_owned);
            let alpn = tls_stream
                .alpn_protocol()
                .map(<[u8]>::to_vec)
                .and_then(|value| String::from_utf8(value).ok());
            let mut stream = crate::fallback::Recording::new(tls_stream);
            let attempt = timeout(deadline, async {
                if self.fallbacks.is_empty() {
                    trojan::handshake_prepared(&mut stream, &self.users).await
                } else {
                    trojan::read_request_prepared(&mut stream, &self.users).await
                }
            })
            .await;
            match attempt {
                Ok(Ok(request)) => {
                    drop(conn.handshake);
                    match request.command {
                        Command::Connect => {
                            // 认证成功后立即剥离 Recording，释放回放缓冲并允许 Linux kTLS + 直连走 splice(2)。
                            serve_trojan_connect_tls(
                                stream.into_inner(),
                                &self.tag,
                                conn.ctx,
                                &request,
                            )
                            .await
                        }
                        Command::UdpAssociate => {
                            udp::trojan(
                                stream.into_inner(),
                                conn.ctx,
                                self.tag.clone(),
                                request.user.as_deref(),
                            )
                            .await
                        }
                        Command::Bind => Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "该协议不支持 BIND",
                        )),
                    }
                }
                Ok(Err(error)) if self.fallbacks.is_empty() => Err(error),
                Err(_) if self.fallbacks.is_empty() => {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "认证超时"))
                }
                _ => {
                    drop(conn.handshake);
                    match crate::fallback::relay(
                        stream,
                        &self.fallbacks,
                        peer,
                        local,
                        &conn.ctx,
                        sni.as_deref(),
                        alpn.as_deref(),
                    )
                    .await
                    {
                        Ok(()) => Ok(()),
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "Trojan 认证失败",
                        )),
                    }
                }
            }
        })
    }
}

#[cfg(feature = "trojan")]
pub(super) struct TrojanRealityTcpHandler {
    pub(super) tag: String,
    pub(super) users: Arc<trojan::PreparedUsers>,
    pub(super) reality: Arc<tls::reality::Prepared>,
}

#[cfg(feature = "trojan")]
impl TcpHandler for TrojanRealityTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            serve_trojan_reality(
                stream,
                &self.tag,
                &self.users,
                self.reality.clone(),
                conn.ctx,
                conn.handshake,
                deadline,
            )
            .await
        })
    }
}

#[cfg(feature = "vless")]
async fn vless_accept<S>(
    mut stream: S,
    tag: &str,
    users: &vless::PreparedUsers,
    xudp: bool,
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: HandshakePermits,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let accepted = timeout(
        deadline,
        vless::handshake_with_xudp_prepared(&mut stream, users, xudp),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "认证超时"))??;
    drop(handshake);
    serve_plain_vless(stream, accepted, tag, ctx, deadline, xudp).await
}

#[cfg(feature = "vless")]
pub(super) struct VlessTcpHandler {
    pub(super) tag: String,
    pub(super) users: Arc<vless::PreparedUsers>,
    pub(super) xudp: bool,
    pub(super) fallbacks: Vec<crate::config::Fallback>,
    pub(super) tls: Option<tls::ServerTls>,
    pub(super) vless_encryption: Option<Arc<crate::transport::vless_encryption::Prepared>>,
}

#[cfg(feature = "vless")]
impl TcpHandler for VlessTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let has_vision = self.users.has_vision();
            let Some(acceptor) = &self.tls else {
                if let Some(decryption) = &self.vless_encryption {
                    let stream: Box<dyn tls::Io> = Box::new(
                        timeout(deadline, decryption.accept(stream))
                            .await
                            .map_err(|_| {
                                io::Error::new(io::ErrorKind::TimedOut, "VLESS Encryption 握手超时")
                            })??,
                    );
                    return vless_accept(
                        stream,
                        &self.tag,
                        &self.users,
                        self.xudp,
                        conn.ctx,
                        deadline,
                        conn.handshake,
                    )
                    .await;
                }
                let mut stream = stream;
                let request = timeout(
                    deadline,
                    vless::handshake_with_xudp_prepared(&mut stream, &self.users, self.xudp),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "认证超时"))??;
                drop(conn.handshake);
                return serve_plain_vless_tcp(
                    stream, request, &self.tag, conn.ctx, deadline, self.xudp,
                )
                .await;
            };
            if has_vision {
                if let Some(decryption) = &self.vless_encryption {
                    let tls_config = acceptor.config().clone();
                    let (stream, accepted) = timeout(deadline, async {
                        let controlled =
                            tls::controlled::Controlled::accept(stream, tls_config).await?;
                        let tls13 =
                            controlled.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
                        let mut encrypted = decryption.accept(controlled).await?;
                        let accepted = vless::handshake_with_flow_prepared(
                            &mut encrypted,
                            &self.users,
                            self.xudp,
                            tls13,
                        )
                        .await?;
                        Ok::<_, io::Error>((encrypted, accepted))
                    })
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS/认证超时"))??;
                    drop(conn.handshake);
                    return serve_plain_vision_vless(
                        stream, accepted, &self.tag, conn.ctx, deadline, self.xudp,
                    )
                    .await;
                }
                let (stream, accepted) = timeout(deadline, async {
                    let mut stream =
                        tls::controlled::Controlled::accept(stream, acceptor.config().clone())
                            .await?;
                    let tls13 = stream.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
                    let accepted = vless::handshake_with_flow_prepared(
                        &mut stream,
                        &self.users,
                        self.xudp,
                        tls13,
                    )
                    .await?;
                    Ok::<_, io::Error>((stream, accepted))
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS/认证超时"))??;
                drop(conn.handshake);
                return serve_controlled_vless(
                    stream, accepted, &self.tag, conn.ctx, deadline, self.xudp,
                )
                .await;
            }
            if self.fallbacks.is_empty() && self.vless_encryption.is_none() {
                let mut tls_stream = timeout(deadline, acceptor.accept_tcp(stream))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS超时"))??;
                let request = timeout(
                    deadline,
                    vless::handshake_with_xudp_prepared(&mut tls_stream, &self.users, self.xudp),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "认证超时"))??;
                drop(conn.handshake);
                return serve_plain_vless_tls(
                    tls_stream, request, &self.tag, conn.ctx, deadline, self.xudp,
                )
                .await;
            }
            let peer = stream.peer_addr()?;
            let local = stream.local_addr()?;
            let tls_stream = timeout(deadline, acceptor.accept_tcp(stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS超时"))??;
            if let Some(decryption) = &self.vless_encryption {
                let mut stream = timeout(deadline, decryption.accept(tls_stream))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "VLESS Encryption 握手超时")
                    })??;
                let request = timeout(
                    deadline,
                    vless::handshake_with_xudp_prepared(&mut stream, &self.users, self.xudp),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "认证超时"))??;
                drop(conn.handshake);
                return serve_plain_vless(
                    stream, request, &self.tag, conn.ctx, deadline, self.xudp,
                )
                .await;
            }
            let sni = tls_stream.server_name().map(str::to_owned);
            let alpn = tls_stream
                .alpn_protocol()
                .map(<[u8]>::to_vec)
                .and_then(|value| String::from_utf8(value).ok());
            let mut stream = crate::fallback::Recording::new(tls_stream);
            let attempt = timeout(deadline, async {
                if self.fallbacks.is_empty() {
                    vless::handshake_with_xudp_prepared(&mut stream, &self.users, self.xudp).await
                } else {
                    vless::read_plain_request_prepared(&mut stream, &self.users, self.xudp).await
                }
            })
            .await;
            match attempt {
                Ok(Ok(request)) => {
                    drop(conn.handshake);
                    serve_plain_vless_tls(
                        stream.into_inner(),
                        request,
                        &self.tag,
                        conn.ctx,
                        deadline,
                        self.xudp,
                    )
                    .await
                }
                Ok(Err(error)) if self.fallbacks.is_empty() => Err(error),
                Err(_) if self.fallbacks.is_empty() => {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "认证超时"))
                }
                _ => {
                    drop(conn.handshake);
                    match crate::fallback::relay(
                        stream,
                        &self.fallbacks,
                        peer,
                        local,
                        &conn.ctx,
                        sni.as_deref(),
                        alpn.as_deref(),
                    )
                    .await
                    {
                        Ok(()) => Ok(()),
                        Err(_) => Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "VLESS 认证失败",
                        )),
                    }
                }
            }
        })
    }
}

#[cfg(feature = "vless")]
pub(super) struct VlessRealityTcpHandler {
    pub(super) tag: String,
    pub(super) users: Arc<vless::PreparedUsers>,
    pub(super) xudp: bool,
    pub(super) reality: Arc<tls::reality::Prepared>,
}

#[cfg(feature = "vless")]
impl TcpHandler for VlessRealityTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            stream.set_nodelay(true)?;
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let absolute = tokio::time::Instant::now() + deadline;
            let has_vision = self.users.has_vision();
            let outer = Box::pin(self.reality.accept(stream, &conn.ctx, absolute)).await?;
            let (stream, accepted) = match outer {
                tls::reality::Accepted::Fallback { client, target } => {
                    drop(conn.handshake);
                    return self.reality.fallback(client, target).await;
                }
                tls::reality::Accepted::Local(stream) => {
                    let stream = *stream;
                    if has_vision && let Some(decryption) = conn.ctx.vless_encryption(&self.tag) {
                        let mut encrypted =
                            tokio::time::timeout_at(absolute, decryption.accept(stream))
                                .await
                                .map_err(|_| {
                                    io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        "REALITY/VLESS Encryption 超时",
                                    )
                                })??;
                        let accepted = tokio::time::timeout_at(
                            absolute,
                            vless::handshake_with_flow_prepared(
                                &mut encrypted,
                                &self.users,
                                self.xudp,
                                true,
                            ),
                        )
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "REALITY/VLESS 认证超时")
                        })??;
                        drop(conn.handshake);
                        return serve_plain_vision_vless(
                            encrypted, accepted, &self.tag, conn.ctx, deadline, self.xudp,
                        )
                        .await;
                    }
                    if let Some(prepared) = conn.ctx.vless_encryption(&self.tag) {
                        return Box::pin(serve_reality_encrypted(
                            prepared,
                            stream,
                            &self.users,
                            self.xudp,
                            &self.tag,
                            conn.ctx,
                            deadline,
                            absolute,
                            conn.handshake,
                        ))
                        .await;
                    }
                    let mut stream = stream;
                    let accepted = tokio::time::timeout_at(
                        absolute,
                        vless::handshake_with_flow_prepared(
                            &mut stream,
                            &self.users,
                            self.xudp,
                            true,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "REALITY/VLESS 认证超时")
                    })??;
                    (stream, accepted)
                }
            };
            drop(conn.handshake);
            serve_controlled_vless(stream, accepted, &self.tag, conn.ctx, deadline, self.xudp).await
        })
    }
}
