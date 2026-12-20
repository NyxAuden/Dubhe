//! 非 TCP / UDP / 自定义 `InboundInstance` 实现（取代原 UdpListener 与 portals）。

use super::*;

#[cfg(feature = "wireguard")]
pub(in crate::runtime) struct WireguardInbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) server: Arc<crate::transport::wireguard_server::WireguardServer>,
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
pub(in crate::runtime) struct Hysteria2Inbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) socket: UdpSocket,
    pub(in crate::runtime) tls: Arc<rustls::ServerConfig>,
    pub(in crate::runtime) options: crate::transport::hysteria2::Options,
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
pub(in crate::runtime) struct TuicInbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) socket: std::net::UdpSocket,
    pub(in crate::runtime) prepared: crate::transport::tuic::Prepared,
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
pub(in crate::runtime) struct Nw3PortalInbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) portal: nowhere::Portal,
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
pub(in crate::runtime) struct XhttpH3Inbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) socket: UdpSocket,
    pub(in crate::runtime) tls: Arc<rustls::ServerConfig>,
    pub(in crate::runtime) config: Arc<Inbound>,
    #[cfg(feature = "vmess")]
    pub(in crate::runtime) vmess: Option<Arc<vmess::Prepared>>,
    pub(in crate::runtime) pool: Arc<crate::transport::xhttp::Pool>,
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

pub(in crate::runtime) struct DokodemoUdpInbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) socket: UdpSocket,
    pub(in crate::runtime) config: Arc<Inbound>,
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
pub(in crate::runtime) struct V2rayQuicInbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) socket: UdpSocket,
    pub(in crate::runtime) tls: Arc<rustls::ServerConfig>,
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) vmess: Option<Arc<vmess::Prepared>>,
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
pub(in crate::runtime) struct KcpInbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) socket: UdpSocket,
    pub(in crate::runtime) prepared: Arc<crate::transport::kcp::Prepared>,
    pub(in crate::runtime) tls: Option<TlsAcceptor>,
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) vmess: Option<Arc<vmess::Prepared>>,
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
pub(in crate::runtime) struct NaiveH3Inbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) socket: UdpSocket,
    pub(in crate::runtime) tls: Arc<rustls::ServerConfig>,
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) handshakes: Arc<Semaphore>,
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

#[cfg(feature = "trusttunnel")]
pub(in crate::runtime) struct TrustTunnelH3Inbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) socket: UdpSocket,
    pub(in crate::runtime) tls: Arc<rustls::ServerConfig>,
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) handshakes: Arc<Semaphore>,
}

#[cfg(feature = "trusttunnel")]
impl InboundInstance for TrustTunnelH3Inbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(crate::transport::trusttunnel::h3::serve(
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
pub(in crate::runtime) struct ShadowsocksUdpInbound {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) address: SocketAddr,
    pub(in crate::runtime) socket: UdpSocket,
    pub(in crate::runtime) prepared: Arc<shadowsocks::Prepared>,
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
        Box::pin(super::super::udp::shadowsocks::serve(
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
