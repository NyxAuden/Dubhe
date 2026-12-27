//! 独立传输/隧道出站驱动（Hysteria2 / TUIC / NW3 Vector / WireGuard）。

use std::{any::Any, fmt, io, sync::Arc};

#[cfg(feature = "tuic")]
use crate::config::TuicUdpRelayMode;
#[cfg(feature = "nw3")]
use crate::session::Host;
use crate::{
    forward::{Context, Upstream},
    outbound::ProxyOutbound,
    plugin::{BoxFuture, OutboundDriver},
    session::Target,
};

use super::super::protocol_error;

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
            Ok(Box::new(crate::transport::tunnel_udp::Nw3Datagram(flow))
                as Box<dyn crate::transport::tunnel_udp::DatagramSession>)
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
