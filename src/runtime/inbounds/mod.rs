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

mod detour;
mod tcp_protocol;
mod tcp_transport;
#[cfg(feature = "vless")]
mod tcp_vless;
mod udp;

#[cfg(feature = "vmess")]
pub(super) use detour::PlainVmessStreamHandler;
#[cfg(feature = "shadowsocks")]
pub(super) use detour::ShadowsocksStreamHandler;
#[cfg(feature = "snell")]
pub(super) use detour::SnellStreamHandler;
pub(super) use detour::{HttpStreamHandler, MixedStreamHandler, Socks5StreamHandler};

pub(super) use udp::DokodemoUdpInbound;
#[cfg(feature = "hysteria2")]
pub(super) use udp::Hysteria2Inbound;
#[cfg(feature = "transport-kcp")]
pub(super) use udp::KcpInbound;
#[cfg(feature = "naive")]
pub(super) use udp::NaiveH3Inbound;
#[cfg(feature = "nw3")]
pub(super) use udp::Nw3PortalInbound;
#[cfg(feature = "shadowsocks")]
pub(super) use udp::ShadowsocksUdpInbound;
#[cfg(feature = "trusttunnel")]
pub(super) use udp::TrustTunnelH3Inbound;
#[cfg(feature = "tuic")]
pub(super) use udp::TuicInbound;
#[cfg(feature = "transport-quic")]
pub(super) use udp::V2rayQuicInbound;
#[cfg(feature = "wireguard")]
pub(super) use udp::WireguardInbound;
#[cfg(all(feature = "transport-http", feature = "quic"))]
pub(super) use udp::XhttpH3Inbound;

#[cfg(feature = "anytls")]
pub(super) use tcp_transport::AnyTlsTcpHandler;
pub(super) use tcp_transport::DokodemoTcpHandler;
#[cfg(feature = "naive")]
pub(super) use tcp_transport::NaiveTcpHandler;
#[cfg(feature = "shadowtls")]
pub(super) use tcp_transport::ShadowTlsTcpHandler;
#[cfg(feature = "sudoku")]
pub(super) use tcp_transport::SudokuTcpHandler;
#[cfg(feature = "trusttunnel")]
pub(super) use tcp_transport::TrustTunnelTcpHandler;
#[cfg(feature = "transport-http")]
pub(super) use tcp_transport::{
    GrpcTcpHandler, HttpUpgradeTcpHandler, V2rayHttpTcpHandler, WsTcpHandler, XhttpTcpHandler,
};

#[cfg(feature = "shadowsocks")]
pub(super) use tcp_protocol::ShadowsocksTcpHandler;
#[cfg(feature = "snell")]
pub(super) use tcp_protocol::SnellTcpHandler;
pub(super) use tcp_protocol::{HttpTcpHandler, MixedTcpHandler, Socks5TcpHandler};
#[cfg(feature = "trojan")]
pub(super) use tcp_protocol::{TrojanRealityTcpHandler, TrojanTcpHandler};
#[cfg(feature = "vmess")]
pub(super) use tcp_protocol::{VmessRealityTcpHandler, VmessTcpHandler};

#[cfg(feature = "vless")]
pub(super) use tcp_vless::{VlessRealityTcpHandler, VlessTcpHandler};
