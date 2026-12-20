//! 各代理出站协议的 `OutboundDriver` 实现与工厂装配。
//!
//! 每种出站协议自持专属凭据、连接池与客户端状态，彻底消除 `ProxyOutbound`
//! 的 25 字段 `Option` 袋与 `forward.rs` / `outbound.rs` / `route.rs` 中的
//! 协议类型分发。

mod factory;
#[cfg(any(
    feature = "anytls",
    feature = "snell",
    feature = "naive",
    feature = "trusttunnel",
    feature = "shadowtls"
))]
mod modern;
#[cfg(any(
    feature = "hysteria2",
    feature = "tuic",
    feature = "nw3",
    feature = "wireguard"
))]
mod transport;
mod v2ray;

pub(crate) use factory::build_proxy;
#[cfg(feature = "anytls")]
pub(crate) use modern::AnyTlsDriver;
#[cfg(feature = "naive")]
pub(crate) use modern::NaiveDriver;
#[cfg(feature = "shadowtls")]
pub(crate) use modern::ShadowTlsDriver;
#[cfg(feature = "snell")]
pub(crate) use modern::SnellDriver;
#[cfg(feature = "trusttunnel")]
pub(crate) use modern::TrustTunnelDriver;
#[cfg(feature = "hysteria2")]
pub(crate) use transport::Hysteria2Driver;
#[cfg(feature = "nw3")]
pub(crate) use transport::Nw3VectorDriver;
#[cfg(feature = "tuic")]
pub(crate) use transport::TuicDriver;
#[cfg(feature = "wireguard")]
pub(crate) use transport::WireguardDriver;
#[cfg(feature = "shadowsocks")]
pub(crate) use v2ray::ShadowsocksDriver;
#[cfg(feature = "trojan")]
pub(crate) use v2ray::TrojanDriver;
#[cfg(feature = "vless")]
pub(crate) use v2ray::VlessDriver;
#[cfg(feature = "vmess")]
pub(crate) use v2ray::VmessDriver;
pub(crate) use v2ray::{HttpDriver, Socks5Driver};
