//! 有限传输适配；认证、业务封装和路由仍属于各协议层。
#[cfg(feature = "anytls")]
pub(crate) mod anytls;
#[cfg(feature = "anytls")]
pub(crate) mod anytls_client;
#[cfg(feature = "anytls")]
pub(crate) mod anytls_padding;
pub(crate) mod dokodemo;
#[cfg(feature = "transport-http")]
pub(crate) mod grpc;
#[cfg(any(feature = "transport-http", feature = "naive", feature = "trusttunnel"))]
pub(crate) mod h2_progress;
pub(crate) mod h2_stream;
#[cfg(any(
    feature = "naive",
    feature = "trusttunnel",
    all(feature = "transport-http", feature = "quic")
))]
pub(crate) mod http_connect;
#[cfg(feature = "transport-http")]
pub(crate) mod httpupgrade;
#[cfg(feature = "hysteria2")]
pub(crate) mod hysteria2;
#[cfg(feature = "transport-kcp")]
pub(crate) mod kcp;
#[cfg(feature = "transport-kcp")]
pub(crate) mod kcp_client;
#[cfg(feature = "naive")]
pub(crate) mod naive;
#[cfg(feature = "naive")]
pub(crate) mod naive_client;
#[cfg(feature = "naive")]
pub(crate) mod naive_h3;
#[cfg(feature = "naive")]
pub(crate) mod naive_padding;
#[cfg(feature = "nw3")]
pub(crate) mod nw3;
#[cfg(feature = "shadowtls")]
pub(crate) mod shadowtls;
#[cfg(feature = "quic")]
pub(crate) mod tracked_quic_runtime;
#[cfg(feature = "trusttunnel")]
pub(crate) mod trusttunnel;
#[cfg(feature = "tuic")]
pub(crate) mod tuic;
#[cfg(feature = "tuic")]
pub(crate) mod tuic_client;
#[cfg(feature = "tuic")]
pub(crate) mod tuic_udp;
#[cfg(feature = "tuic")]
pub(crate) mod tuic_udp_stream;
pub(crate) mod tunnel_udp;
#[cfg(feature = "transport-http")]
pub(crate) mod v2ray_http;
#[cfg(feature = "transport-quic")]
pub(crate) mod v2ray_quic;
#[cfg(feature = "quic")]
pub(crate) mod v2ray_quic_client;
#[cfg(any(
    feature = "transport-http",
    feature = "transport-quic",
    feature = "transport-kcp"
))]
pub(crate) mod v2ray_tunnel;
#[cfg(feature = "vless")]
pub(crate) mod vless_encryption;
#[cfg(feature = "transport-http")]
pub(crate) mod websocket;
#[cfg(feature = "wireguard")]
pub(crate) mod wireguard;
#[cfg(feature = "wireguard")]
pub(crate) use dubhe_wg::server as wireguard_server;
#[cfg(feature = "transport-http")]
pub(crate) mod xhttp;
#[cfg(feature = "transport-http")]
pub(crate) mod xhttp_client;

pub(crate) use dubhe_core::stream::DetourStream;
