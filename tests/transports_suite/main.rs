#[path = "../common/mod.rs"]
mod common;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
#[path = "../common/reality.rs"]
mod common_reality;
#[cfg(all(
    feature = "vmess",
    any(
        feature = "transport-http",
        feature = "transport-kcp",
        feature = "transport-quic"
    )
))]
#[path = "../common/vmess.rs"]
mod common_vmess;
#[cfg(feature = "transport-http")]
#[path = "../common/websocket.rs"]
mod common_websocket;

#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
mod grpc_inbound;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
mod httpupgrade;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-kcp"
))]
mod kcp;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-kcp"
))]
mod kcp_outbound_client;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http",
    feature = "transport-quic"
))]
mod quic_outbound_client;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
mod reality_composition;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
mod reality_outbound;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-quic"
))]
mod v2ray_transports;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
mod websocket_alpn;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
mod websocket_early;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
mod websocket_eof;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
mod websocket_examples;
#[cfg(feature = "transport-http")]
mod websocket_library;
#[cfg(all(feature = "trojan", feature = "transport-http"))]
mod websocket_trojan;
#[cfg(all(feature = "vless", feature = "transport-http"))]
mod websocket_vless;
#[cfg(all(feature = "vmess", feature = "transport-http"))]
mod websocket_vmess;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http",
    feature = "quic"
))]
mod xhttp;
#[cfg(all(feature = "vless", feature = "transport-http", feature = "quic"))]
mod xhttp_outbound_client;
