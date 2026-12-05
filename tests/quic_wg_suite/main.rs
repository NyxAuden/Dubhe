#[path = "../common/mod.rs"]
mod common;

#[cfg(feature = "hysteria2")]
mod hysteria2;
#[cfg(feature = "tuic")]
mod tuic;
#[cfg(feature = "tuic")]
mod tuic_outbound_modern;
#[cfg(feature = "wireguard")]
mod tunnel_outbound_udp;
#[cfg(feature = "wireguard")]
mod wireguard_server;
