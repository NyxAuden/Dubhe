#[path = "../common/mod.rs"]
mod common;

#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "shadowsocks",
    feature = "transport-http",
    feature = "tools"
))]
mod cli;
#[cfg(feature = "geo")]
mod hot_reload;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "shadowsocks",
    feature = "hysteria2",
    feature = "tuic",
    feature = "anytls",
    feature = "transport-http"
))]
mod outbound_protocols;
#[cfg(all(
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "shadowsocks",
    feature = "hysteria2",
    feature = "tuic",
    feature = "anytls",
    feature = "transport-http"
))]
mod outbound_udp;
mod zero_downtime;
