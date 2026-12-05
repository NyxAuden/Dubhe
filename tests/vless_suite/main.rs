#[path = "../common/mod.rs"]
mod common;
#[path = "../common/reality.rs"]
mod common_reality;
#[cfg(feature = "vmess")]
#[path = "../common/vmess.rs"]
mod common_vmess;

mod apply_status;
#[cfg(feature = "trojan")]
mod fallback;
mod reality_boundaries;
mod reality_fallback;
mod reality_inbound;
mod reality_lifecycle;
mod reality_official_outbound;
mod reality_udp;
mod reverse_bridge;
mod reverse_official_bridge;
mod shutdown;
mod sniffing;
#[cfg(feature = "nw3")]
mod startup_order;
#[cfg(feature = "vmess")]
mod uot;
mod vision;
mod vless;
mod xudp;
