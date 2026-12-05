#[path = "../common/mod.rs"]
mod common;
#[cfg(feature = "naive")]
#[path = "../common/h3_connect.rs"]
mod common_h3_connect;
#[cfg(feature = "vmess")]
#[path = "../common/vmess.rs"]
mod common_vmess;

#[cfg(feature = "anytls")]
mod anytls;
#[cfg(feature = "anytls")]
mod anytls_pool;
#[cfg(feature = "trojan")]
mod cert_reload;
#[cfg(feature = "trojan")]
mod examples;
#[cfg(feature = "trojan")]
mod integration;
#[cfg(feature = "naive")]
mod naive;
#[cfg(feature = "naive")]
mod naive_h1_outbound;
#[cfg(feature = "naive")]
mod naive_h1_padding;
#[cfg(feature = "naive")]
mod naive_h3;
#[cfg(all(feature = "naive", feature = "transport-http"))]
mod naive_outbound;
#[cfg(feature = "nw3")]
mod nw3;
#[cfg(feature = "trojan")]
mod resources;
#[cfg(feature = "shadowtls")]
mod shadowtls;
#[cfg(feature = "snell")]
mod snell;
#[cfg(feature = "snell")]
mod snell_obfs;
#[cfg(all(feature = "snell", feature = "transport-http"))]
mod snell_outbound;
#[cfg(feature = "snell")]
mod snell_reuse;
#[cfg(feature = "vmess")]
mod vmess;
