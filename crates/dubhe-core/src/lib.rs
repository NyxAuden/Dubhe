//! Protocol-agnostic core primitives for the `dubhe` proxy kernel.
//!
//! This crate intentionally contains **zero** protocol, transport, TLS, QUIC,
//! WireGuard, Geo, or external crypto dependencies. All higher-level workspace
//! crates build on these types and contracts.

pub mod address;
pub mod admission;
pub mod apply;
pub mod connections;
pub mod datagram;
pub mod extensions;
pub mod geo_config;
pub mod matcher;
pub mod secret;
pub mod session;
pub mod stream;
pub mod sync;
pub mod task_tracker;
pub mod telemetry;
pub mod user_sessions;
pub mod util;
