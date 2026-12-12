//! 用户态 WireGuard 协议栈（自研 Noise_IKpsk2 核心 + 出站客户端 + 服务端入站 + 共享 smoltcp 设备层）。
//!
//! 将 WireGuard 协议与 `smoltcp` 及其传递依赖完整隔离在本 crate 内。

// 编译期守卫：保证 `dubhe-config` 的接口地址上限常量与当前 `smoltcp` 构建一致。
const _: () = assert!(
    smoltcp::config::IFACE_MAX_ADDR_COUNT == dubhe_config::MAX_WIREGUARD_IFACE_ADDRS,
    "dubhe-config::MAX_WIREGUARD_IFACE_ADDRS 与 smoltcp::config::IFACE_MAX_ADDR_COUNT 不一致"
);

/// 供集成测试构造用户态协议栈对端使用。
pub use smoltcp;

pub mod amnezia;
pub mod client;
pub(crate) mod device;
pub mod noise;
pub mod server;
pub mod tunnel_udp;

/// 供集成测试构造 WireGuard 密钥对使用。
pub use noise::x25519;
