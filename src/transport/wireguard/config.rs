use anyhow::{Result, anyhow, ensure};
use smoltcp::wire::IpCidr;

use crate::config::WireguardOptions;
use crate::session::Target;

use super::routing::to_smoltcp_ip;

/// 单个 WireGuard 对端的已校验运行期参数。
#[derive(Clone)]
pub(crate) struct WireguardPeerConfig {
    pub endpoint: Option<Target>,
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub keepalive: Option<u16>,
}

/// WireGuard 出站的已校验运行期配置（支持单 peer 与多 peer LPM 路由）。
#[derive(Clone)]
pub(crate) struct WireguardConfig {
    pub(super) private_key: [u8; 32],
    pub(super) peers: Vec<WireguardPeerConfig>,
    pub(super) addresses: Vec<IpCidr>,
    pub(super) mtu: usize,
}

impl std::fmt::Debug for WireguardConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireguardConfig")
            .field("peers", &self.peers.len())
            .field("addresses", &self.addresses)
            .field("mtu", &self.mtu)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl WireguardConfig {
    /// 解析并校验单 peer 配置（保留兼容旧 `WireguardOptions` 与单元测试）。
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn parse(options: &WireguardOptions) -> Result<Self> {
        let private_key = crate::config::parse_wireguard_key(&options.private_key)
            .ok_or_else(|| anyhow!("wireguard private_key 必须是 32 字节 base64"))?;
        let peer_public_key = crate::config::parse_wireguard_key(&options.peer_public_key)
            .ok_or_else(|| anyhow!("wireguard peer_public_key 必须是 32 字节 base64"))?;
        let preshared_key = match &options.preshared_key {
            Some(key) => Some(
                crate::config::parse_wireguard_key(key)
                    .ok_or_else(|| anyhow!("wireguard preshared_key 必须是 32 字节 base64"))?,
            ),
            None => None,
        };
        let addresses = parse_interface_addresses(&options.address)?;
        let mtu = options.mtu.unwrap_or(1420) as usize;
        ensure!((576..=1500).contains(&mtu), "wireguard mtu 超出范围");
        let keepalive = options.keepalive_secs.filter(|seconds| *seconds != 0);
        Ok(Self {
            private_key,
            peers: vec![WireguardPeerConfig {
                endpoint: None,
                public_key: peer_public_key,
                preshared_key,
                allowed_ips: default_allowed_ips(),
                keepalive,
            }],
            addresses,
            mtu,
        })
    }

    /// 从 Schema v2 `WireguardOutbound` 构建运行期配置（兼容单 peer 与多 peer）。
    pub(crate) fn from_outbound(outbound: &crate::config::WireguardOutbound) -> Result<Self> {
        let private_key = crate::config::parse_wireguard_key(&outbound.private_key)
            .ok_or_else(|| anyhow!("wireguard private_key 必须是 32 字节 base64"))?;
        let addresses = parse_interface_addresses(&outbound.address)?;
        let mtu = outbound.mtu.unwrap_or(1420) as usize;
        ensure!((576..=1500).contains(&mtu), "wireguard mtu 超出范围");

        let peers = if outbound.peers.is_empty() {
            let endpoint_str = outbound
                .endpoint
                .as_deref()
                .ok_or_else(|| anyhow!("wireguard 缺少 endpoint"))?;
            let (host, port) = crate::session::parse_endpoint(endpoint_str)
                .ok_or_else(|| anyhow!("wireguard endpoint 无效"))?;
            let public_key = crate::config::parse_wireguard_key(
                outbound.peer_public_key.as_deref().unwrap_or(""),
            )
            .ok_or_else(|| anyhow!("wireguard peer_public_key 必须是 32 字节 base64"))?;
            let preshared_key = match &outbound.preshared_key {
                Some(key) => Some(
                    crate::config::parse_wireguard_key(key)
                        .ok_or_else(|| anyhow!("wireguard preshared_key 必须是 32 字节 base64"))?,
                ),
                None => None,
            };
            vec![WireguardPeerConfig {
                endpoint: Some(Target { host, port }),
                public_key,
                preshared_key,
                allowed_ips: default_allowed_ips(),
                keepalive: outbound.keepalive_secs.filter(|seconds| *seconds != 0),
            }]
        } else {
            ensure!(outbound.peers.len() <= 64, "wireguard peers 最多 64 个对端");
            let mut list = Vec::with_capacity(outbound.peers.len());
            for peer in &outbound.peers {
                let (host, port) = crate::session::parse_endpoint(&peer.endpoint)
                    .ok_or_else(|| anyhow!("wireguard peer endpoint 无效"))?;
                let public_key = crate::config::parse_wireguard_key(&peer.peer_public_key)
                    .ok_or_else(|| anyhow!("wireguard peer_public_key 必须是 32 字节 base64"))?;
                let preshared_key = match &peer.preshared_key {
                    Some(key) => {
                        Some(crate::config::parse_wireguard_key(key).ok_or_else(|| {
                            anyhow!("wireguard preshared_key 必须是 32 字节 base64")
                        })?)
                    }
                    None => None,
                };
                let mut allowed_ips = Vec::with_capacity(peer.allowed_ips.len());
                for cidr in &peer.allowed_ips {
                    let net: ipnet::IpNet = cidr
                        .parse()
                        .map_err(|_| anyhow!("wireguard allowed_ips {cidr} 不是有效 CIDR"))?;
                    allowed_ips.push(net.trunc());
                }
                ensure!(
                    !allowed_ips.is_empty(),
                    "wireguard peer allowed_ips 不能为空"
                );
                list.push(WireguardPeerConfig {
                    endpoint: Some(Target { host, port }),
                    public_key,
                    preshared_key,
                    allowed_ips,
                    keepalive: peer.keepalive_secs.filter(|seconds| *seconds != 0),
                });
            }
            list
        };
        Ok(Self {
            private_key,
            peers,
            addresses,
            mtu,
        })
    }
}

fn default_allowed_ips() -> Vec<ipnet::IpNet> {
    vec![
        "0.0.0.0/0".parse().expect("IPv4 默认前缀"),
        "::/0".parse().expect("IPv6 默认前缀"),
    ]
}

pub(super) fn parse_interface_addresses(raw: &[String]) -> Result<Vec<IpCidr>> {
    let mut addresses = Vec::with_capacity(raw.len());
    for value in raw {
        let network: ipnet::IpNet = value
            .parse()
            .map_err(|_| anyhow!("wireguard address {value} 不是有效 CIDR"))?;
        addresses.push(IpCidr::new(
            to_smoltcp_ip(network.addr()),
            network.prefix_len(),
        ));
    }
    ensure!(
        !addresses.is_empty() && addresses.len() <= smoltcp::config::IFACE_MAX_ADDR_COUNT,
        "wireguard address 数量超过当前用户态接口容量"
    );
    Ok(addresses)
}
