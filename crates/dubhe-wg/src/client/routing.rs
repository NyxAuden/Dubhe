use std::io;
use std::net::{IpAddr, SocketAddr};

use boringtun::noise::TunnResult;
use smoltcp::wire::{IpAddress, IpCidr, Ipv4Address, Ipv6Address};

use super::MAX_TUNNEL_QUEUE;
use super::stack::PeerSession;
use crate::device::DeviceState;

/// 从 IPv4/IPv6 报文头提取目的 IP。
pub(super) fn ip_packet_dest(packet: &[u8]) -> Option<IpAddr> {
    let version = packet.first()? >> 4;
    match version {
        4 if packet.len() >= 20 => {
            let octets: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(IpAddr::V4(octets.into()))
        }
        6 if packet.len() >= 40 => {
            let octets: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(octets.into()))
        }
        _ => None,
    }
}

/// 从 IPv4/IPv6 报文头提取源 IP。
pub(super) fn ip_packet_src(packet: &[u8]) -> Option<IpAddr> {
    let version = packet.first()? >> 4;
    match version {
        4 if packet.len() >= 20 => {
            let octets: [u8; 4] = packet[12..16].try_into().ok()?;
            Some(IpAddr::V4(octets.into()))
        }
        6 if packet.len() >= 40 => {
            let octets: [u8; 16] = packet[8..24].try_into().ok()?;
            Some(IpAddr::V6(octets.into()))
        }
        _ => None,
    }
}

/// 按 `allowed_ips` 最长前缀匹配（LPM）选择目标 IP 归属的 peer 索引。
pub(super) fn select_peer_lpm(peers: &[PeerSession], ip: IpAddr) -> Option<usize> {
    let ip = ip.to_canonical();
    let mut best: Option<(u8, usize)> = None;
    for (idx, peer) in peers.iter().enumerate() {
        for net in &peer.allowed_ips {
            if net.contains(&ip) {
                let prefix = net.prefix_len();
                if best.is_none_or(|(best_prefix, _)| prefix > best_prefix) {
                    best = Some((prefix, idx));
                }
            }
        }
    }
    best.map(|(_, idx)| idx)
}

/// WireGuard cryptokey routing 入向源地址 ACL：报文的源 IP 的 LPM 归属必须是当前 peer。
pub(super) fn source_allowed_for_peer(
    peers: &[PeerSession],
    peer_idx: usize,
    packet: &[u8],
) -> bool {
    let Some(src) = ip_packet_src(packet).map(|ip| ip.to_canonical()) else {
        return false;
    };
    if src.is_unspecified() || src.is_multicast() {
        return false;
    }
    select_peer_lpm(peers, src) == Some(peer_idx)
}

pub(super) fn random_index() -> u32 {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_ok() {
        return u32::from_ne_bytes(bytes) | 1;
    }
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or(1))
        | 1
}

pub(super) fn is_transient_udp_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::ConnectionReset
    )
}

pub(super) fn flush_device_tx(
    peers: &mut [PeerSession],
    device: &mut DeviceState,
    scratch: &mut [u8],
    sends: &mut Vec<(SocketAddr, Vec<u8>)>,
) {
    while let Some(packet) = device.tx.pop_front() {
        let Some(dest_ip) = ip_packet_dest(&packet) else {
            continue;
        };
        let Some(peer_idx) = select_peer_lpm(peers, dest_ip) else {
            continue;
        };
        if let Some(endpoint) = peers[peer_idx].endpoint {
            if let TunnResult::WriteToNetwork(data) =
                peers[peer_idx].tunn.encapsulate(&packet, scratch)
            {
                sends.push((endpoint, data.to_vec()));
            }
            drain_peer(peers, peer_idx, device, scratch, sends);
        }
    }
}

pub(super) fn same_family(address: IpAddr, cidr: &IpCidr) -> bool {
    matches!(
        (address, cidr),
        (IpAddr::V4(_), IpCidr::Ipv4(_)) | (IpAddr::V6(_), IpCidr::Ipv6(_))
    )
}

pub(super) fn to_smoltcp_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(ip) => IpAddress::Ipv4(Ipv4Address::from(ip.octets())),
        IpAddr::V6(ip) => IpAddress::Ipv6(Ipv6Address::from(ip.octets())),
    }
}

/// 反复调用 `decapsulate` 处理指定 peer 的 boringtun 排队输出，直到完成。
pub(super) fn drain_peer(
    peers: &mut [PeerSession],
    peer_idx: usize,
    device: &mut DeviceState,
    scratch: &mut [u8],
    sends: &mut Vec<(SocketAddr, Vec<u8>)>,
) {
    let endpoint = peers[peer_idx].endpoint;
    let mut result = peers[peer_idx].tunn.decapsulate(None, &[], scratch);
    loop {
        match result {
            TunnResult::Done | TunnResult::Err(_) => break,
            TunnResult::WriteToNetwork(data) => {
                if let Some(ep) = endpoint {
                    sends.push((ep, data.to_vec()));
                }
                result = peers[peer_idx].tunn.decapsulate(None, &[], scratch);
            }
            TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _) => {
                if source_allowed_for_peer(peers, peer_idx, data)
                    && device.rx.len() < MAX_TUNNEL_QUEUE
                {
                    device.rx.push_back(data.to_vec());
                }
                result = peers[peer_idx].tunn.decapsulate(None, &[], scratch);
            }
        }
    }
}

#[cfg(feature = "fuzzing")]
pub fn fuzz_lpm_acl(bytes: &[u8]) {
    use boringtun::noise::Tunn;
    use boringtun::x25519;
    use std::sync::OnceLock;

    static PEERS: OnceLock<Vec<PeerSession>> = OnceLock::new();
    let peers = PEERS.get_or_init(|| {
        let mk_peer = |secret: u8, cidrs: &[&str]| PeerSession {
            tunn: Tunn::new(
                x25519::StaticSecret::from([1u8; 32]),
                x25519::PublicKey::from([secret; 32]),
                None,
                None,
                u32::from(secret),
                None,
            ),
            endpoint: None,
            allowed_ips: cidrs
                .iter()
                .map(|c| c.parse().expect("固定 CIDR"))
                .collect(),
        };
        vec![
            mk_peer(2, &["0.0.0.0/0", "::/0"]),
            mk_peer(3, &["10.66.1.0/24", "2001:db8:1::/48"]),
            mk_peer(4, &["10.66.1.9/32", "2001:db8:1::9/128"]),
        ]
    });
    if let Some(src) = ip_packet_src(bytes) {
        let _ = select_peer_lpm(peers, src);
    }
    if let Some(dst) = ip_packet_dest(bytes) {
        let _ = select_peer_lpm(peers, dst);
    }
    for idx in 0..peers.len() {
        let _ = source_allowed_for_peer(peers, idx, bytes);
    }
}
