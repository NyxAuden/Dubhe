//! IPv4/IPv6/TCP/UDP 数据报解析、校验和与 NAT 重写。

use super::*;

// ---------------------------------------------------------------------------
// IP / TCP / UDP 解析与 NAT 重写（非密码学；仅做地址与校验和计算）。
// ---------------------------------------------------------------------------

pub(super) struct PacketInfo {
    pub(super) protocol: u8,
    pub(super) source: SocketAddr,
    pub(super) destination: SocketAddr,
    pub(super) tcp_syn: bool,
}

pub(super) fn inspect_packet(packet: &[u8]) -> Option<PacketInfo> {
    if packet.is_empty() {
        return None;
    }
    match packet[0] >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let header = usize::from(packet[0] & 0x0f) * 4;
            if header < 20 || packet.len() < header {
                return None;
            }
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total < header || total > packet.len() {
                return None;
            }
            // 拒绝分片：用户态终止无法安全重组。
            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            if fragment & 0x3fff != 0 {
                return None;
            }
            let protocol = packet[9];
            let source = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let destination = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            ports(packet, header, protocol, source, destination)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let protocol = packet[6];
            // 扩展头（含分片）一律拒绝，保持行为可预测。
            if !matches!(protocol, 6 | 17) {
                return None;
            }
            if 40 + payload > packet.len() {
                return None;
            }
            let source = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?));
            let destination =
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?));
            ports(packet, 40, protocol, source, destination)
        }
        _ => None,
    }
}

pub(super) fn ports(
    packet: &[u8],
    offset: usize,
    protocol: u8,
    source: IpAddr,
    destination: IpAddr,
) -> Option<PacketInfo> {
    let (source_port, destination_port, tcp_syn) = match protocol {
        6 => {
            if packet.len() < offset + 20 {
                return None;
            }
            let flags = packet[offset + 13];
            (
                u16::from_be_bytes([packet[offset], packet[offset + 1]]),
                u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
                flags & 0x02 != 0 && flags & 0x10 == 0,
            )
        }
        17 => {
            if packet.len() < offset + 8 {
                return None;
            }
            (
                u16::from_be_bytes([packet[offset], packet[offset + 1]]),
                u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
                false,
            )
        }
        _ => return None,
    };
    Some(PacketInfo {
        protocol,
        source: SocketAddr::new(source, source_port),
        destination: SocketAddr::new(destination, destination_port),
        tcp_syn,
    })
}

pub(super) fn rewrite_destination(packet: &mut [u8], new_ip: IpAddr, new_port: u16) -> bool {
    let Some(info) = inspect_packet(packet) else {
        return false;
    };
    let (offset, protocol) = match info.protocol {
        6 | 17 => match l4_offset(packet) {
            Some(value) => value,
            None => return false,
        },
        _ => return false,
    };
    match (packet[0] >> 4, new_ip) {
        (4, IpAddr::V4(address)) => {
            packet[16..20].copy_from_slice(&address.octets());
        }
        (6, IpAddr::V6(address)) => {
            packet[24..40].copy_from_slice(&address.octets());
        }
        _ => return false,
    }
    let port_offset = match protocol {
        6 => offset + 2,
        17 => offset + 2,
        _ => return false,
    };
    packet[port_offset..port_offset + 2].copy_from_slice(&new_port.to_be_bytes());
    recompute_checksums(packet)
}

pub(super) fn rewrite_source(packet: &mut [u8], new_ip: IpAddr, new_port: u16) -> bool {
    let Some(info) = inspect_packet(packet) else {
        return false;
    };
    let (offset, protocol) = match info.protocol {
        6 | 17 => match l4_offset(packet) {
            Some(value) => value,
            None => return false,
        },
        _ => return false,
    };
    match (packet[0] >> 4, new_ip) {
        (4, IpAddr::V4(address)) => {
            packet[12..16].copy_from_slice(&address.octets());
        }
        (6, IpAddr::V6(address)) => {
            packet[8..24].copy_from_slice(&address.octets());
        }
        _ => return false,
    }
    let port_offset = match protocol {
        6 => offset,
        17 => offset,
        _ => return false,
    };
    packet[port_offset..port_offset + 2].copy_from_slice(&new_port.to_be_bytes());
    recompute_checksums(packet)
}

pub(super) fn l4_offset(packet: &[u8]) -> Option<(usize, u8)> {
    match packet.first()? >> 4 {
        4 => {
            let header = usize::from(packet[0] & 0x0f) * 4;
            (header >= 20 && packet.len() >= header).then_some((header, packet[9]))
        }
        6 => (packet.len() >= 40).then_some((40, packet[6])),
        _ => None,
    }
}

/// NAT 改写前先校验原始报文，不能替客户端“修复”畸形 IP/L4 校验和。
pub(super) fn valid_packet_checksums(packet: &[u8]) -> bool {
    if packet.len() < 20 {
        return false;
    }
    let Some((offset, protocol)) = l4_offset(packet) else {
        return false;
    };
    let end = match packet[0] >> 4 {
        4 => {
            if fold_checksum(checksum_bytes(&packet[..offset])) != 0 {
                return false;
            }
            usize::from(u16::from_be_bytes([packet[2], packet[3]]))
        }
        6 => 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])),
        _ => return false,
    };
    if end > packet.len() || end < offset {
        return false;
    }
    match protocol {
        6 => {
            if end < offset + 20 {
                return false;
            }
            let header = usize::from(packet[offset + 12] >> 4) * 4;
            header >= 20
                && offset + header <= end
                && l4_checksum(packet, protocol, offset, end) == 0
        }
        17 => {
            if end < offset + 8 {
                return false;
            }
            let length = usize::from(u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]));
            if length < 8 || offset + length != end {
                return false;
            }
            let omitted = packet[offset + 6..offset + 8] == [0, 0];
            if omitted {
                packet[0] >> 4 == 4
            } else {
                l4_checksum(packet, protocol, offset, end) == 0
            }
        }
        _ => false,
    }
}

pub(super) fn recompute_checksums(packet: &mut [u8]) -> bool {
    let Some((offset, protocol)) = l4_offset(packet) else {
        return false;
    };
    let end = match packet[0] >> 4 {
        4 => usize::from(u16::from_be_bytes([packet[2], packet[3]])),
        6 => 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])),
        _ => return false,
    };
    if end < offset || end > packet.len() {
        return false;
    }
    if packet[0] >> 4 == 4 {
        packet[10] = 0;
        packet[11] = 0;
        let header = checksum_bytes(&packet[..offset]);
        let value = fold_checksum(header);
        packet[10..12].copy_from_slice(&value.to_be_bytes());
    }
    let checksum_offset = match protocol {
        6 => offset + 16,
        17 => offset + 6,
        _ => return false,
    };
    if packet.len() < checksum_offset + 2 {
        return false;
    }
    packet[checksum_offset] = 0;
    packet[checksum_offset + 1] = 0;
    let value = l4_checksum(packet, protocol, offset, end);
    let value = if protocol == 17 && value == 0 {
        0xffff
    } else {
        value
    };
    packet[checksum_offset..checksum_offset + 2].copy_from_slice(&value.to_be_bytes());
    true
}

pub(super) fn l4_checksum(packet: &[u8], protocol: u8, offset: usize, end: usize) -> u16 {
    let length = end - offset;
    let mut sum = 0u32;
    if packet[0] >> 4 == 4 {
        sum += checksum_bytes(&packet[12..20]);
        sum += u32::from(protocol);
        sum += length as u32;
    } else {
        sum += checksum_bytes(&packet[8..40]);
        sum += length as u32;
        sum += u32::from(protocol);
    }
    sum += checksum_bytes(&packet[offset..end]);
    fold_checksum(sum)
}

pub(super) fn checksum_bytes(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, remainder) = bytes.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [last] = remainder {
        sum += u32::from(*last) << 8;
    }
    sum
}

pub(super) fn fold_checksum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn to_smoltcp_ip(address: IpAddr) -> IpAddress {
    match address {
        IpAddr::V4(address) => IpAddress::Ipv4(Ipv4Address::from(address.octets())),
        IpAddr::V6(address) => IpAddress::Ipv6(Ipv6Address::from(address.octets())),
    }
}

// ---------------------------------------------------------------------------
// CONFIG INTEGRATION（需要 `src/config.rs` / `src/runtime.rs` / `src/transport.rs`
// 的改动，本文件不修改这些公共模块）：
//
// 1. `src/transport.rs` 增加 `pub(crate) mod wireguard_server;`。
// 2. `src/config.rs` 新增服务端配置结构（建议命名 `WireguardServerOptions` /
//    `WireguardServerPeerOptions`），字段映射：
//      - private_key        -> WireguardServerConfig::private_key（base64 -> 32B）
//      - address            -> local_addresses（CIDR）
//      - peers[].public_key -> WireguardPeerConfig::public_key
//      - peers[].preshared_key -> preshared_key
//      - peers[].allowed_ips   -> allowed_ips（同时作为源地址 ACL）
//      - peers[].keepalive_secs-> keepalive_secs
//      - mtu / max_peers / max_tcp_connections / max_udp_associations /
//        max_queued_datagrams / max_handshake_inits_per_sec / peer_idle_timeout
//    校验应在 `Config::validate` 中做与 `WireguardServerConfig::validate` 等价的
//    失败关闭检查；密钥必须从配置解码后直接传入，不要写入日志。
// 3. `src/runtime.rs` 在服务端 inbound 启动路径中：
//      let socket = Arc::new(UdpSocket::bind(listen).await?);
//      let dialer: Arc<dyn OutboundDialer> = Arc::new(RouteDialer { ... });
//      let server = Arc::new(WireguardServer::new(socket, config, dialer)?);
//      server.spawn();
//    其中 `RouteDialer` 必须实现 `OutboundDialer`，把 `dial_tcp` / `dial_udp`
//    接入现有 route/outbound 逻辑（并执行路由策略、DNS、拒绝直连私网等）。
//    服务端生命周期/热重载由 runtime 持有 `Arc<WireguardServer>`，替换配置时
//    调用 `shutdown()` 并等待 join handle。
// 4. 出站方向（现有 `src/transport/wireguard.rs`）不受影响；本文件只提供
//    inbound 服务端核心。
// ---------------------------------------------------------------------------
