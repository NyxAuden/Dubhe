//! 入站 PROXY protocol v1/v2 零多读解析器与可信前置代理白名单。
//!
//! 直接在原始 `tokio::net::TcpStream` 上通过 `read_exact` + `peek` 消费精确字节，
//! 不套任何 `PrefixReader` 包装层，完整保留后续的 kTLS、`splice(2)`、REALITY 与
//! `dokodemo`/`Mixed` 的 `peek()` 能力。

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use dubhe_core::matcher::IpSet;
use ipnet::IpNet;
use tokio::{io::AsyncReadExt, net::TcpStream};

const V1_PREFIX: &[u8; 6] = b"PROXY ";
const V1_MAX_LEN: usize = 107;
const V2_SIG: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// PROXY v2 地址段 + TLV 载荷总上限（防止恶意头放大内存占用）。
const V2_MAX_PAYLOAD: usize = 4096;

/// 已编译的可信前置代理网段集合（O(log N) 二分查表）。
#[derive(Clone, Debug)]
pub(super) struct TrustedProxies {
    nets: IpSet,
}

impl TrustedProxies {
    pub(super) fn new(nets: &[IpNet]) -> Self {
        Self {
            nets: IpSet::from_nets(nets.iter().copied()),
        }
    }

    /// 检查传输层源 IP 是否属于允许发送 PROXY protocol 头的可信前置代理。
    /// 自动归一化 IPv4-mapped IPv6（`::ffff:a.b.c.d` -> `a.b.c.d`）。
    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        let normalized = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            ip => ip,
        };
        self.nets.contains(normalized)
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// 从 `stream` 零多读地消费一条 PROXY protocol v1 或 v2 头。
///
/// - 返回 `Ok(Some(client_addr))`：成功解析出真实客户端地址；
/// - 返回 `Ok(None)`：合法的 v1 `UNKNOWN` 或 v2 `LOCAL`/`UNSPEC`（调用方保留传输层 `peer`）；
/// - 返回 `Err(_)`：格式非法、超限、截断或非 PROXY 流量（严格 fail-closed）。
pub(super) async fn read_peer(stream: &mut TcpStream) -> io::Result<Option<SocketAddr>> {
    let mut prefix = [0u8; 6];
    stream.read_exact(&mut prefix[..1]).await?;
    // 首字节既不是 v1 (`'P'`) 也不是 v2 (`\r`) 时立刻失败关闭，避免短探测包卡满握手超时。
    if prefix[0] != V1_PREFIX[0] && prefix[0] != V2_SIG[0] {
        return Err(invalid("缺少合法的 PROXY protocol v1/v2 头"));
    }
    stream.read_exact(&mut prefix[1..]).await?;
    if &prefix == V1_PREFIX {
        return read_v1(stream, prefix).await;
    }
    if prefix == V2_SIG[..6] {
        return read_v2(stream, prefix).await;
    }
    Err(invalid("缺少合法的 PROXY protocol v1/v2 头"))
}

async fn read_v1(stream: &mut TcpStream, prefix: [u8; 6]) -> io::Result<Option<SocketAddr>> {
    let mut line = Vec::with_capacity(V1_MAX_LEN);
    line.extend_from_slice(&prefix);
    let mut scratch = [0u8; V1_MAX_LEN];
    loop {
        let remaining = V1_MAX_LEN - line.len();
        if remaining == 0 {
            return Err(invalid("PROXY v1 头超过 107 字节或缺少 CRLF"));
        }
        let peeked = stream.peek(&mut scratch[..remaining]).await?;
        if peeked == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "PROXY v1 头被截断",
            ));
        }
        if let Some(nl) = scratch[..peeked].iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            let old_len = line.len();
            line.resize(old_len + take, 0);
            stream.read_exact(&mut line[old_len..]).await?;
            break;
        }
        // 消费已观察但尚未见到 `\n` 的字节，确保下一次 `peek` 阻塞等待新网络段而非忙等。
        let old_len = line.len();
        line.resize(old_len + peeked, 0);
        stream.read_exact(&mut line[old_len..]).await?;
    }
    parse_v1_line(&line)
}

fn parse_v1_line(line: &[u8]) -> io::Result<Option<SocketAddr>> {
    if !line.ends_with(b"\r\n") {
        return Err(invalid("PROXY v1 头必须以 CRLF 结尾"));
    }
    let body = std::str::from_utf8(&line[..line.len() - 2])
        .map_err(|_| invalid("PROXY v1 头含非法 UTF-8"))?;
    let rest = body
        .strip_prefix("PROXY ")
        .ok_or_else(|| invalid("PROXY v1 前缀错误"))?;
    if rest == "UNKNOWN" || rest.starts_with("UNKNOWN ") {
        return Ok(None);
    }
    let mut parts = rest.split(' ');
    let proto = parts
        .next()
        .ok_or_else(|| invalid("PROXY v1 缺少协议字段"))?;
    let src_ip = parts.next().ok_or_else(|| invalid("PROXY v1 缺少源 IP"))?;
    let dst_ip = parts
        .next()
        .ok_or_else(|| invalid("PROXY v1 缺少目的 IP"))?;
    let src_port = parts.next().ok_or_else(|| invalid("PROXY v1 缺少源端口"))?;
    let dst_port = parts
        .next()
        .ok_or_else(|| invalid("PROXY v1 缺少目的端口"))?;
    if parts.next().is_some() {
        return Err(invalid("PROXY v1 含多余字段"));
    }
    let parse_port = |raw: &str| -> io::Result<u16> {
        if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
            return Err(invalid("PROXY v1 端口格式无效"));
        }
        raw.parse::<u16>()
            .map_err(|_| invalid("PROXY v1 端口超出范围"))
    };
    let src_port = parse_port(src_port)?;
    let _dst_port = parse_port(dst_port)?;
    match proto {
        "TCP4" => {
            let src: Ipv4Addr = src_ip
                .parse()
                .map_err(|_| invalid("PROXY v1 TCP4 源 IP 无效"))?;
            let _dst: Ipv4Addr = dst_ip
                .parse()
                .map_err(|_| invalid("PROXY v1 TCP4 目的 IP 无效"))?;
            Ok(Some(SocketAddr::new(IpAddr::V4(src), src_port)))
        }
        "TCP6" => {
            let src: Ipv6Addr = src_ip
                .parse()
                .map_err(|_| invalid("PROXY v1 TCP6 源 IP 无效"))?;
            let _dst: Ipv6Addr = dst_ip
                .parse()
                .map_err(|_| invalid("PROXY v1 TCP6 目的 IP 无效"))?;
            Ok(Some(SocketAddr::new(IpAddr::V6(src), src_port)))
        }
        _ => Err(invalid("PROXY v1 协议不受支持")),
    }
}

async fn read_v2(stream: &mut TcpStream, prefix: [u8; 6]) -> io::Result<Option<SocketAddr>> {
    let mut header = [0u8; 16];
    header[..6].copy_from_slice(&prefix);
    stream.read_exact(&mut header[6..]).await?;
    if &header[..12] != V2_SIG {
        return Err(invalid("PROXY v2 签名无效"));
    }
    let version = header[12] >> 4;
    let command = header[12] & 0x0f;
    if version != 2 {
        return Err(invalid("PROXY v2 版本号必须为 2"));
    }
    if command > 1 {
        return Err(invalid("PROXY v2 命令无效"));
    }
    let family = header[13] >> 4;
    let transport = header[13] & 0x0f;
    let payload_len = u16::from_be_bytes([header[14], header[15]]) as usize;
    if payload_len > V2_MAX_PAYLOAD {
        return Err(invalid("PROXY v2 地址/TLV 载荷超过 4096 字节上限"));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload).await?;
    }
    if command == 0 {
        // LOCAL（健康检查/直连）
        return Ok(None);
    }
    match (family, transport) {
        (0, 0) => Ok(None),
        (1, 1 | 2) => {
            if payload.len() < 12 {
                return Err(invalid("PROXY v2 IPv4 地址段截断"));
            }
            let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let src_port = u16::from_be_bytes([payload[8], payload[9]]);
            Ok(Some(SocketAddr::new(IpAddr::V4(src_ip), src_port)))
        }
        (2, 1 | 2) => {
            if payload.len() < 36 {
                return Err(invalid("PROXY v2 IPv6 地址段截断"));
            }
            let octets: [u8; 16] = payload[..16]
                .try_into()
                .map_err(|_| invalid("PROXY v2 IPv6 地址长度错误"))?;
            let src_ip = Ipv6Addr::from(octets);
            let src_port = u16::from_be_bytes([payload[32], payload[33]]);
            Ok(Some(SocketAddr::new(IpAddr::V6(src_ip), src_port)))
        }
        _ => Err(invalid("PROXY v2 地址族或传输协议不受支持")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (c.unwrap(), s.unwrap().0)
    }

    #[tokio::test]
    async fn v1_coalesced_leaves_exact_payload_in_tcp_stream() {
        let (mut client, mut server) = pair().await;
        client
            .write_all(b"PROXY TCP4 203.0.113.7 198.51.100.2 54321 443\r\nTLS-CLIENT-HELLO")
            .await
            .unwrap();
        let peer = read_peer(&mut server).await.unwrap();
        assert_eq!(peer, Some("203.0.113.7:54321".parse().unwrap()));
        let mut tail = [0u8; 16];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"TLS-CLIENT-HELLO");
    }

    #[tokio::test]
    async fn v1_fragmented_and_unknown() {
        let (mut client, mut server) = pair().await;
        let writer = tokio::spawn(async move {
            for chunk in [
                &b"PRO"[..],
                &b"XY "[..],
                &b"TCP6 2001:db8::1 "[..],
                &b"2001:db8::2 9000 443\r"[..],
                &b"\nNEXT"[..],
            ] {
                client.write_all(chunk).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            }
        });
        let peer = read_peer(&mut server).await.unwrap();
        assert_eq!(peer, Some("[2001:db8::1]:9000".parse().unwrap()));
        let mut tail = [0u8; 4];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"NEXT");
        writer.await.unwrap();

        let (mut client2, mut server2) = pair().await;
        client2
            .write_all(b"PROXY UNKNOWN extra\r\nOK")
            .await
            .unwrap();
        assert_eq!(read_peer(&mut server2).await.unwrap(), None);
        let mut ok = [0u8; 2];
        server2.read_exact(&mut ok).await.unwrap();
        assert_eq!(&ok, b"OK");
    }

    #[tokio::test]
    async fn v2_ipv4_with_tlv_and_local_leave_exact_payload() {
        let (mut client, mut server) = pair().await;
        let mut frame = Vec::new();
        frame.extend_from_slice(V2_SIG);
        frame.push(0x21); // v2 + PROXY
        frame.push(0x11); // AF_INET + STREAM
        // 12B addr + 4B dummy TLV = 16B
        frame.extend_from_slice(&16u16.to_be_bytes());
        frame.extend_from_slice(&[198, 51, 100, 9, 10, 0, 0, 1]);
        frame.extend_from_slice(&40001u16.to_be_bytes());
        frame.extend_from_slice(&443u16.to_be_bytes());
        frame.extend_from_slice(&[0x01, 0x00, 0x01, 0x42]);
        frame.extend_from_slice(b"PAYLOAD");
        client.write_all(&frame).await.unwrap();
        let peer = read_peer(&mut server).await.unwrap();
        assert_eq!(peer, Some("198.51.100.9:40001".parse().unwrap()));
        let mut tail = [0u8; 7];
        server.read_exact(&mut tail).await.unwrap();
        assert_eq!(&tail, b"PAYLOAD");

        let (mut c2, mut s2) = pair().await;
        let mut local = Vec::new();
        local.extend_from_slice(V2_SIG);
        local.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]); // v2 + LOCAL
        local.extend_from_slice(b"HI");
        c2.write_all(&local).await.unwrap();
        assert_eq!(read_peer(&mut s2).await.unwrap(), None);
        let mut hi = [0u8; 2];
        s2.read_exact(&mut hi).await.unwrap();
        assert_eq!(&hi, b"HI");
    }

    #[tokio::test]
    async fn malformed_or_non_proxy_fails_closed() {
        let (mut client, mut server) = pair().await;
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        assert!(read_peer(&mut server).await.is_err());

        let (mut c2, mut s2) = pair().await;
        c2.write_all(b"PROXY TCP4 1.2.3.4 5.6.7.8 01 443\r\n")
            .await
            .unwrap();
        assert!(read_peer(&mut s2).await.is_err());
    }

    #[test]
    fn trusted_proxies_normalizes_ipv4_mapped_v6() {
        let trusted = TrustedProxies::new(&["127.0.0.0/8".parse().unwrap()]);
        assert!(trusted.contains("127.0.0.1".parse().unwrap()));
        assert!(trusted.contains("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!trusted.contains("192.0.2.1".parse().unwrap()));
    }
}
