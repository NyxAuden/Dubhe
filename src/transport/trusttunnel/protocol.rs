//! TrustTunnel 线协议常量、Basic 认证、路由解析与 `_udp2` 帧编解码。

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    config::User,
    session::{Host, Target},
};

pub(crate) const UDP_MAGIC_HOST: &str = "_udp2";
pub(crate) const ICMP_MAGIC_HOST: &str = "_icmp";
pub(crate) const HEALTH_CHECK_MAGIC_HOST: &str = "_check";
pub(crate) const DEFAULT_UDP_IDLE_TIMEOUT_SECS: u64 = 120;
pub(crate) const MAX_UDP_APP_NAME_LEN: usize = 255;
pub(crate) const MAX_UDP_PAYLOAD_LEN: usize = 65_535;
/// Client → Server 帧中不包含 4B length 前缀的最小长度：`16+2+16+2+1 = 37`。
pub(crate) const CLIENT_UDP_HEADER_MIN: usize = 37;
/// Server → Client 帧中不包含 4B length 前缀的固定头部长度：`16+2+16+2 = 36`。
pub(crate) const SERVER_UDP_HEADER_LEN: usize = 36;
pub(crate) const MAX_CLIENT_UDP_FRAME_LEN: usize =
    CLIENT_UDP_HEADER_MIN + MAX_UDP_APP_NAME_LEN + MAX_UDP_PAYLOAD_LEN;
pub(crate) const MAX_SERVER_UDP_FRAME_LEN: usize = SERVER_UDP_HEADER_LEN + MAX_UDP_PAYLOAD_LEN;

pub(crate) const DEFAULT_APP_NAME: &str = "dubhe";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConnectRoute {
    Check,
    Icmp,
    Udp2,
    Tcp(Target),
}

/// 从 HTTP 请求中提取 CONNECT authority（优先 `:authority`，回退 `Host` 头）。
pub(crate) fn extract_authority<B>(request: &http::Request<B>) -> Option<String> {
    request
        .uri()
        .authority()
        .map(|value| value.as_str().to_owned())
        .or_else(|| {
            request
                .headers()
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        })
        .filter(|value| !value.is_empty())
}

/// 解析 TrustTunnel CONNECT 目标（支持 `_check`、`_icmp`、`_udp2`、`host:port`）。
pub(crate) fn parse_connect_route(authority: &str) -> io::Result<ConnectRoute> {
    match authority {
        HEALTH_CHECK_MAGIC_HOST => Ok(ConnectRoute::Check),
        ICMP_MAGIC_HOST => Ok(ConnectRoute::Icmp),
        UDP_MAGIC_HOST => Ok(ConnectRoute::Udp2),
        _ => {
            let parsed = authority.parse::<http::uri::Authority>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "TrustTunnel CONNECT 目标无效")
            })?;
            let port = parsed.port_u16().filter(|p| *p != 0).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "TrustTunnel CONNECT 端口无效")
            })?;
            let raw_host = parsed.host();
            let host = if let Some(inner) = raw_host
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            {
                let ip = inner.parse::<Ipv6Addr>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "TrustTunnel IPv6 目标无效")
                })?;
                Host::Ip(IpAddr::V6(ip))
            } else if let Ok(ip) = raw_host.parse::<IpAddr>() {
                Host::Ip(ip)
            } else if !raw_host.is_empty()
                && raw_host.len() <= 255
                && raw_host.bytes().all(|b| {
                    b.is_ascii_graphic() && !matches!(b, b'@' | b':' | b'/' | b'\\' | b'?' | b'#')
                })
            {
                Host::Domain(raw_host.to_owned())
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TrustTunnel CONNECT 主机名无效",
                ));
            };
            Ok(ConnectRoute::Tcp(Target { host, port }))
        }
    }
}

/// 构造 `Proxy-Authorization: Basic ...` 请求头值。
pub(crate) fn build_basic_auth(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    )
}

/// 校验 HTTP Basic 认证（忽略大小写匹配 `"Basic "` 前缀，SHA-256 + 常量时间比对）。
pub(crate) fn authenticate_basic(auth_header: Option<&str>, users: &[User]) -> Option<String> {
    let raw = auth_header?;
    if raw.len() < 6 || !raw.as_bytes()[..6].eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    let decoded = STANDARD.decode(raw[6..].trim()).ok()?;
    let sep = decoded.iter().position(|b| *b == b':')?;
    let (username, password) = (&decoded[..sep], &decoded[sep + 1..]);
    let name_hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, username);
    let pass_hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, password);
    let mut matched = None;
    for user in users {
        let u_name = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, user.name.as_bytes());
        let u_pass =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, user.password.as_bytes());
        let is_match =
            name_hash.as_ref().ct_eq(u_name.as_ref()) & pass_hash.as_ref().ct_eq(u_pass.as_ref());
        if bool::from(is_match) {
            matched = Some(user.name.clone());
        }
    }
    matched
}

/// 从 `Proxy-Authorization` 多头列表中提取唯一值并认证。
pub(crate) fn authenticate_request<B>(
    request: &http::Request<B>,
    users: &[User],
) -> Option<String> {
    let mut headers = request
        .headers()
        .get_all(http::header::PROXY_AUTHORIZATION)
        .iter();
    let value = headers.next()?.to_str().ok()?;
    if headers.next().is_some() {
        return None;
    }
    authenticate_basic(Some(value), users)
}

/// 16 字节 IP 编码：IPv4 前 12 字节填 0，IPv6 原样 16 字节。
pub(crate) fn encode_16b_ip(addr: IpAddr) -> [u8; 16] {
    let mut out = [0u8; 16];
    match addr {
        IpAddr::V4(v4) => out[12..16].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out.copy_from_slice(&v6.octets()),
    }
    out
}

/// 16 字节 IP 解码：前 12 字节全 0 且不为 `::1` 时解码为 IPv4，否则为 IPv6。
pub(crate) fn decode_16b_ip(bytes: [u8; 16]) -> IpAddr {
    const LOOPBACK_V6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    if bytes[..12] == [0u8; 12] && bytes != LOOPBACK_V6 {
        IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]))
    } else {
        IpAddr::V6(Ipv6Addr::from(bytes))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientUdpPacket {
    pub(crate) src: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(crate) app_name: Vec<u8>,
    pub(crate) payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServerUdpPacket {
    pub(crate) src: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(crate) payload: Vec<u8>,
}

/// 从异步流读取一帧 Client → Server `_udp2` 数据包。
/// 返回 `Ok(None)` 表示对端在帧边界正常 EOF。
pub(crate) async fn read_client_udp_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload: usize,
) -> io::Result<Option<ClientUdpPacket>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(CLIENT_UDP_HEADER_MIN..=MAX_CLIENT_UDP_FRAME_LEN).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TrustTunnel _udp2 客户端帧长度越界",
        ));
    }
    let mut header = [0u8; CLIENT_UDP_HEADER_MIN];
    reader.read_exact(&mut header).await?;
    let mut src_ip = [0u8; 16];
    src_ip.copy_from_slice(&header[0..16]);
    let src_port = u16::from_be_bytes([header[16], header[17]]);
    let mut dst_ip = [0u8; 16];
    dst_ip.copy_from_slice(&header[18..34]);
    let dst_port = u16::from_be_bytes([header[34], header[35]]);
    let app_name_len = header[36] as usize;
    let payload_len = len
        .checked_sub(CLIENT_UDP_HEADER_MIN + app_name_len)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "TrustTunnel _udp2 客户端帧长度不足以容纳 app_name",
            )
        })?;
    if payload_len > max_payload.min(MAX_UDP_PAYLOAD_LEN) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TrustTunnel _udp2 客户端 UDP 载荷超限",
        ));
    }
    let mut app_name = vec![0u8; app_name_len];
    if app_name_len > 0 {
        reader.read_exact(&mut app_name).await?;
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some(ClientUdpPacket {
        src: SocketAddr::new(decode_16b_ip(src_ip), src_port),
        dst: SocketAddr::new(decode_16b_ip(dst_ip), dst_port),
        app_name,
        payload,
    }))
}

/// 编码 Client → Server `_udp2` 数据包。
pub(crate) fn encode_client_udp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    app_name: &[u8],
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    if app_name.len() > MAX_UDP_APP_NAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TrustTunnel app_name 超过 255 字节",
        ));
    }
    if payload.len() > MAX_UDP_PAYLOAD_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TrustTunnel UDP 载荷超过 65535 字节",
        ));
    }
    let len = CLIENT_UDP_HEADER_MIN + app_name.len() + payload.len();
    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&(len as u32).to_be_bytes());
    buf.extend_from_slice(&encode_16b_ip(src.ip()));
    buf.extend_from_slice(&src.port().to_be_bytes());
    buf.extend_from_slice(&encode_16b_ip(dst.ip()));
    buf.extend_from_slice(&dst.port().to_be_bytes());
    buf.push(app_name.len() as u8);
    buf.extend_from_slice(app_name);
    buf.extend_from_slice(payload);
    Ok(buf)
}

/// 编码 Server → Client `_udp2` 数据包（无 `app_name` 字段）。
pub(crate) fn encode_server_udp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    if payload.len() > MAX_UDP_PAYLOAD_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TrustTunnel UDP 载荷超过 65535 字节",
        ));
    }
    let len = SERVER_UDP_HEADER_LEN + payload.len();
    let mut buf = Vec::with_capacity(4 + len);
    buf.extend_from_slice(&(len as u32).to_be_bytes());
    buf.extend_from_slice(&encode_16b_ip(src.ip()));
    buf.extend_from_slice(&src.port().to_be_bytes());
    buf.extend_from_slice(&encode_16b_ip(dst.ip()));
    buf.extend_from_slice(&dst.port().to_be_bytes());
    buf.extend_from_slice(payload);
    Ok(buf)
}

/// 写入并冲刷 Server → Client `_udp2` 数据包。
pub(crate) async fn write_server_udp_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    let frame = encode_server_udp_packet(src, dst, payload)?;
    writer.write_all(&frame).await?;
    writer.flush().await
}

/// 从异步流读取一帧 Server → Client `_udp2` 数据包。
/// 返回 `Ok(None)` 表示对端在帧边界正常 EOF。
pub(crate) async fn read_server_udp_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_payload: usize,
) -> io::Result<Option<ServerUdpPacket>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if !(SERVER_UDP_HEADER_LEN..=MAX_SERVER_UDP_FRAME_LEN).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TrustTunnel _udp2 服务端帧长度越界",
        ));
    }
    let mut header = [0u8; SERVER_UDP_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let mut src_ip = [0u8; 16];
    src_ip.copy_from_slice(&header[0..16]);
    let src_port = u16::from_be_bytes([header[16], header[17]]);
    let mut dst_ip = [0u8; 16];
    dst_ip.copy_from_slice(&header[18..34]);
    let dst_port = u16::from_be_bytes([header[34], header[35]]);
    let payload_len = len - SERVER_UDP_HEADER_LEN;
    if payload_len > max_payload.min(MAX_UDP_PAYLOAD_LEN) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TrustTunnel _udp2 服务端 UDP 载荷超限",
        ));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some(ServerUdpPacket {
        src: SocketAddr::new(decode_16b_ip(src_ip), src_port),
        dst: SocketAddr::new(decode_16b_ip(dst_ip), dst_port),
        payload,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_16b_roundtrip_and_ipv6_loopback_boundary() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let enc_v4 = encode_16b_ip(v4);
        assert_eq!(&enc_v4[..12], &[0u8; 12]);
        assert_eq!(&enc_v4[12..16], &[192, 0, 2, 1]);
        assert_eq!(decode_16b_ip(enc_v4), v4);

        let v4_any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        assert_eq!(decode_16b_ip(encode_16b_ip(v4_any)), v4_any);

        // `::1` 前 12 字节也为 0，但必须解码为 IPv6 回环而非 `0.0.0.1`。
        let v6_loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let enc_loopback = encode_16b_ip(v6_loopback);
        assert_eq!(&enc_loopback[..12], &[0u8; 12]);
        assert_eq!(enc_loopback[15], 1);
        assert_eq!(decode_16b_ip(enc_loopback), v6_loopback);

        // `0.0.0.1` 在协议上无法与 `::1` 区分，规范明确规定优先识别为 `::1`。
        let v6_doc = IpAddr::V6("2001:db8::42".parse().unwrap());
        assert_eq!(decode_16b_ip(encode_16b_ip(v6_doc)), v6_doc);
    }

    #[test]
    fn basic_auth_case_insensitive_and_constant_time() {
        let users = vec![
            User {
                name: "alice".into(),
                password: "secret:with:colon".into(),
            },
            User {
                name: "bob".into(),
                password: "pw".into(),
            },
        ];
        let hdr = build_basic_auth("alice", "secret:with:colon");
        assert_eq!(
            authenticate_basic(Some(&hdr), &users).as_deref(),
            Some("alice")
        );
        let lower = hdr.replacen("Basic ", "basic ", 1);
        assert_eq!(
            authenticate_basic(Some(&lower), &users).as_deref(),
            Some("alice")
        );
        let bad = build_basic_auth("alice", "wrong");
        assert_eq!(authenticate_basic(Some(&bad), &users), None);
        assert_eq!(authenticate_basic(Some("Bearer tok"), &users), None);
        assert_eq!(authenticate_basic(None, &users), None);
        assert_eq!(authenticate_basic(Some("Basic !!!"), &users), None);
    }

    #[test]
    fn connect_route_parsing() {
        assert_eq!(parse_connect_route("_check").unwrap(), ConnectRoute::Check);
        assert_eq!(parse_connect_route("_icmp").unwrap(), ConnectRoute::Icmp);
        assert_eq!(parse_connect_route("_udp2").unwrap(), ConnectRoute::Udp2);
        assert_eq!(
            parse_connect_route("example.com:443").unwrap(),
            ConnectRoute::Tcp(Target {
                host: Host::Domain("example.com".into()),
                port: 443,
            })
        );
        assert_eq!(
            parse_connect_route("127.0.0.1:8080").unwrap(),
            ConnectRoute::Tcp(Target {
                host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                port: 8080,
            })
        );
        assert_eq!(
            parse_connect_route("[2001:db8::1]:443").unwrap(),
            ConnectRoute::Tcp(Target {
                host: Host::Ip(IpAddr::V6("2001:db8::1".parse().unwrap())),
                port: 443,
            })
        );
        assert!(parse_connect_route("example.com:0").is_err());
        assert!(parse_connect_route("example.com").is_err());
    }

    #[tokio::test]
    async fn client_and_server_udp2_frame_roundtrip_and_bounds() {
        let src: SocketAddr = "10.0.0.2:12345".parse().unwrap();
        let dst: SocketAddr = "1.1.1.1:53".parse().unwrap();
        let encoded = encode_client_udp_packet(src, dst, b"mihomo", b"hello-udp").unwrap();
        let mut slice = encoded.as_slice();
        let decoded = read_client_udp_packet(&mut slice, 65_535)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(decoded.src, src);
        assert_eq!(decoded.dst, dst);
        assert_eq!(decoded.app_name, b"mihomo");
        assert_eq!(decoded.payload, b"hello-udp");
        assert!(slice.is_empty());

        // Server → Client 无 app_name
        let srv_encoded = encode_server_udp_packet(dst, src, b"world").unwrap();
        let mut srv_slice = srv_encoded.as_slice();
        let srv_decoded = read_server_udp_packet(&mut srv_slice, 65_535)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(srv_decoded.src, dst);
        assert_eq!(srv_decoded.dst, src);
        assert_eq!(srv_decoded.payload, b"world");
        assert!(srv_slice.is_empty());

        // 超限拒绝（防止 OOM）
        let huge_len = (MAX_CLIENT_UDP_FRAME_LEN as u32 + 1).to_be_bytes();
        let mut bad = huge_len.as_slice();
        assert!(read_client_udp_packet(&mut bad, 65_535).await.is_err());

        // 过短拒绝
        let short_len = 10u32.to_be_bytes();
        let mut bad_short = short_len.as_slice();
        assert!(
            read_client_udp_packet(&mut bad_short, 65_535)
                .await
                .is_err()
        );

        // app_name_len 大于剩余长度拒绝
        let mut inconsistent = vec![0u8; 4 + CLIENT_UDP_HEADER_MIN];
        inconsistent[..4].copy_from_slice(&(CLIENT_UDP_HEADER_MIN as u32).to_be_bytes());
        inconsistent[4 + CLIENT_UDP_HEADER_MIN - 1] = 10; // app_name_len = 10, 但 len == 37
        let mut bad_inc = inconsistent.as_slice();
        assert!(read_client_udp_packet(&mut bad_inc, 65_535).await.is_err());

        // 帧边界正常 EOF 返回 Ok(None)
        let mut empty: &[u8] = &[];
        assert!(
            read_client_udp_packet(&mut empty, 65_535)
                .await
                .unwrap()
                .is_none()
        );
    }
}
