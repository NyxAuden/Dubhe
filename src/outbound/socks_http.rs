use super::*;

pub(super) async fn socks5_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyOutbound,
    target: &Target,
) -> io::Result<()> {
    socks5_negotiate(stream, proxy).await?;
    let request = socks5_request(target)?;
    stream.write_all(&request).await?;
    stream.flush().await?;
    let (code, _, _) = socks5_read_reply(stream).await?;
    if code != 0x00 {
        return Err(denied(format!("SOCKS5 CONNECT 失败，应答码 {code:#04x}")));
    }
    Ok(())
}

/// 建立 SOCKS5 UDP ASSOCIATE，返回 UDP 中继地址。
///
/// 调用方必须保持 `stream`（控制连接）开启；关闭它即通知上游释放关联。
/// `peer_ip` 是控制连接对端的 IP，用于解析上游返回的 `0.0.0.0`/`[::]`
/// 中继地址；TLS 包装后的流不再暴露 `peer_addr`。
pub(crate) async fn socks5_udp_associate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyOutbound,
    peer_ip: IpAddr,
) -> io::Result<std::net::SocketAddr> {
    socks5_negotiate(stream, proxy).await?;
    // CMD=UDP ASSOCIATE，DST.ADDR=0.0.0.0:0，由上游决定中继地址。
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    stream.flush().await?;
    let (code, host, port) = socks5_read_reply(stream).await?;
    if code != 0x00 {
        return Err(denied(format!(
            "SOCKS5 UDP ASSOCIATE 失败，应答码 {code:#04x}"
        )));
    }
    let ip = match host {
        Host::Ip(ip) => ip,
        Host::Domain(_) => {
            return Err(protocol_error("SOCKS5 UDP ASSOCIATE 返回了域名中继地址"));
        }
    };
    // 0.0.0.0/[::] 表示沿用控制连接的对端地址。
    let ip = if ip.is_unspecified() { peer_ip } else { ip };
    Ok(std::net::SocketAddr::new(ip, port))
}

async fn socks5_negotiate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyOutbound,
) -> io::Result<()> {
    let has_credentials = proxy
        .driver::<drivers::Socks5Driver>()
        .is_some_and(|d| d.credentials.is_some());
    // 方法协商：有凭据时同时提供 no-auth 与 username/password。
    let methods: &[u8] = if has_credentials {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut greeting = Vec::with_capacity(2 + methods.len());
    greeting.push(0x05);
    greeting.push(methods.len() as u8);
    greeting.extend_from_slice(methods);
    stream.write_all(&greeting).await?;
    // 上一跳可能是 Snell 等有界缓冲记录流；读应答前必须实际排空请求。
    stream.flush().await?;

    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice[0] != 0x05 {
        return Err(protocol_error("SOCKS5 版本不匹配"));
    }
    match choice[1] {
        0x00 => Ok(()),
        0x02 => socks5_authenticate(stream, proxy).await,
        0xff => Err(denied("SOCKS5 上游没有可用的认证方式")),
        method => Err(protocol_error(format!(
            "SOCKS5 上游选择了不支持的认证方式 {method:#04x}"
        ))),
    }
}

async fn socks5_authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyOutbound,
) -> io::Result<()> {
    let Some((username, password)) = proxy
        .driver::<drivers::Socks5Driver>()
        .and_then(|d| d.credentials.as_ref())
    else {
        return Err(denied("SOCKS5 上游要求认证，但未配置凭据"));
    };
    // 长度已在配置校验中限制为 1..=255 字节。
    let mut request = Vec::with_capacity(3 + username.len() + password.len());
    request.push(0x01);
    request.push(username.len() as u8);
    request.extend_from_slice(username.as_bytes());
    request.push(password.len() as u8);
    request.extend_from_slice(password.as_bytes());
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply[1] != 0x00 {
        return Err(denied("SOCKS5 认证失败"));
    }
    Ok(())
}

pub(super) fn socks5_request(target: &Target) -> io::Result<Vec<u8>> {
    let mut request = vec![0x05, 0x01, 0x00];
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(protocol_error("SOCKS5 目标域名长度无效"));
            }
            request.push(0x03);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
    }
    request.extend_from_slice(&target.port.to_be_bytes());
    Ok(request)
}

/// 读取 SOCKS5 应答：`VER REP RSV ATYP BND.ADDR BND.PORT`。
async fn socks5_read_reply<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<(u8, Host, u16)> {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(protocol_error("SOCKS5 应答版本不匹配"));
    }
    let host = match head[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Host::Ip(std::net::Ipv4Addr::from(octets).into())
        }
        0x04 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Host::Ip(std::net::Ipv6Addr::from(octets).into())
        }
        0x03 => {
            let length = stream.read_u8().await? as usize;
            let mut domain = vec![0u8; length];
            stream.read_exact(&mut domain).await?;
            let domain = String::from_utf8(domain)
                .map_err(|_| protocol_error("SOCKS5 应答域名不是 UTF-8"))?;
            Host::Domain(domain)
        }
        other => {
            return Err(protocol_error(format!(
                "SOCKS5 应答地址类型未知 {other:#04x}"
            )));
        }
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok((head[1], host, u16::from_be_bytes(port)))
}

/// 编码 SOCKS5 UDP 请求：`RSV(2) FRAG(1) ATYP ADDR PORT DATA`。
pub fn socks5_udp_encode(target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut datagram = Vec::with_capacity(3 + 1 + 16 + 2 + payload.len());
    // 不使用分片：FRAG 固定为 0。
    datagram.extend_from_slice(&[0x00, 0x00, 0x00]);
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            datagram.push(0x01);
            datagram.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            datagram.push(0x04);
            datagram.extend_from_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                return Err(protocol_error("SOCKS5 UDP 目标域名长度无效"));
            }
            datagram.push(0x03);
            datagram.push(bytes.len() as u8);
            datagram.extend_from_slice(bytes);
        }
    }
    datagram.extend_from_slice(&target.port.to_be_bytes());
    datagram.extend_from_slice(payload);
    Ok(datagram)
}

/// 解析 SOCKS5 UDP 应答，返回源地址与业务载荷。
///
/// 分片（FRAG != 0）返回 `None`；当前不支持重组。
pub fn socks5_udp_parse(datagram: &[u8]) -> Option<(Target, &[u8])> {
    if datagram.len() < 4 || datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0 {
        return None;
    }
    let mut offset = 3;
    let atyp = *datagram.get(offset)?;
    offset += 1;
    let host = match atyp {
        0x01 => {
            let octets: [u8; 4] = datagram.get(offset..offset + 4)?.try_into().ok()?;
            offset += 4;
            Host::Ip(std::net::Ipv4Addr::from(octets).into())
        }
        0x04 => {
            let octets: [u8; 16] = datagram.get(offset..offset + 16)?.try_into().ok()?;
            offset += 16;
            Host::Ip(std::net::Ipv6Addr::from(octets).into())
        }
        0x03 => {
            let length = *datagram.get(offset)? as usize;
            offset += 1;
            let domain = std::str::from_utf8(datagram.get(offset..offset + length)?).ok()?;
            if domain.is_empty() {
                return None;
            }
            offset += length;
            Host::Domain(domain.to_owned())
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([*datagram.get(offset)?, *datagram.get(offset + 1)?]);
    offset += 2;
    Some((Target { host, port }, datagram.get(offset..)?))
}

pub(super) async fn http_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyOutbound,
    target: &Target,
) -> io::Result<()> {
    let authority = authority(target);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some((username, password)) = proxy
        .driver::<drivers::HttpDriver>()
        .and_then(|d| d.credentials.as_ref())
    {
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    // 逐字节读取，避免把 CONNECT 之后的首批数据一起吞进缓冲区。
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > MAX_HTTP_HEADER {
            return Err(protocol_error("HTTP CONNECT 响应头过长"));
        }
    }
    let head = std::str::from_utf8(&head)
        .map_err(|_| protocol_error("HTTP CONNECT 响应头不是有效的 UTF-8"))?;
    let status = head
        .split("\r\n")
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| protocol_error("HTTP CONNECT 响应缺少状态码"))?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(denied(format!("HTTP CONNECT 失败，状态码 {status}")))
    }
}
