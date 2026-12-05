//! SOCKS5 入站业务分派（CONNECT / BIND / UDP ASSOCIATE / Detour）。

use super::super::socks5;
use super::*;

pub(in crate::runtime) async fn serve_socks5_stream<S>(
    mut stream: S,
    tag: &str,
    users: &[crate::config::User],
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let request = timeout(deadline, socks5::handshake(&mut stream, users))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "握手超时"))??;
    drop(handshake);
    // 准入必须在拨号/建监听之前：`serve_socks5_stream` 没有便宜的身份传递
    // 路径，所以在这里查一次。
    if !ctx.stats.admit_user(tag, request.user.as_deref()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "账户配额已用尽或已到期",
        ));
    }
    match request.command {
        Command::Connect => {
            ctx.run_for_user(
                tag,
                request.user.as_deref(),
                serve_socks5_connect(stream, tag, ctx.clone(), deadline, request.target),
            )
            .await
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TLS Mixed 的 SOCKS 仅支持 CONNECT",
        )),
    }
}

pub(in crate::runtime) async fn serve_socks5(
    mut stream: TcpStream,
    tag: &str,
    users: &[crate::config::User],
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()> {
    let request = timeout(deadline, socks5::handshake(&mut stream, users))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "握手超时"))??;
    drop(handshake);
    // UDP ASSOCIATE 的业务载荷不走这条 TCP 流，因此只归因 CONNECT/BIND。
    let user = request.user.clone();
    match request.command {
        Command::Connect => {
            let mut counted = ctx.stats.admit_counter(tag, user.as_deref(), stream)?;
            ctx.run_for_user(tag, user.as_deref(), async {
                let (prefix, route, dial) =
                    crate::sniff::sniff_route_parts(&ctx, tag, &mut counted, &request.target).await;
                let target = match ctx.connect_routed(tag, &route, &dial).await {
                    Ok(target) => target,
                    Err(error) => {
                        let code = match error.kind() {
                            io::ErrorKind::PermissionDenied => 2,
                            io::ErrorKind::ConnectionRefused => 5,
                            io::ErrorKind::NotFound => 4,
                            _ => 1,
                        };
                        let _ = timeout(
                            deadline,
                            socks5::reply(
                                &mut counted,
                                code,
                                udp::wildcard(std::net::Ipv4Addr::UNSPECIFIED.into()),
                            ),
                        )
                        .await;
                        return Err(error);
                    }
                };
                let bound = target
                    .local_addr()
                    .ok()
                    .unwrap_or_else(|| udp::wildcard(std::net::Ipv4Addr::UNSPECIFIED.into()));
                timeout(deadline, socks5::reply(&mut counted, 0, bound))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
                let (stream, user_counters) = counted.into_parts();
                forward::relay_direct_tcp(stream, prefix, target, ctx.stats.clone(), user_counters)
                    .await
            })
            .await
        }
        Command::UdpAssociate => {
            udp::socks(
                stream,
                request.target,
                ctx,
                tag.to_owned(),
                request.user.as_deref(),
            )
            .await
        }
        Command::Bind => {
            if !ctx.stats.admit_user(tag, user.as_deref()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "账户配额已用尽或已到期",
                ));
            }
            ctx.run_for_user(
                tag,
                user.as_deref(),
                serve_socks5_bind(stream, tag, ctx.clone(), deadline, request.target),
            )
            .await
        }
    }
}

/// ShadowTLS 内层 SOCKS5 没有独立 UDP 套接字，只接受 CONNECT。
#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(in crate::runtime) async fn serve_socks5_detoured<S>(
    mut stream: S,
    tag: &str,
    users: &[crate::config::User],
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let request = timeout(deadline, socks5::handshake(&mut stream, users))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "握手超时"))??;
    drop(handshake);
    if !ctx.stats.admit_user(tag, request.user.as_deref()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "账户配额已用尽或已到期",
        ));
    }
    match request.command {
        Command::Connect => {
            ctx.run_for_user(
                tag,
                request.user.as_deref(),
                serve_socks5_connect(stream, tag, ctx.clone(), deadline, request.target),
            )
            .await
        }
        Command::UdpAssociate | Command::Bind => {
            let _ = timeout(
                deadline,
                socks5::reply(
                    &mut stream,
                    7,
                    udp::wildcard(std::net::Ipv4Addr::UNSPECIFIED.into()),
                ),
            )
            .await;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ShadowTLS 内层 SOCKS5 只支持 CONNECT",
            ))
        }
    }
}

/// SOCKS5 BIND：在控制连接的本机地址上监听并接受一个入站连接。
///
/// 出于安全边界，监听地址始终取控制连接的本地 IP，而不是客户端请求的
/// 任意地址；请求中的 IP 只作为期望对端过滤（未指定表示任意），端口 0 表示
/// 内核选择。只接受一个入站连接，随后在控制连接与入站连接之间转发。
pub(in crate::runtime) async fn serve_socks5_bind(
    mut stream: TcpStream,
    _tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    expected: crate::session::Target,
) -> io::Result<()> {
    let local = stream.local_addr()?;
    let expected_ip = match expected.host {
        crate::session::Host::Ip(ip) => ip,
        crate::session::Host::Domain(_) => {
            let _ = timeout(
                deadline,
                socks5::reply(&mut stream, 8, udp::wildcard(local.ip())),
            )
            .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 BIND 目标必须是 IP 地址",
            ));
        }
    };
    if !expected_ip.is_unspecified() && expected_ip != local.ip() {
        let _ = timeout(
            deadline,
            socks5::reply(&mut stream, 2, udp::wildcard(local.ip())),
        )
        .await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 BIND 目标地址与本机监听地址不符",
        ));
    }
    let listener =
        match TcpListener::bind(std::net::SocketAddr::new(local.ip(), expected.port)).await {
            Ok(listener) => listener,
            Err(error) => {
                let _ = timeout(
                    deadline,
                    socks5::reply(&mut stream, 1, udp::wildcard(local.ip())),
                )
                .await;
                return Err(error);
            }
        };
    let bound = listener.local_addr()?;
    timeout(deadline, socks5::reply(&mut stream, 0, bound))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 BIND 应答超时"))??;

    let accepted = timeout(deadline, async {
        loop {
            let (incoming, peer) = listener.accept().await?;
            let ip_matches = expected_ip.is_unspecified() || peer.ip() == expected_ip;
            let port_matches = expected.port == 0 || peer.port() == expected.port;
            if ip_matches && port_matches {
                return Ok::<_, io::Error>((incoming, peer));
            }
            drop(incoming);
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 BIND 等待入站连接超时"))??;
    let (incoming, peer) = accepted;
    drop(listener);
    timeout(deadline, socks5::reply(&mut stream, 0, peer))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 BIND 应答超时"))??;
    forward::relay(stream, incoming, ctx.stats.clone()).await
}

pub(in crate::runtime) async fn serve_socks5_connect<S>(
    stream: S,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    request: crate::session::Target,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let (stream, route, dial) = crate::sniff::sniff_route(&ctx, tag, stream, &request).await;
    let mut stream = stream;
    let target = match ctx.connect_routed(tag, &route, &dial).await {
        Ok(target) => target,
        Err(error) => {
            let code = match error.kind() {
                io::ErrorKind::PermissionDenied => 2,
                io::ErrorKind::ConnectionRefused => 5,
                io::ErrorKind::NotFound => 4,
                _ => 1,
            };
            let _ = timeout(
                deadline,
                socks5::reply(
                    &mut stream,
                    code,
                    udp::wildcard(std::net::Ipv4Addr::UNSPECIFIED.into()),
                ),
            )
            .await;
            return Err(error);
        }
    };
    let bound = target
        .local_addr()
        .ok()
        .unwrap_or_else(|| udp::wildcard(std::net::Ipv4Addr::UNSPECIFIED.into()));
    timeout(deadline, socks5::reply(&mut stream, 0, bound))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
    forward::relay(stream, target, ctx.stats.clone()).await
}
