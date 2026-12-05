//! VMess、Trojan 与 WebSocket 入站业务分派。

use super::*;

#[cfg(feature = "trojan")]
pub(in crate::runtime) async fn serve_trojan_reality(
    stream: TcpStream,
    tag: &str,
    users: &trojan::PreparedUsers,
    prepared: Arc<tls::reality::Prepared>,
    ctx: Arc<Context>,
    handshake: crate::admission::HandshakePermits,
    deadline: Duration,
) -> io::Result<()> {
    let absolute = tokio::time::Instant::now() + deadline;
    let mut stream = match prepared.accept(stream, &ctx, absolute).await? {
        tls::reality::Accepted::Fallback { client, target } => {
            drop(handshake);
            return prepared.fallback(client, target).await;
        }
        tls::reality::Accepted::Local(stream) => *stream,
    };
    let request = tokio::time::timeout_at(absolute, trojan::handshake_prepared(&mut stream, users))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY/Trojan 认证超时"))??;
    drop(handshake);
    match request.command {
        Command::Connect => serve_trojan_connect(stream, tag, ctx, &request).await,
        Command::UdpAssociate => {
            udp::trojan(stream, ctx, tag.to_owned(), request.user.as_deref()).await
        }
        Command::Bind => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "该协议不支持 BIND",
        )),
    }
}

#[cfg(feature = "vmess")]
pub(in crate::runtime) async fn handle_vmess_reality(
    stream: TcpStream,
    tag: &str,
    prepared: Arc<vmess::Prepared>,
    reality: Arc<tls::reality::Prepared>,
    ctx: Arc<Context>,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()> {
    let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let absolute = tokio::time::Instant::now() + deadline;
    let mut stream = match reality.accept(stream, &ctx, absolute).await? {
        tls::reality::Accepted::Fallback { client, target } => {
            drop(handshake);
            return reality.fallback(client, target).await;
        }
        tls::reality::Accepted::Local(stream) => *stream,
    };
    let accepted = tokio::time::timeout_at(absolute, prepared.handshake(&mut stream, true))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY/VMess 认证超时"))??;
    let allow_udp = prepared.allow_udp();
    drop(handshake);
    serve_vmess(stream, accepted, tag, ctx, deadline, allow_udp).await
}

#[cfg(feature = "vmess")]
pub(in crate::runtime) async fn handle_vmess(
    stream: TcpStream,
    tag: &str,
    tls: Option<tls::ServerTls>,
    prepared: Arc<vmess::Prepared>,
    ctx: Arc<Context>,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()> {
    let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let (stream, accepted) = timeout(deadline, async {
        let tls_enabled = tls.is_some();
        let mut stream: Box<dyn tls::Io> = match tls {
            Some(tls) => Box::new(tls.accept_tcp(stream).await?),
            None => Box::new(stream),
        };
        let accepted = prepared.handshake(&mut stream, tls_enabled).await?;
        Ok::<_, io::Error>((stream, accepted))
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "VMess TLS/认证超时"))??;
    let allow_udp = prepared.allow_udp();
    drop(handshake);
    serve_vmess(stream, accepted, tag, ctx, deadline, allow_udp).await
}

#[cfg(feature = "vmess")]
pub(crate) async fn serve_vmess<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    stream: S,
    accepted: vmess::Accepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
) -> io::Result<()> {
    serve_vmess_scoped(stream, accepted, tag, ctx, deadline, allow_udp, None).await
}

#[cfg(feature = "vmess")]
pub(crate) async fn serve_vmess_scoped<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    stream: S,
    accepted: vmess::Accepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
    lease: Option<Lease>,
) -> io::Result<()> {
    serve_vmess_scoped_boxed(
        Box::new(stream),
        accepted,
        tag,
        ctx,
        deadline,
        allow_udp,
        lease,
    )
    .await
}

#[cfg(feature = "vmess")]
async fn serve_vmess_scoped_boxed(
    stream: Box<dyn tls::Io>,
    mut accepted: vmess::Accepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
    lease: Option<Lease>,
) -> io::Result<()> {
    // VMess 认证已完成：之后所有客户端字节归到该用户，Mux 子流共用承载。
    let user = accepted.user.clone();
    let mut stream = ctx.stats.admit_counter(tag, Some(user.as_str()), stream)?;
    // 命令 3 与「命令 1 + v1.mux.cool」都进入复用层。
    let mux = matches!(&accepted.mode, vmess::Mode::Mux)
        || matches!(
            &accepted.mode,
            vmess::Mode::Tcp(target) if crate::mux::is_mux_target(target)
        );
    if mux {
        timeout(deadline, accepted.reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "VMess 应答超时"))??;
        let stream = vmess::body::Stream::new(
            stream,
            accepted.security,
            accepted.options,
            accepted.key,
            accepted.iv,
        )?;
        return crate::mux::serve_scoped(
            stream,
            ctx,
            tag.to_owned(),
            allow_udp,
            lease,
            Some(user.as_str()),
        )
        .await;
    }
    // 克隆模式以避免 `reply(&mut accepted)` 与目标借用冲突；Target 很小。
    match accepted.mode.clone() {
        vmess::Mode::Tcp(target) => {
            let uot = udp::uot_version(&target);
            // 响应头必须写原始流（独立密钥的明文帧），因此在构造加密正文流
            // 之前写出；正文流建立后才能读取并回放业务首包做嗅探。
            timeout(deadline, accepted.reply(&mut stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "VMess 应答超时"))??;
            let stream = vmess::body::Stream::new(
                stream,
                accepted.security,
                accepted.options,
                accepted.key,
                accepted.iv,
            )?;
            match uot {
                Some(version) => {
                    udp::uot(stream, ctx, tag.to_owned(), version, Some(user.as_str())).await
                }
                None => {
                    ctx.run_for_user(tag, Some(user.as_str()), async {
                        let (stream, route, dial) =
                            crate::sniff::sniff_route(&ctx, tag, stream, &target).await;
                        let upstream = ctx.connect_routed(tag, &route, &dial).await?;
                        forward::relay(stream, upstream, ctx.stats.clone()).await
                    })
                    .await
                }
            }
        }
        // Mux 已在上面提前分派；此分支仅防御性返回错误，不 panic。
        vmess::Mode::Mux => Err(io::Error::other("VMess Mux 已提前分派")),
        vmess::Mode::Udp(_) | vmess::Mode::PacketAddr => {
            udp::vmess::serve(stream, accepted, ctx, tag.to_owned(), lease).await
        }
    }
}

#[cfg(feature = "transport-http")]
pub(in crate::runtime) async fn handle_websocket(
    stream: TcpStream,
    config: &Inbound,
    security: Option<tls::InboundSecurity>,
    prepared: Option<Arc<vmess::Prepared>>,
    ctx: Arc<Context>,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()> {
    let Some(InboundTransport::Ws(websocket)) = &config.transport else {
        return Err(io::Error::other("入口不是 WebSocket"));
    };
    let duration = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let absolute = tokio::time::Instant::now() + duration;
    // TLS/REALITY 都提供加密承载；REALITY 视为真实安全层。
    let tls_enabled = security.is_some();
    let stream = tokio::time::timeout_at(absolute, async {
        let io: Box<dyn tls::Io> = match security {
            Some(security) => match security.accept(stream, &ctx, absolute).await? {
                tls::AcceptedInbound::Fallback => return Ok(None),
                tls::AcceptedInbound::Stream { io, alpn } => {
                    if alpn.as_deref().is_some_and(|alpn| alpn != b"http/1.1") {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "WebSocket ALPN 必须为 HTTP/1.1",
                        ));
                    }
                    io
                }
            },
            None => Box::new(stream),
        };
        Ok(Some(
            crate::transport::websocket::accept(io, websocket).await?,
        ))
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS/WebSocket 握手超时"))??;
    let Some(stream) = stream else {
        return Ok(());
    };
    crate::transport::v2ray_tunnel::dispatch_stream(
        stream,
        config,
        prepared,
        ctx,
        absolute,
        crate::transport::v2ray_tunnel::DispatchOptions {
            label: "WebSocket",
            tls_enabled,
            vless_mode: crate::transport::v2ray_tunnel::VlessAuthMode::PlainRequest,
            count_reject: false,
            lease: None,
        },
        move || drop(handshake),
    )
    .await
}

/// Trojan CONNECT 统一入口：先按策略嗅探首包，再建立上游连接并转发。
///
/// 标准 TLS Trojan TCP 转发入口：保留原始 [`tls::ServerTlsStream`]，在 Linux 启用 kTLS 且
/// 命中直连 TCP 时自动走 `splice(2)` 零拷贝转发，同时保持首包嗅探与按用户计量完全一致。
#[cfg(feature = "trojan")]
pub(in crate::runtime) async fn serve_trojan_connect_tls(
    stream: tls::ServerTlsStream,
    tag: &str,
    ctx: Arc<Context>,
    request: &crate::session::Request,
) -> io::Result<()> {
    let target = &request.target;
    let (mut stream, user_counters) = ctx
        .stats
        .admit_counter(tag, request.user.as_deref(), stream)?
        .into_parts();
    ctx.run_for_user(tag, request.user.as_deref(), async {
        let (prefix, route, dial) =
            crate::sniff::sniff_route_parts(&ctx, tag, &mut stream, target).await;
        if !prefix.is_empty()
            && let Some(counters) = &user_counters
        {
            counters.add(true, prefix.len());
        }
        let upstream = ctx.connect_routed(tag, &route, &dial).await?;
        forward::relay_server_tls(stream, prefix, upstream, ctx.stats.clone(), user_counters).await
    })
    .await
}

/// 嗅探失败或未启用时目标保持不变；`dest_override` 决定是否用域名拨号。
#[cfg(feature = "trojan")]
pub(crate) async fn serve_trojan_connect<S>(
    stream: S,
    tag: &str,
    ctx: Arc<Context>,
    request: &crate::session::Request,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_trojan_connect_boxed(Box::new(stream), tag, ctx, request).await
}

#[cfg(feature = "trojan")]
async fn serve_trojan_connect_boxed(
    stream: Box<dyn tls::Io>,
    tag: &str,
    ctx: Arc<Context>,
    request: &crate::session::Request,
) -> io::Result<()> {
    let target = &request.target;
    let stream = ctx
        .stats
        .admit_counter(tag, request.user.as_deref(), stream)?;
    ctx.run_for_user(tag, request.user.as_deref(), async {
        let (stream, route, dial) = crate::sniff::sniff_route(&ctx, tag, stream, target).await;
        let target = ctx.connect_routed(tag, &route, &dial).await?;
        forward::relay(stream, target, ctx.stats.clone()).await
    })
    .await
}
