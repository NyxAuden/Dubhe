//! VLESS 与 Vision 入站业务分派。

#[cfg(feature = "vless")]
use super::super::vless;
use super::*;

#[cfg(feature = "vless")]
pub(in crate::runtime) async fn serve_controlled_vless<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    mut stream: tls::controlled::Controlled<S>,
    accepted: vless::FlowAccepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
) -> io::Result<()> {
    // 认证已完成：把之后的客户端字节归到该用户；Vision/Mux 共用同一承载。
    let user = match &accepted.accepted {
        vless::Accepted::Single(request) => request.user.clone(),
        vless::Accepted::Mux { user } | vless::Accepted::Reverse { user, .. } => Some(user.clone()),
    };
    if let vless::Accepted::Reverse { tag: declared, .. } = &accepted.accepted {
        let declared = declared.clone();
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        return match accepted.vision {
            Some(uuid) => {
                let stream = tls::vision::Vision::new(stream, uuid);
                serve_reverse(stream, tag, user.as_deref(), declared.as_deref(), ctx)
            }
            None => serve_reverse(stream, tag, user.as_deref(), declared.as_deref(), ctx),
        };
    }
    // 命令 3 与「命令 1 + v1.mux.cool」都进入复用层；Vision 包装保持不变。
    let mux = match &accepted.accepted {
        vless::Accepted::Mux { .. } => true,
        vless::Accepted::Reverse { .. } => false,
        vless::Accepted::Single(request) => {
            request.command == Command::Connect && crate::mux::is_mux_target(&request.target)
        }
    };
    if mux {
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        return match accepted.vision {
            Some(uuid) => {
                let stream = tls::vision::Vision::new(stream, uuid);
                crate::mux::serve(stream, ctx, tag.to_owned(), allow_udp, user.as_deref()).await
            }
            None => {
                crate::mux::serve(stream, ctx, tag.to_owned(), allow_udp, user.as_deref()).await
            }
        };
    }
    if let vless::Accepted::Single(request) = &accepted.accepted
        && request.command == Command::Connect
        && let Some(version) = udp::uot_version(&request.target)
    {
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        return match accepted.vision {
            Some(uuid) => {
                let stream = tls::vision::Vision::new(stream, uuid);
                udp::uot(
                    stream,
                    ctx,
                    tag.to_owned(),
                    version,
                    request.user.as_deref(),
                )
                .await
            }
            None => {
                udp::uot(
                    stream,
                    ctx,
                    tag.to_owned(),
                    version,
                    request.user.as_deref(),
                )
                .await
            }
        };
    }
    if let Some(uuid) = accepted.vision {
        let target = match &accepted.accepted {
            vless::Accepted::Single(request) if request.command == Command::Connect => {
                Some(request.target.clone())
            }
            // Mux/UoT 已在上面提前分派；此处只可能来自非法 flow/命令组合。
            _ => None,
        };
        // VLESS 应答必须先于 Vision 记录层建立；随后在 Vision 解包后的内层
        // 字节流上嗅探首包，与明文路径语义一致。
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        let stream = tls::vision::Vision::new(stream, uuid);
        let Some(target) = target else {
            return Err(io::Error::other("Vision 会话缺少目标"));
        };
        // 准入必须在嗅探/拨号之前：否则到期账户仍能触发 DNS 与上游连接，
        // 并从握手结果区分目标是否可达。
        if !ctx.stats.admit_user(tag, user.as_deref()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "账户配额已用尽或已到期",
            ));
        }
        return ctx
            .run_for_user(tag, user.as_deref(), async {
                let (stream, route, dial) =
                    crate::sniff::sniff_route(&ctx, tag, stream, &target).await;
                let upstream = ctx.connect_routed(tag, &route, &dial).await?;
                let stream = ctx.stats.count_user(tag, user.as_deref(), stream);
                forward::relay(stream, upstream, ctx.stats.clone()).await
            })
            .await;
    }
    match accepted.accepted {
        vless::Accepted::Mux { .. } => Err(io::Error::other("Mux 已提前分派")),
        vless::Accepted::Reverse { .. } => unreachable!("反向 Mux 已提前分派"),
        vless::Accepted::Single(request) if request.command == Command::Connect => {
            // 准入在嗅探/拨号之前，理由同 Vision 分支。
            if !ctx.stats.admit_user(tag, user.as_deref()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "账户配额已用尽或已到期",
                ));
            }
            ctx.run_for_user(tag, user.as_deref(), async {
                let (stream, route, dial) =
                    crate::sniff::sniff_route(&ctx, tag, stream, &request.target).await;
                let target = ctx.connect_routed(tag, &route, &dial).await?;
                let mut stream = stream;
                timeout(deadline, vless::reply(&mut stream))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
                let stream = ctx.stats.count_user(tag, user.as_deref(), stream);
                forward::relay(stream, target, ctx.stats.clone()).await
            })
            .await
        }
        vless::Accepted::Single(request) => {
            udp::vless(
                stream,
                request.target,
                ctx,
                tag.to_owned(),
                request.user.as_deref(),
            )
            .await
        }
    }
}

#[cfg(feature = "vless")]
pub(in crate::runtime) async fn serve_plain_vision_vless_impl(
    mut stream: Box<dyn tls::Io>,
    accepted: vless::FlowAccepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
) -> io::Result<()> {
    // 认证已完成：把之后的客户端字节归到该用户；Vision/Mux 共用同一承载。
    let user = match &accepted.accepted {
        vless::Accepted::Single(request) => request.user.clone(),
        vless::Accepted::Mux { user } | vless::Accepted::Reverse { user, .. } => Some(user.clone()),
    };
    if let vless::Accepted::Reverse { tag: declared, .. } = &accepted.accepted {
        let declared = declared.clone();
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        return match accepted.vision {
            Some(uuid) => {
                let stream = tls::vision::Vision::new_plain(stream, uuid);
                serve_reverse(stream, tag, user.as_deref(), declared.as_deref(), ctx)
            }
            None => serve_reverse(stream, tag, user.as_deref(), declared.as_deref(), ctx),
        };
    }
    // 命令 3 与「命令 1 + v1.mux.cool」都进入复用层；Vision 包装保持不变。
    let mux = match &accepted.accepted {
        vless::Accepted::Mux { .. } => true,
        vless::Accepted::Reverse { .. } => false,
        vless::Accepted::Single(request) => {
            request.command == Command::Connect && crate::mux::is_mux_target(&request.target)
        }
    };
    if mux {
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        return match accepted.vision {
            Some(uuid) => {
                let stream = tls::vision::Vision::new_plain(stream, uuid);
                crate::mux::serve(stream, ctx, tag.to_owned(), allow_udp, user.as_deref()).await
            }
            None => {
                crate::mux::serve(stream, ctx, tag.to_owned(), allow_udp, user.as_deref()).await
            }
        };
    }
    if let vless::Accepted::Single(request) = &accepted.accepted
        && request.command == Command::Connect
        && let Some(version) = udp::uot_version(&request.target)
    {
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        return match accepted.vision {
            Some(uuid) => {
                let stream = tls::vision::Vision::new_plain(stream, uuid);
                udp::uot(
                    stream,
                    ctx,
                    tag.to_owned(),
                    version,
                    request.user.as_deref(),
                )
                .await
            }
            None => {
                udp::uot(
                    stream,
                    ctx,
                    tag.to_owned(),
                    version,
                    request.user.as_deref(),
                )
                .await
            }
        };
    }
    if let Some(uuid) = accepted.vision {
        let target = match &accepted.accepted {
            vless::Accepted::Single(request) if request.command == Command::Connect => {
                Some(request.target.clone())
            }
            // Mux/UoT 已在上面提前分派；此处只可能来自非法 flow/命令组合。
            _ => None,
        };
        // VLESS 应答必须先于 Vision 记录层建立；随后在 Vision 解包后的内层
        // 字节流上嗅探首包，与明文路径语义一致。
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        let stream = tls::vision::Vision::new_plain(stream, uuid);
        let Some(target) = target else {
            return Err(io::Error::other("Vision 会话缺少目标"));
        };
        // 准入必须在嗅探/拨号之前：否则到期账户仍能触发 DNS 与上游连接，
        // 并从握手结果区分目标是否可达。
        if !ctx.stats.admit_user(tag, user.as_deref()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "账户配额已用尽或已到期",
            ));
        }
        return ctx
            .run_for_user(tag, user.as_deref(), async {
                let (stream, route, dial) =
                    crate::sniff::sniff_route(&ctx, tag, stream, &target).await;
                let upstream = ctx.connect_routed(tag, &route, &dial).await?;
                let stream = ctx.stats.count_user(tag, user.as_deref(), stream);
                forward::relay(stream, upstream, ctx.stats.clone()).await
            })
            .await;
    }
    match accepted.accepted {
        vless::Accepted::Mux { .. } => Err(io::Error::other("Mux 已提前分派")),
        vless::Accepted::Reverse { .. } => unreachable!("反向 Mux 已提前分派"),
        vless::Accepted::Single(request) if request.command == Command::Connect => {
            // 准入在嗅探/拨号之前，理由同 Vision 分支。
            if !ctx.stats.admit_user(tag, user.as_deref()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "账户配额已用尽或已到期",
                ));
            }
            ctx.run_for_user(tag, user.as_deref(), async {
                let (stream, route, dial) =
                    crate::sniff::sniff_route(&ctx, tag, stream, &request.target).await;
                let target = ctx.connect_routed(tag, &route, &dial).await?;
                let mut stream = stream;
                timeout(deadline, vless::reply(&mut stream))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
                let stream = ctx.stats.count_user(tag, user.as_deref(), stream);
                forward::relay(stream, target, ctx.stats.clone()).await
            })
            .await
        }
        vless::Accepted::Single(request) => {
            udp::vless(
                stream,
                request.target,
                ctx,
                tag.to_owned(),
                request.user.as_deref(),
            )
            .await
        }
    }
}

#[cfg(feature = "vless")]
pub(in crate::runtime) fn serve_plain_vision_vless<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    stream: S,
    accepted: vless::FlowAccepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'static>> {
    let tag = tag.to_owned();
    let stream: Box<dyn tls::Io> = Box::new(stream);
    Box::pin(async move {
        serve_plain_vision_vless_impl(stream, accepted, &tag, ctx, deadline, allow_udp).await
    })
}

#[cfg(feature = "vless")]
#[allow(clippy::too_many_arguments)]
pub(in crate::runtime) async fn serve_reality_encrypted(
    prepared: Arc<crate::transport::vless_encryption::Prepared>,
    stream: tls::reality::Stream,
    users: &vless::PreparedUsers,
    xudp: bool,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    absolute: tokio::time::Instant,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()> {
    let mut stream = tokio::time::timeout_at(absolute, prepared.accept(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY/VLESS Encryption 超时"))??;
    let accepted = tokio::time::timeout_at(
        absolute,
        vless::handshake_with_xudp_prepared(&mut stream, users, xudp),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY/VLESS 认证超时"))??;
    drop(handshake);
    serve_plain_vless_scoped(stream, accepted, tag, ctx, deadline, xudp, None).await
}

#[cfg(feature = "vless")]
pub(crate) async fn serve_plain_vless<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    stream: S,
    accepted: vless::Accepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
) -> io::Result<()> {
    serve_plain_vless_scoped(stream, accepted, tag, ctx, deadline, allow_udp, None).await
}

#[cfg(feature = "vless")]
pub(crate) async fn serve_plain_vless_scoped<
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
>(
    stream: S,
    accepted: vless::Accepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
    lease: Option<Lease>,
) -> io::Result<()> {
    serve_plain_vless_scoped_boxed(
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

#[cfg(feature = "vless")]
async fn serve_plain_vless_scoped_boxed(
    stream: Box<dyn tls::Io>,
    accepted: vless::Accepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
    lease: Option<Lease>,
) -> io::Result<()> {
    // 认证已完成：之后所有客户端字节都归到该用户；Mux 子流共用同一承载。
    let user = match &accepted {
        vless::Accepted::Single(request) => request.user.clone(),
        vless::Accepted::Mux { user } | vless::Accepted::Reverse { user, .. } => Some(user.clone()),
    };
    // Mux / 反向 Mux 的字节由**子流**按用户归因（`mux::serve` 内部对每条子流
    // 计数）。若在这里也包装一层 `UserCounted`，同一个字节会被算两次——
    // 实测 5 字节业务配 Mux 后 `/stats/users` 记成 26/20（多出的是 Mux 帧头）。
    // 因此只有非 Mux 的单流路径才包装外层。
    let is_mux = matches!(
        accepted,
        vless::Accepted::Mux { .. } | vless::Accepted::Reverse { .. }
    );
    let mut stream = if is_mux {
        // Mux 子流按账户准入：外层只统计承载帧。
        ctx.stats.count_user(tag, None, stream)
    } else {
        ctx.stats.admit_counter(tag, user.as_deref(), stream)?
    };
    if let vless::Accepted::Reverse { tag: declared, .. } = &accepted {
        let declared = declared.clone();
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        return serve_reverse(stream, tag, user.as_deref(), declared.as_deref(), ctx);
    }
    let request = match accepted {
        vless::Accepted::Single(request) => request,
        vless::Accepted::Reverse { .. } => unreachable!("反向 Mux 已提前分派"),
        vless::Accepted::Mux { .. } => {
            timeout(deadline, vless::reply(&mut stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
            return crate::mux::serve_scoped(
                stream,
                ctx,
                tag.to_owned(),
                allow_udp,
                lease,
                user.as_deref(),
            )
            .await;
        }
    };
    // 命令 1 + v1.mux.cool 也进入 Mux；先于 UoT 判断，避免与发现目标混淆。
    if request.command == Command::Connect && crate::mux::is_mux_target(&request.target) {
        timeout(deadline, vless::reply(&mut stream))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        return crate::mux::serve_scoped(
            stream,
            ctx,
            tag.to_owned(),
            allow_udp,
            lease,
            user.as_deref(),
        )
        .await;
    }
    match request.command {
        Command::Connect if udp::uot_version(&request.target).is_some() => {
            let version = udp::uot_version(&request.target).expect("已判定 UoT 目标");
            timeout(deadline, vless::reply(&mut stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
            udp::uot(
                stream,
                ctx,
                tag.to_owned(),
                version,
                request.user.as_deref(),
            )
            .await
        }
        Command::Connect => {
            ctx.run_for_user(tag, user.as_deref(), async {
                // 嗅探在应答前完成：客户端可能随请求夹带业务首包。
                let (stream, route, dial) =
                    crate::sniff::sniff_route(&ctx, tag, stream, &request.target).await;
                let target = ctx.connect_routed(tag, &route, &dial).await?;
                let mut stream = stream;
                timeout(deadline, vless::reply(&mut stream))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
                forward::relay(stream, target, ctx.stats.clone()).await
            })
            .await
        }
        Command::UdpAssociate => {
            udp::vless_scoped(
                stream,
                request.target,
                ctx,
                tag.to_owned(),
                lease,
                request.user.as_deref(),
            )
            .await
        }
        Command::Bind => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "VLESS 不支持 BIND",
        )),
    }
}

/// 标准 TLS VLESS 入站分发：非 Mux/UoT 的单流 TCP 保留原始 [`tls::ServerTlsStream`]，
/// 在 Linux 启用 kTLS 且出站为直连 TCP 时自动走 `splice(2)` 零拷贝转发。
#[cfg(feature = "vless")]
pub(in crate::runtime) async fn serve_plain_vless_tls(
    stream: tls::ServerTlsStream,
    accepted: vless::Accepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
) -> io::Result<()> {
    let is_direct_connect = matches!(
        &accepted,
        vless::Accepted::Single(request)
            if request.command == Command::Connect
                && !crate::mux::is_mux_target(&request.target)
                && udp::uot_version(&request.target).is_none()
    );
    if !is_direct_connect {
        return serve_plain_vless_scoped(stream, accepted, tag, ctx, deadline, allow_udp, None)
            .await;
    }
    let vless::Accepted::Single(request) = accepted else {
        unreachable!("已判定为 VLESS 单流 CONNECT");
    };
    let mut counted = ctx
        .stats
        .admit_counter(tag, request.user.as_deref(), stream)?;
    ctx.run_for_user(tag, request.user.as_deref(), async {
        let (prefix, route, dial) =
            crate::sniff::sniff_route_parts(&ctx, tag, &mut counted, &request.target).await;
        let upstream = ctx.connect_routed(tag, &route, &dial).await?;
        timeout(deadline, vless::reply(&mut counted))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        let (stream, user_counters) = counted.into_parts();
        forward::relay_server_tls(stream, prefix, upstream, ctx.stats.clone(), user_counters).await
    })
    .await
}

/// 明文裸 TCP VLESS 入站分发：非 Mux/UoT 的单流 TCP 在 Linux 上自动走 `splice(2)` 零拷贝转发。
#[cfg(feature = "vless")]
pub(in crate::runtime) async fn serve_plain_vless_tcp(
    stream: TcpStream,
    accepted: vless::Accepted,
    tag: &str,
    ctx: Arc<Context>,
    deadline: Duration,
    allow_udp: bool,
) -> io::Result<()> {
    let is_direct_connect = matches!(
        &accepted,
        vless::Accepted::Single(request)
            if request.command == Command::Connect
                && !crate::mux::is_mux_target(&request.target)
                && udp::uot_version(&request.target).is_none()
    );
    if !is_direct_connect {
        return serve_plain_vless_scoped(stream, accepted, tag, ctx, deadline, allow_udp, None)
            .await;
    }
    let vless::Accepted::Single(request) = accepted else {
        unreachable!("已判定为 VLESS 单流 CONNECT");
    };
    let mut counted = ctx
        .stats
        .admit_counter(tag, request.user.as_deref(), stream)?;
    ctx.run_for_user(tag, request.user.as_deref(), async {
        let (prefix, route, dial) =
            crate::sniff::sniff_route_parts(&ctx, tag, &mut counted, &request.target).await;
        let upstream = ctx.connect_routed(tag, &route, &dial).await?;
        timeout(deadline, vless::reply(&mut counted))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "应答超时"))??;
        let (stream, user_counters) = counted.into_parts();
        forward::relay_direct_tcp(stream, prefix, upstream, ctx.stats.clone(), user_counters).await
    })
    .await
}
