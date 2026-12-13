//! 监听循环与入站协议分派。

use super::*;
use crate::admission::{HandshakePermits, PerIpHandshakes};

/// `accept()` 返回这些错误时进程应当继续服务：
///
/// - `EMFILE` / `ENFILE`：FD 耗尽。这是**最常见**的一种，一次连接风暴即可触发；
/// - `ECONNABORTED`：对端在 accept 前关闭；
/// - `EINTR`：被信号打断；
/// - `EAGAIN` / `EWOULDBLOCK`：监听 socket 被设为非阻塞时的正常空转。
pub(crate) fn recoverable_accept_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
    ) || matches!(error.raw_os_error(), Some(libc_emfile) if libc_emfile == 24 || libc_emfile == 23)
}

/// FD 耗尽后等待多久再重试。
///
/// 退避是必要的：立刻重试会在 FD 仍然耗尽时形成忙循环，把 CPU 打满。
/// 取 20ms：既能在一批连接释放后很快恢复，又不会在持续压力下空转。
pub(crate) const ACCEPT_BACKOFF: std::time::Duration = std::time::Duration::from_millis(20);

#[allow(clippy::too_many_arguments)]
pub(super) async fn accept_loop(
    tag: String,
    socket: TcpListener,
    handshakes: Arc<Semaphore>,
    per_ip_limit: usize,
    global_handshake_limit: usize,
    route_classified: bool,
    proxy_protocol: Option<Arc<proxy_protocol::TrustedProxies>>,
    handler: Arc<dyn crate::plugin::TcpHandler>,
    runtime: crate::plugin::InboundRunContext,
) -> io::Result<()> {
    let crate::plugin::InboundRunContext {
        shared,
        slots,
        grpc_slots,
        stop,
        force,
        ..
    } = runtime;
    let mut connections = JoinSet::new();
    let mut failure = None;
    let last_error_log: Arc<std::sync::Mutex<Option<std::time::Instant>>> =
        Arc::new(std::sync::Mutex::new(None));
    let effective_per_ip = if per_ip_limit == 0 {
        0
    } else {
        per_ip_limit.min(global_handshake_limit)
    };
    let per_ip = PerIpHandshakes::new(effective_per_ip);
    loop {
        while let Some(result) = connections.try_join_next() {
            if result.is_err() {
                tracing::error!(event = "connection_task_panicked", inbound = %tag);
            }
        }
        if failure.is_some() {
            break;
        }
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            accepted = socket.accept() => {
                let (stream, peer) = match accepted {
                    Ok(value) => value,
                    Err(error) if recoverable_accept_error(&error) => {
                        if let Some(ctx) = shared.current() {
                            ctx.stats.reject();
                        }
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                        continue;
                    }
                    Err(error) => { failure = Some(error); break; }
                };
                // 统一对所有 TCP 入站禁用 Nagle 算法，避免小控制帧（AnyTLS SYNACK/PSH、
                // HTTP/2 SETTINGS/WINDOW_UPDATE、WS/gRPC 帧头等）触发 Linux 40ms Delayed ACK 停顿，
                // 并启用 TCP Keepalive（60s 空闲 / 15s 探测）及时回收 NAT/移动网络半开僵尸连接。
                let _ = stream.set_nodelay(true);
                let keepalive = socket2::TcpKeepalive::new()
                    .with_time(Duration::from_secs(60))
                    .with_interval(Duration::from_secs(15));
                let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
                let Some(ctx) = shared.current() else {
                    failure = Some(io::Error::other("共享 Context 未初始化"));
                    break;
                };
                if let Some(trusted) = &proxy_protocol
                    && !trusted.contains(peer.ip())
                {
                    ctx.stats.reject();
                    continue;
                }
                let Ok(connection_permit) = slots.clone().try_acquire_owned() else {
                    ctx.stats.reject();
                    continue;
                };
                let ip_guard = if proxy_protocol.is_none() {
                    match per_ip.admit(peer.ip()) {
                        Some(guard) => Some(guard),
                        None => {
                            ctx.stats.reject();
                            continue;
                        }
                    }
                } else {
                    None
                };
                let Ok(handshake_permit) = handshakes.clone().try_acquire_owned() else {
                    ctx.stats.reject();
                    continue;
                };
                let mut handshake_permit = HandshakePermits::new(handshake_permit, ip_guard);
                let tag = tag.clone();
                let handler = handler.clone();
                let ctx = ctx.clone();
                let force = force.clone();
                let stop = stop.clone();
                let grpc_slots = grpc_slots.clone();
                let last_error_log = last_error_log.clone();
                let parse_proxy = proxy_protocol.is_some();
                let per_ip_task = per_ip.clone();
                connections.spawn(Box::pin(async move {
                    let _connection_permit = connection_permit;
                    let _gauge = ctx.stats.enter(Gauge::Connection);
                    let mut stream = stream;
                    let effective_peer = if parse_proxy {
                        let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
                        let parsed = match tokio::time::timeout(
                            deadline,
                            proxy_protocol::read_peer(&mut stream),
                        )
                        .await
                        {
                            Ok(Ok(value)) => value,
                            Ok(Err(_)) | Err(_) => {
                                ctx.stats.reject();
                                return;
                            }
                        };
                        let resolved = parsed.unwrap_or(peer);
                        let Some(guard) = per_ip_task.admit(resolved.ip()) else {
                            ctx.stats.reject();
                            return;
                        };
                        handshake_permit.set_per_ip(guard);
                        resolved
                    } else {
                        peer
                    };
                    let peer_ip = effective_peer.ip().to_string();
                    let conn = crate::plugin::TcpConnectionContext {
                        ctx: ctx.clone(),
                        peer: effective_peer,
                        handshake: handshake_permit,
                        grpc_slots,
                        stop,
                        force: force.clone(),
                    };
                    tokio::select! {
                        biased;
                        _ = force.cancelled() => {},
                        result = forward::with_connection_peer(
                            effective_peer,
                            handler.handle(stream, conn),
                        ) => {
                            if let Err(error) = result {
                                let client_abort = matches!(
                                    error.kind(),
                                    io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                                );
                                if client_abort {
                                    tracing::debug!(
                                        event = "connection_closed",
                                        inbound = %tag,
                                        peer = %peer_ip,
                                        reason = ?error.kind()
                                    );
                                } else {
                                    if !route_classified || !forward::is_route_rejection(&error) {
                                        ctx.stats.reject();
                                    }
                                    let mut last = crate::sync::locked(&last_error_log);
                                    let now = std::time::Instant::now();
                                    let should_log = match *last {
                                        Some(time) => now.duration_since(time) >= Duration::from_secs(1),
                                        None => true,
                                    };
                                    if should_log {
                                        tracing::warn!(
                                            event = "connection_closed",
                                            inbound = %tag,
                                            peer = %peer_ip,
                                            reason = ?error.kind()
                                        );
                                        *last = Some(now);
                                    }
                                }
                            }
                        }
                    }
                }));
            }
            result = connections.join_next(), if !connections.is_empty() => {
                if result.is_some_and(|r| r.is_err()) {
                    tracing::error!(event = "connection_task_panicked", inbound = %tag);
                }
            }
        }
    }
    drop(socket);
    if failure.is_some() {
        stop.cancel();
    }
    while let Some(result) = connections.join_next().await {
        if result.is_err() {
            tracing::error!(event = "connection_task_panicked", inbound = %tag);
        }
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(test)]
mod accept_tests {
    use super::*;

    fn os_error(code: i32) -> io::Error {
        io::Error::from_raw_os_error(code)
    }

    /// FD 耗尽（EMFILE=24 / ENFILE=23）必须被视为可恢复：重试而不是退出。
    /// 此前一次连接风暴就能让整个进程以 EXIT=1 结束——实测 118 条半开连接
    /// 即触发，而 Xray 在同样条件下继续服务。
    #[test]
    fn fd_exhaustion_is_recoverable() {
        assert!(recoverable_accept_error(&os_error(24)), "EMFILE 应可恢复");
        assert!(recoverable_accept_error(&os_error(23)), "ENFILE 应可恢复");
    }

    #[test]
    fn transient_accept_errors_are_recoverable() {
        for kind in [
            io::ErrorKind::WouldBlock,
            io::ErrorKind::Interrupted,
            io::ErrorKind::ConnectionAborted,
        ] {
            assert!(
                recoverable_accept_error(&io::Error::from(kind)),
                "{kind:?} 应可恢复"
            );
        }
    }

    /// 真正的致命错误仍然要向上报，不能无限重试掩盖问题。
    #[test]
    fn fatal_accept_errors_are_not_swallowed() {
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::InvalidInput,
            io::ErrorKind::AddrNotAvailable,
        ] {
            assert!(
                !recoverable_accept_error(&io::Error::from(kind)),
                "{kind:?} 不应被视为可恢复"
            );
        }
    }
}
