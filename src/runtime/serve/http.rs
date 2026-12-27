//! HTTP/1.1 与 HTTP/2 代理入站业务分派。

use super::super::http;
use super::*;

#[allow(clippy::too_many_arguments)]
pub(in crate::runtime) async fn serve_http_tcp(
    stream: TcpStream,
    tag: &str,
    users: &[crate::config::User],
    tls: Option<tls::ServerTls>,
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: crate::admission::HandshakePermits,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    match tls {
        Some(tls) => {
            let accepted = timeout(deadline, tls.accept_tcp(stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTPS 握手超时"))??;
            let alpn = accepted.alpn_protocol().map(<[u8]>::to_vec);
            if alpn.as_deref() == Some(b"h2") {
                return serve_http_h2(
                    accepted,
                    HttpH2Params {
                        tag,
                        users,
                        ctx,
                        deadline,
                        handshake,
                        stop,
                        force,
                    },
                )
                .await;
            }
            serve_http_h1(accepted, tag, users, ctx, deadline, handshake).await
        }
        None => serve_http_h1(stream, tag, users, ctx, deadline, handshake).await,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_http<S>(
    stream: S,
    tag: &str,
    users: &[crate::config::User],
    tls: Option<tls::ServerTls>,
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: crate::admission::HandshakePermits,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    match tls {
        Some(tls) => {
            let accepted = timeout(deadline, tls.accept(stream))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTPS 握手超时"))??;
            let alpn = accepted.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
            if alpn.as_deref() == Some(b"h2") {
                return serve_http_h2(
                    accepted,
                    HttpH2Params {
                        tag,
                        users,
                        ctx,
                        deadline,
                        handshake,
                        stop,
                        force,
                    },
                )
                .await;
            }
            serve_http_h1(accepted, tag, users, ctx, deadline, handshake).await
        }
        None => serve_http_h1(stream, tag, users, ctx, deadline, handshake).await,
    }
}

pub(in crate::runtime) async fn serve_http_h1<S>(
    stream: S,
    tag: &str,
    users: &[crate::config::User],
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_http_h1_boxed(Box::new(stream), tag, users, ctx, deadline, handshake).await
}

async fn serve_http_h1_boxed(
    mut stream: Box<dyn tls::Io>,
    tag: &str,
    users: &[crate::config::User],
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()> {
    let accepted = timeout(deadline, http::handshake(&mut stream, users))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP 代理握手超时"))??;
    drop(handshake);
    let user = accepted.request.user.clone();
    let mut stream = ctx.stats.admit_counter(tag, user.as_deref(), stream)?;
    ctx.run_for_user(tag, user.as_deref(), async {
        let target = match ctx.connect(tag, &accepted.request.target).await {
            Ok(target) => target,
            Err(error) => {
                let _ = timeout(deadline, http::status_reply(&mut stream, 502)).await;
                return Err(error);
            }
        };
        match accepted.rewritten {
            Some(head) => {
                let mut target = target;
                tokio::io::AsyncWriteExt::write_all(&mut target, &head).await?;
                if !accepted.early.is_empty() {
                    tokio::io::AsyncWriteExt::write_all(&mut target, &accepted.early).await?;
                }
                forward::relay(stream, target, ctx.stats.clone()).await
            }
            None => {
                timeout(deadline, http::status_reply(&mut stream, 200))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP 代理应答超时"))??;
                let app = dubhe_core::stream::PrefixReader::new(accepted.early, stream);
                forward::relay(app, target, ctx.stats.clone()).await
            }
        }
    })
    .await
}

struct HttpH2Params<'a> {
    tag: &'a str,
    users: &'a [crate::config::User],
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: crate::admission::HandshakePermits,
    stop: CancellationToken,
    force: CancellationToken,
}

async fn serve_http_h2<S>(io: S, params: HttpH2Params<'_>) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    serve_http_h2_boxed(Box::new(io), params).await
}

async fn serve_http_h2_boxed(io: Box<dyn tls::Io>, params: HttpH2Params<'_>) -> io::Result<()> {
    let HttpH2Params {
        tag,
        users,
        ctx,
        deadline,
        handshake,
        stop,
        force,
    } = params;
    use ::http::{Method, Response, StatusCode};
    let max_streams = ctx.limits.max_grpc_streams_per_connection.clamp(1, 256);
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(max_streams as u32)
        .initial_window_size(2 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024);
    let mut connection = timeout(deadline, builder.handshake(io))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP/2 代理握手超时"))?
        .map_err(io::Error::other)?;
    // 首次认证成功前的绝对期限：H2 握手完成后客户端可以一直不发 CONNECT，
    // 若此时释放握手许可，一条无需凭据的连接就能长期占住连接槽。
    let mut handshake = Some(handshake);
    // 首次认证的绝对期限：H2 握手完成但客户端一直不发 CONNECT 时，许可会被
    // 无限期扣住。到点直接结束连接，等价于 H1 的握手期限。
    let authenticate_by = tokio::time::Instant::now() + deadline;
    let mut streams = tokio::task::JoinSet::new();
    let stream_slots = Arc::new(tokio::sync::Semaphore::new(max_streams));
    let mut draining = false;
    let mut drain_deadline = tokio::time::Instant::now();
    loop {
        if force.is_cancelled() || (draining && streams.is_empty()) {
            break;
        }
        tokio::select! {
            biased;
            _ = force.cancelled() => break,
            _ = stop.cancelled(), if !draining => {
                draining = true;
                drain_deadline = tokio::time::Instant::now() + Duration::from_millis(ctx.limits.shutdown_timeout_ms);
                connection.graceful_shutdown();
                if streams.is_empty() {
                    break;
                }
            }
            _ = tokio::time::sleep_until(drain_deadline), if draining => break,
            // 只有仍持有许可（尚未认证成功）时才可能超时。
            _ = tokio::time::sleep_until(authenticate_by), if handshake.is_some() => break,
            accepted = connection.accept() => {
                let Some(accepted) = accepted else { break };
                let (request, mut respond) = accepted.map_err(io::Error::other)?;
                if draining {
                    let _ = respond.send_response(
                        Response::builder().status(StatusCode::SERVICE_UNAVAILABLE).body(()).unwrap(),
                        true,
                    );
                    continue;
                }
                if request.method() != Method::CONNECT {
                    let _ = respond.send_response(
                        Response::builder().status(StatusCode::METHOD_NOT_ALLOWED).body(()).unwrap(),
                        true,
                    );
                    continue;
                }
                let auth = request
                    .headers()
                    .get("proxy-authorization")
                    .and_then(|value| value.to_str().ok());
                let users_arc = ctx.auth.snapshot().basic_users(tag).cloned();
                let current_users = users_arc.as_deref().map(Vec::as_slice).unwrap_or(users);
                let user = match http::authenticate_header(auth, current_users) {
                    Ok(user) => {
                        // 首次认证成功后才归还握手名额：此后按已认证连接处理。
                        handshake.take();
                        user
                    }
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        // 与 H1 的 accept.rs 兜底保持一致：认证失败计入 rejected，并返回 Proxy-Authenticate。
                        ctx.stats.reject();
                        let _ = respond.send_response(
                            Response::builder()
                                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                .header("proxy-authenticate", "Basic realm=\"proxy\"")
                                .body(())
                                .unwrap(),
                            true,
                        );
                        continue;
                    }
                    Err(_) => {
                        let _ = respond.send_response(
                            Response::builder().status(StatusCode::BAD_REQUEST).body(()).unwrap(),
                            true,
                        );
                        continue;
                    }
                };
                let authority = request
                    .uri()
                    .authority()
                    .map(|authority| authority.as_str().to_owned())
                    .or_else(|| {
                        request.headers().get("host").and_then(|value| value.to_str().ok()).map(str::to_owned)
                    });
                let target = match authority.as_deref().map(http::authority_target) {
                    Some(Ok(target)) => target,
                    _ => {
                        let _ = respond.send_response(
                            Response::builder().status(StatusCode::BAD_REQUEST).body(()).unwrap(),
                            true,
                        );
                        continue;
                    }
                };
                // 准入必须在**任何**最终响应之前：H2 已经发出的 200 无法被
                // 后续 403 替代，客户端只会看到成功。
                if !ctx.stats.admit_user(tag, user.as_deref()) {
                    let _ = respond.send_response(
                        Response::builder().status(StatusCode::FORBIDDEN).body(()).unwrap(),
                        true,
                    );
                    continue;
                }
                let Ok(stream_slot) = stream_slots.clone().try_acquire_owned() else {
                    ctx.stats.reject();
                    let _ = respond.send_response(
                        Response::builder().status(StatusCode::SERVICE_UNAVAILABLE).body(()).unwrap(),
                        true,
                    );
                    continue;
                };
                let tag = tag.to_owned();
                let ctx = ctx.clone();
                let tracker = ctx.children.clone();
                streams.spawn(tracker.track_future(async move {
                    let _stream_slot = stream_slot;
                    let _ = ctx
                        .run_for_user(&tag, user.as_deref(), async {
                            // 先拨号上游再返回 200 OK，避免路由拒绝或不可达目标误返 200。
                            let upstream = match ctx.connect(&tag, &target).await {
                                Ok(upstream) => upstream,
                                Err(_) => {
                                    let _ = respond.send_response(
                                        Response::builder()
                                            .status(StatusCode::BAD_GATEWAY)
                                            .body(())
                                            .unwrap(),
                                        true,
                                    );
                                    return Ok(());
                                }
                            };
                            let send = match respond.send_response(
                                Response::builder().status(StatusCode::OK).body(()).unwrap(),
                                false,
                            ) {
                                Ok(send) => send,
                                Err(_) => return Ok(()),
                            };
                            let tunnel = crate::transport::h2_stream::Tunnel::new(
                                crate::transport::h2_stream::H2Reader::new(request.into_body()),
                                crate::transport::h2_stream::H2Writer::new(send),
                            );
                            let tunnel = ctx.stats.count_user(&tag, user.as_deref(), tunnel);
                            let _ = forward::relay(tunnel, upstream, ctx.stats.clone()).await;
                            Ok(())
                        })
                        .await;
                }));
            }
            Some(_) = streams.join_next() => {}
        }
    }
    // abort 只是请求取消：任务要等运行时下一次调度才被 drop。流任务持有
    // `Gauge::Tcp`，这里不 drain 就会让停机快照看到已断开的「幽灵连接」。
    streams.abort_all();
    while streams.join_next().await.is_some() {}
    Ok(())
}
