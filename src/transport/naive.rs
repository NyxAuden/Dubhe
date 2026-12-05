//! Naive 入站：TLS 上的 HTTP CONNECT 代理，支持 HTTP/1.1 与 HTTP/2 多路复用。
//!
//! 只负责H1/H2承载与代理认证；H3见 `naive_h3`，拨号/路由/统计共用运行时。
//! H1默认裸流对齐forwardproxy；显式h1_padding对齐sing-box，不根据相同能力头猜测。

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use http::{HeaderValue, Response, StatusCode};
use tokio::io::AsyncRead;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::config::Inbound;
use crate::forward::Context;
use crate::protocol::http as proxy_http;
use crate::transport::xhttp::{H2Reader, H2Writer, Tunnel};

mod h1;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve(
    stream: TcpStream,
    config: Arc<Inbound>,
    tls: Option<crate::tls::ServerTls>,
    ctx: Arc<Context>,
    handshake: crate::admission::HandshakePermits,
    global_streams: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let acceptor = tls.ok_or_else(|| io::Error::other("Naive 入口需要 TLS"))?;
    let accepted = timeout_at(deadline, acceptor.accept_tcp(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Naive TLS握手超时"))??;
    let alpn = accepted.alpn_protocol().map(<[u8]>::to_vec);
    let crate::config::InboundSpec::Naive(naive) = &config.spec else {
        return Err(io::Error::other("入口不是 Naive"));
    };
    let h1_padding = naive.h1_padding;
    match alpn.as_deref() {
        Some(b"h2") => {
            serve_h2(
                accepted,
                config,
                &ctx,
                deadline,
                handshake,
                global_streams,
                stop,
                force,
            )
            .await
        }
        Some(b"http/1.1") | None => {
            // H1 优先读取热重载后的最新用户表，无热表时回退到启动快照。
            let (tag, fallback_users) = match &config.spec {
                crate::config::InboundSpec::Naive(naive) => {
                    (config.tag.as_str(), naive.users.as_slice())
                }
                _ => return Err(io::Error::other("入口不是 Naive")),
            };
            let users_arc = ctx.auth.snapshot().naive(tag).cloned();
            let users = users_arc
                .as_deref()
                .map(Vec::as_slice)
                .unwrap_or(fallback_users);
            if h1_padding {
                return h1::serve(accepted, tag, users, ctx, deadline, handshake).await;
            }
            let timeout = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            crate::runtime::serve_http(
                accepted, tag, users, None, ctx, timeout, handshake, stop, force,
            )
            .await
        }
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Naive ALPN不受支持",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_h2<S: AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(
    io: S,
    config: Arc<Inbound>,
    ctx: &Arc<Context>,
    deadline: Instant,
    handshake: crate::admission::HandshakePermits,
    global_streams: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(ctx.limits.max_grpc_streams_per_connection as u32);
    builder.max_header_list_size(8192);
    let mut connection = timeout_at(deadline, builder.handshake(io))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Naive h2握手超时"))?
        .map_err(io::Error::other)?;
    // 首次认证成功前的绝对期限：H2 握手完成但客户端不发 CONNECT 时，
    // 不能只靠连接空闲超时，否则一条无凭据连接可长期占住握手名额。
    // 任一子流认证成功即视为「已认证」，此后不再占用握手名额。
    // 认证成功即通知 serve 循环归还握手许可；不等隧道结束。
    let (auth_tx, mut auth_rx) = tokio::sync::watch::channel(false);
    let authenticate_by = deadline;
    let mut handshake = Some(handshake);
    let mut streams = JoinSet::new();
    let slots = Arc::new(Semaphore::new(ctx.limits.max_grpc_streams_per_connection));
    let mut draining = false;
    let mut shutdown_deadline = Instant::now();
    loop {
        if draining && streams.is_empty() {
            break;
        }

        tokio::select! {
            biased;
            _ = force.cancelled() => break,
            _ = stop.cancelled(), if !draining => {
                draining = true;
                shutdown_deadline = Instant::now() + Duration::from_millis(ctx.limits.shutdown_timeout_ms);
                connection.graceful_shutdown();
            }
            _ = tokio::time::sleep_until(shutdown_deadline), if draining => break,
            // 仍持有许可说明还没有任何子流认证成功；到点结束整条连接。
            _ = tokio::time::sleep_until(authenticate_by), if handshake.is_some() => break,
            accepted = connection.accept() => {
                let Some(request) = accepted else { break };
                let (request, mut respond) = request.map_err(io::Error::other)?;
                if draining {
                    respond.send_reset(h2::Reason::REFUSED_STREAM); continue;
                }
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    ctx.stats.reject(); respond.send_reset(h2::Reason::REFUSED_STREAM); continue;
                };
                let Ok(global_slot) = global_streams.clone().try_acquire_owned() else {
                    ctx.stats.reject(); respond.send_reset(h2::Reason::REFUSED_STREAM); continue;
                };
                // 每流只共享 Arc 快照：此前这里 `users.to_vec()` 深复制全部
                // 账户（每个 User 两个 String），成本按「账户数 × 并发流数」
                // 增长，且在认证前就复制。
                let (config, ctx) = (config.clone(), ctx.clone());
                let children = ctx.children.clone();
                let auth = auth_tx.clone();
                streams.spawn(children.track_future(async move {
                    let _slot = slot;
                    let _global = global_slot;
                    handle_stream(request, respond, &config, &ctx, &auth).await
                }));
            }
            result = streams.join_next(), if !streams.is_empty() => {
                if result.is_some_and(|result| result.is_err()) {
                    return Err(io::Error::other("Naive 流任务异常"));
                }
            }
            // 任一子流认证成功立刻归还许可，不等待该隧道结束。
            _ = auth_rx.changed(), if handshake.is_some() => {
                handshake.take();
            }
        }
    }
    streams.abort_all();
    while streams.join_next().await.is_some() {}
    Ok(())
}

async fn handle_stream(
    request: ::http::Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
    config: &Inbound,
    ctx: &Arc<Context>,
    auth: &tokio::sync::watch::Sender<bool>,
) -> io::Result<()> {
    let crate::config::InboundSpec::Naive(naive) = &config.spec else {
        return Err(io::Error::other("入口不是 Naive"));
    };
    let tag = config.tag.as_str();
    let users_arc = ctx.auth.snapshot().naive(tag).cloned();
    let users = users_arc
        .as_deref()
        .map(Vec::as_slice)
        .unwrap_or(naive.users.as_slice());
    if request.method() != ::http::Method::CONNECT {
        reject(&mut respond, StatusCode::METHOD_NOT_ALLOWED)?;
        return Ok(());
    }
    let authority = request
        .uri()
        .authority()
        .map(|value| value.as_str().to_owned())
        .or_else(|| Some(request.uri().path().to_owned()))
        .unwrap_or_default();
    let target = match authority_target(&authority) {
        Ok(target) => target,
        Err(_) => {
            reject(&mut respond, StatusCode::BAD_REQUEST)?;
            return Ok(());
        }
    };
    // 客户端以 CONNECT 请求中的 `padding` 头声明能力；服务端仅在声明时
    // 启用 PaddedData，避免改变普通浏览器/未实现该扩展客户端的字节流。
    let padding = request
        .headers()
        .get("padding")
        .is_some_and(|value| !value.is_empty());
    let mut credentials = request.headers().get_all("proxy-authorization").iter();
    let authorization = credentials.next().and_then(|value| value.to_str().ok());
    // 只认证一次：此前对同一份凭据做了两遍（先 `is_err` 再取用户名）。
    let user = match credentials.next() {
        Some(_) => None,
        None => proxy_http::authenticate_header(authorization, users)
            .ok()
            .flatten(),
    };
    if credentials.next().is_some() || (user.is_none() && !users.is_empty()) {
        // 认证失败必须计入 rejected：运维需要区分「无人连接」与
        // 「有人在反复猜密码」。与 Hysteria2/TUIC 的同类修复保持一致。
        ctx.stats.reject();
        let _ = respond.send_response(
            Response::builder()
                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                .header("proxy-authenticate", "Basic realm=\"proxy\"")
                .body(())
                .expect("响应头合法"),
            true,
        );
        // 认证失败不是连接级致命错误：回 407 后让其它流继续。
        return Ok(());
    }
    if user.is_some() {
        // 首次认证成功：立刻归还握手许可，不等隧道结束。
        auth.send_replace(true);
    }
    // 准入在拨号与回 200 之前：到期账户不应触发上游连接。
    if !ctx.stats.admit_user(tag, user.as_deref()) {
        reject(&mut respond, StatusCode::FORBIDDEN)?;
        return Ok(());
    }
    let uot = (target.port == 0)
        .then(|| crate::udp::uot_version(&target))
        .flatten();
    if let Some(version) = uot {
        let mut response = Response::builder().status(StatusCode::OK);
        if padding {
            let value = crate::transport::naive_padding::header_value()?;
            response = response.header(
                "padding",
                HeaderValue::from_bytes(&value).map_err(io::Error::other)?,
            );
        }
        let send = respond
            .send_response(response.body(()).expect("响应头合法"), false)
            .map_err(io::Error::other)?;
        let tunnel = Tunnel::new(H2Reader::new(request.into_body()), H2Writer::new(send));
        let tunnel = crate::transport::naive_padding::PaddedStream::new(tunnel, padding);
        return crate::udp::uot(
            tunnel,
            ctx.clone(),
            tag.to_owned(),
            version,
            user.as_deref(),
        )
        .await;
    }
    ctx.run_for_user(tag, user.as_deref(), async {
        let upstream = match ctx.connect(tag, &target).await {
            Ok(target) => target,
            Err(error) => {
                reject(&mut respond, StatusCode::BAD_GATEWAY)?;
                return Err(error);
            }
        };
        let mut response = Response::builder().status(StatusCode::OK);
        if padding {
            let value = crate::transport::naive_padding::header_value()?;
            response = response.header(
                "padding",
                HeaderValue::from_bytes(&value).map_err(io::Error::other)?,
            );
        }
        let send = respond
            .send_response(response.body(()).expect("响应头合法"), false)
            .map_err(io::Error::other)?;
        let tunnel = Tunnel::new(H2Reader::new(request.into_body()), H2Writer::new(send));
        let tunnel = crate::transport::naive_padding::PaddedStream::new(tunnel, padding);
        // 按账户归因业务字节（此前 Naive H2 连用户名都没传下来）。
        let tunnel = ctx.stats.count_user(tag, user.as_deref(), tunnel);
        // 曾按「多路复用短流应使用小块」在这里改成 8/8，但实测 8/32/64 KiB
        // 三档在 16/32 并发隧道下的每流匿名内存差全在噪声内（109–124 KB），
        // 没有可测收益，已回退。这里的每流成本不是 relay 缓冲决定的。
        crate::forward::relay(tunnel, upstream, ctx.stats.clone()).await
    })
    .await
}

/// 只有正式UoT魔数允许0端口占位；普通HTTP代理目标规则保持不变。
pub(super) fn authority_target(value: &str) -> io::Result<crate::session::Target> {
    if let Ok(authority) = value.parse::<http::uri::Authority>()
        && authority.port_u16() == Some(0)
        && authority.host() == super::naive_client::UOT_HOST
    {
        return Ok(crate::session::Target {
            host: crate::session::Host::Domain(authority.host().to_owned()),
            port: 0,
        });
    }
    proxy_http::authority_target(value)
}

fn reject(respond: &mut SendResponse<Bytes>, status: StatusCode) -> io::Result<()> {
    respond
        .send_response(
            Response::builder()
                .status(status)
                .body(())
                .expect("响应头合法"),
            true,
        )
        .map(|_| ())
        .map_err(io::Error::other)
}
