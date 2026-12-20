//! Naive 与 TrustTunnel 共享的 HTTP/2 服务端主循环。

use std::{future::Future, io, sync::Arc, time::Duration};

use bytes::Bytes;
use h2::server::SendResponse;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

use crate::forward::Context;

pub(crate) struct H2ServerOptions {
    pub(crate) label: &'static str,
    pub(crate) max_header_list_size: u32,
    pub(crate) initial_stream_window: Option<u32>,
    pub(crate) initial_conn_window: Option<u32>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_h2<S, F, Fut>(
    io: S,
    ctx: &Arc<Context>,
    deadline: Instant,
    handshake: crate::admission::HandshakePermits,
    global_streams: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
    options: H2ServerOptions,
    handler: F,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(
            http::Request<h2::RecvStream>,
            SendResponse<Bytes>,
            tokio::sync::watch::Sender<bool>,
            CancellationToken,
            CancellationToken,
        ) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(ctx.limits.max_grpc_streams_per_connection as u32);
    builder.max_header_list_size(options.max_header_list_size);
    if let Some(window) = options.initial_stream_window {
        builder.initial_window_size(window);
    }
    if let Some(window) = options.initial_conn_window {
        builder.initial_connection_window_size(window);
    }
    let label = options.label;
    let mut connection = timeout_at(deadline, builder.handshake(io))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{label} h2 握手超时")))?
        .map_err(io::Error::other)?;

    // 首次认证成功前的绝对期限：任一子流认证成功即通知循环归还握手许可，不等隧道结束。
    let (auth_tx, mut auth_rx) = tokio::sync::watch::channel(false);
    let authenticate_by = deadline;
    let mut handshake = Some(handshake);
    let mut streams = JoinSet::new();
    let slots = Arc::new(Semaphore::new(ctx.limits.max_grpc_streams_per_connection));
    let mut draining = false;
    let mut accept_closed = false;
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
            // 优先于 authenticate_by：若认证刚好在超时瞬间完成，不应误踢合法连接。
            _ = auth_rx.changed(), if handshake.is_some() => {
                handshake.take();
            }
            _ = tokio::time::sleep_until(authenticate_by), if handshake.is_some() => break,
            accepted = connection.accept(), if !accept_closed => {
                let Some(request) = accepted else {
                    accept_closed = true;
                    if !draining {
                        draining = true;
                        shutdown_deadline = Instant::now() + Duration::from_millis(ctx.limits.shutdown_timeout_ms);
                    }
                    continue;
                };
                let (request, mut respond) = request.map_err(io::Error::other)?;
                if draining {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                }
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    ctx.stats.reject();
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                };
                let Ok(global_slot) = global_streams.clone().try_acquire_owned() else {
                    ctx.stats.reject();
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                };
                let children = ctx.children.clone();
                let auth = auth_tx.clone();
                let fut = handler(request, respond, auth, stop.clone(), force.clone());
                streams.spawn(children.track_future(async move {
                    let _slot = slot;
                    let _global = global_slot;
                    fut.await
                }));
            }
            Some(result) = streams.join_next(), if !streams.is_empty() => {
                if let Err(error) = result {
                    tracing::warn!(?error, "{label} H2 流任务异常");
                }
            }
        }
    }
    streams.abort_all();
    while streams.join_next().await.is_some() {}
    Ok(())
}
