//! Naive 与 TrustTunnel 共享的 HTTP/3 服务端端点与连接主循环。

use std::{future::Future, io, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{net::UdpSocket, sync::Semaphore, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use super::h3_io::h3_error;
use crate::{
    admission::HandshakePermits,
    forward::{Context, SharedContext, TaskTracker},
    telemetry::Gauge,
};

pub(crate) type H3RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

pub(crate) struct H3ServerOptions {
    pub(crate) label: &'static str,
    pub(crate) max_field_section_size: u64,
    pub(crate) stream_receive_window: u32,
    pub(crate) receive_window: u32,
    pub(crate) send_window: u64,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_h3_endpoint<F, Fut>(
    socket: UdpSocket,
    tls: Arc<rustls::ServerConfig>,
    ctx: Arc<Context>,
    shared: Arc<SharedContext>,
    slots: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    streams: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
    options: H3ServerOptions,
    handler: Arc<F>,
) -> io::Result<()>
where
    F: Fn(
            http::Request<()>,
            H3RequestStream,
            Arc<Context>,
            TaskTracker,
            CancellationToken,
            CancellationToken,
            Duration,
            Arc<std::sync::Mutex<Option<HandshakePermits>>>,
        ) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(h3_error)?;
    let mut quic = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(
        ctx.limits.max_grpc_streams_per_connection as u32,
    ));
    transport.max_concurrent_uni_streams(3u32.into());
    transport.stream_receive_window(options.stream_receive_window.into());
    transport.receive_window(options.receive_window.into());
    transport.send_window(options.send_window);
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_millis(ctx.limits.udp_idle_timeout_ms))
            .map_err(h3_error)?,
    ));
    quic.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quic),
        socket.into_std()?,
        Arc::new(quinn::TokioRuntime),
    )?;
    let label = options.label;
    let max_field_section_size = options.max_field_section_size;
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = force.cancelled() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    ctx.stats.reject();
                    incoming.refuse();
                    continue;
                };
                let Ok(handshake) = handshakes.clone().try_acquire_owned() else {
                    ctx.stats.reject();
                    incoming.refuse();
                    continue;
                };
                let (ctx, shared, streams) = (
                    shared.snapshot_or(&ctx),
                    shared.clone(),
                    streams.clone(),
                );
                let (stop, force) = (stop.clone(), force.clone());
                let handler = handler.clone();
                let children = ctx.children.clone();
                connections.spawn(children.track_future(async move {
                    let _slot = slot;
                    let _gauge = ctx.stats.enter(Gauge::Connection);
                    let wait = Duration::from_millis(ctx.limits.handshake_timeout_ms);
                    let Ok(Ok(connection)) = timeout(wait, incoming).await else { return };
                    let peer = connection.remote_address();
                    if let Err(error) = crate::forward::with_connection_peer(
                        peer,
                        serve_h3_connection(
                            connection,
                            ctx,
                            shared,
                            HandshakePermits::new(handshake, None),
                            streams,
                            stop,
                            force,
                            label,
                            max_field_section_size,
                            handler,
                        ),
                    )
                    .await
                    {
                        tracing::debug!(?error, "{label} H3 连接结束");
                    }
                }));
            }
        }
    }
    endpoint.close(0u32.into(), b"shutdown");
    if !force.is_cancelled() {
        tokio::select! {
            biased;
            _ = force.cancelled() => {}
            _ = timeout(
                Duration::from_millis(ctx.limits.shutdown_timeout_ms),
                async { while connections.join_next().await.is_some() {} },
            ) => {}
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    let _ = timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_h3_connection<F, Fut>(
    connection: quinn::Connection,
    ctx: Arc<Context>,
    shared: Arc<SharedContext>,
    handshake: HandshakePermits,
    slots: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
    label: &'static str,
    max_field_section_size: u64,
    handler: Arc<F>,
) -> io::Result<()>
where
    F: Fn(
            http::Request<()>,
            H3RequestStream,
            Arc<Context>,
            TaskTracker,
            CancellationToken,
            CancellationToken,
            Duration,
            Arc<std::sync::Mutex<Option<HandshakePermits>>>,
        ) -> Fut
        + Send
        + Sync
        + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    struct Close(quinn::Connection);
    impl Drop for Close {
        fn drop(&mut self) {
            self.0.close(0u32.into(), b"closed");
        }
    }
    let _close = Close(connection.clone());
    let mut builder = h3::server::builder();
    builder.max_field_section_size(max_field_section_size);
    let handshake_wait = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let mut h3 = timeout(
        handshake_wait,
        builder.build::<_, Bytes>(h3_quinn::Connection::new(connection)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{label} H3 初始化超时")))?
    .map_err(h3_error)?;
    // 握手许可延续到首个 CONNECT 认证成功后再释放，防止未认证连接靠 PING 占槽。
    let handshake_slot = Arc::new(std::sync::Mutex::new(Some(handshake)));
    let authenticate_by = tokio::time::Instant::now() + handshake_wait;
    let mut tasks = JoinSet::new();
    let writers = TaskTracker::new();
    let local = Arc::new(Semaphore::new(ctx.limits.max_grpc_streams_per_connection));
    let mut failure = None;
    loop {
        let awaiting_auth = handshake_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _ = force.cancelled() => break,
            _ = tokio::time::sleep_until(authenticate_by), if awaiting_auth => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            request = h3.accept() => {
                let resolver = match request {
                    Ok(Some(resolver)) => resolver,
                    Ok(None) => break,
                    Err(err) => {
                        failure = Some(h3_error(err));
                        break;
                    }
                };
                let Ok(local_slot) = local.clone().try_acquire_owned() else {
                    ctx.stats.reject();
                    _close.0.close(quinn::VarInt::from_u32(0x107), b"request limit");
                    break;
                };
                let slots = slots.clone();
                let handshake_slot = Arc::clone(&handshake_slot);
                let ctx = shared.snapshot_or(&ctx);
                let writers = writers.clone();
                let (stop, force) = (stop.clone(), force.clone());
                let handler = handler.clone();
                let children = ctx.children.clone();
                tasks.spawn(children.track_future(async move {
                    let _local = local_slot;
                    let (request, mut stream) = match timeout(
                        Duration::from_millis(ctx.limits.handshake_timeout_ms),
                        resolver.resolve_request(),
                    )
                    .await
                    {
                        Ok(Ok(value)) => value,
                        _ => {
                            ctx.stats.reject();
                            return;
                        }
                    };
                    let Ok(_slot) = slots.try_acquire_owned() else {
                        ctx.stats.reject();
                        stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                        stream.stop_sending(h3::error::Code::H3_REQUEST_REJECTED);
                        return;
                    };
                    let wait = Duration::from_millis(ctx.limits.dial_timeout_ms);
                    if let Err(error) =
                        handler(request, stream, ctx, writers, stop, force, wait, handshake_slot)
                            .await
                    {
                        tracing::debug!(?error, "{label} H3 流结束");
                    }
                }));
            }
        }
    }
    if force.is_cancelled() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        writers.close();
    } else {
        let shutdown_deadline =
            tokio::time::Instant::now() + Duration::from_millis(ctx.limits.shutdown_timeout_ms);
        if tokio::time::timeout_at(shutdown_deadline, async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        writers.close();
        let _ = tokio::time::timeout_at(shutdown_deadline, writers.wait()).await;
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}
