//! TrustTunnel HTTP/3 入站（QUIC + ALPN `h3`）。

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Response, StatusCode};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::{CancellationToken, PollSender};

use crate::{
    config::{Inbound, InboundSpec},
    forward::{Context, TaskTracker},
    telemetry::Gauge,
    transport::{
        h2_stream::Tunnel,
        trusttunnel::{
            protocol::{
                ConnectRoute, DEFAULT_UDP_IDLE_TIMEOUT_SECS, authenticate_request,
                extract_authority, parse_connect_route,
            },
            udp::serve_udp_mux,
        },
        xhttp::H3Reader,
    },
};

type H3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type H3SendStream = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;

fn io_err(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve(
    socket: UdpSocket,
    tls: Arc<rustls::ServerConfig>,
    config: Arc<Inbound>,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    slots: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    streams: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    if !matches!(&config.spec, InboundSpec::TrustTunnel(_)) {
        return Err(io::Error::other("入口不是 TrustTunnel"));
    }
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).map_err(io_err)?;
    let mut quic = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(
        ctx.limits.max_grpc_streams_per_connection as u32,
    ));
    transport.max_concurrent_uni_streams(3u32.into());
    transport.stream_receive_window((4u32 * 1024 * 1024).into());
    transport.receive_window((16u32 * 1024 * 1024).into());
    transport.send_window(16 * 1024 * 1024);
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_millis(ctx.limits.udp_idle_timeout_ms))
            .map_err(io_err)?,
    ));
    quic.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quic),
        socket.into_std()?,
        Arc::new(quinn::TokioRuntime),
    )?;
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
                let (ctx, shared, config, streams) = (
                    shared.snapshot_or(&ctx),
                    shared.clone(),
                    config.clone(),
                    streams.clone(),
                );
                let (stop, force) = (stop.clone(), force.clone());
                let children = ctx.children.clone();
                connections.spawn(children.track_future(async move {
                    let _slot = slot;
                    let _gauge = ctx.stats.enter(Gauge::Connection);
                    let wait = Duration::from_millis(ctx.limits.handshake_timeout_ms);
                    let Ok(Ok(connection)) = timeout(wait, incoming).await else { return };
                    let peer = connection.remote_address();
                    if let Err(error) = crate::forward::with_connection_peer(
                        peer,
                        serve_connection(
                            connection,
                            &config,
                            ctx,
                            shared,
                            crate::admission::HandshakePermits::new(handshake, None),
                            streams,
                            stop,
                            force,
                        ),
                    )
                    .await
                    {
                        tracing::debug!(?error, "TrustTunnel H3 连接结束");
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
async fn serve_connection(
    connection: quinn::Connection,
    config: &Arc<Inbound>,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    handshake: crate::admission::HandshakePermits,
    slots: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    struct Close(quinn::Connection);
    impl Drop for Close {
        fn drop(&mut self) {
            self.0.close(0u32.into(), b"closed");
        }
    }
    let _close = Close(connection.clone());
    let mut builder = h3::server::builder();
    builder.max_field_section_size(8192);
    let handshake_wait = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let mut h3 = timeout(
        handshake_wait,
        builder.build::<_, Bytes>(h3_quinn::Connection::new(connection)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H3 初始化超时"))?
    .map_err(io_err)?;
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
                        failure = Some(io_err(err));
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
                let (config, ctx) = (config.clone(), shared.snapshot_or(&ctx));
                let writers = writers.clone();
                let (stop, force) = (stop.clone(), force.clone());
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
                    if let Err(error) = handle_stream(
                        request,
                        stream,
                        &config,
                        ctx,
                        writers,
                        stop,
                        force,
                        wait,
                        handshake_slot,
                    )
                    .await
                    {
                        tracing::debug!(?error, "TrustTunnel H3 流结束");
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

async fn reject(stream: &mut H3Stream, status: StatusCode, ctx: &Context) -> io::Result<()> {
    let mut response = Response::builder().status(status);
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        ctx.stats.reject();
        response = response.header("proxy-authenticate", "Basic realm=\"TrustTunnel\"");
    }
    stream
        .send_response(response.body(()).expect("合法响应"))
        .await
        .map_err(io_err)?;
    stream.finish().await.map_err(io_err)
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream(
    request: http::Request<()>,
    mut stream: H3Stream,
    config: &Inbound,
    ctx: Arc<Context>,
    writers: TaskTracker,
    stop: CancellationToken,
    force: CancellationToken,
    wait: Duration,
    handshake_slot: Arc<std::sync::Mutex<Option<crate::admission::HandshakePermits>>>,
) -> io::Result<()> {
    let InboundSpec::TrustTunnel(tt) = &config.spec else {
        return Err(io::Error::other("入口不是 TrustTunnel"));
    };
    if request.method() != Method::CONNECT {
        return reject(&mut stream, StatusCode::METHOD_NOT_ALLOWED, &ctx).await;
    }
    if request.extensions().get::<h3::ext::Protocol>().is_some()
        || request.uri().scheme().is_some()
        || !request.uri().path().is_empty()
    {
        return reject(&mut stream, StatusCode::BAD_REQUEST, &ctx).await;
    }

    let tag = config.tag.as_str();
    let users_arc = ctx
        .auth
        .snapshot()
        .trusttunnel(tag)
        .cloned()
        .unwrap_or_else(|| Arc::new(crate::forward::auth::prepare_basic_users(&tt.users)));

    let Some(user) = authenticate_request(&request, &users_arc) else {
        return reject(&mut stream, StatusCode::PROXY_AUTHENTICATION_REQUIRED, &ctx).await;
    };
    handshake_slot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();

    let Some(authority) = extract_authority(&request) else {
        return reject(&mut stream, StatusCode::BAD_REQUEST, &ctx).await;
    };
    let route = match parse_connect_route(&authority) {
        Ok(route) => route,
        Err(_) => return reject(&mut stream, StatusCode::BAD_REQUEST, &ctx).await,
    };

    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    match route {
        ConnectRoute::Check => reject(&mut stream, StatusCode::OK, &ctx).await,
        ConnectRoute::Icmp => reject(&mut stream, StatusCode::NOT_IMPLEMENTED, &ctx).await,
        ConnectRoute::Udp2 => {
            if !ctx.stats.admit_user(tag, Some(&user)) {
                return reject(&mut stream, StatusCode::FORBIDDEN, &ctx).await;
            }
            let idle = Duration::from_secs(
                tt.udp_idle_timeout_secs
                    .unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT_SECS),
            );
            ctx.run_for_user(tag, Some(&user), async {
                stream
                    .send_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .expect("合法响应"),
                    )
                    .await
                    .map_err(io_err)?;
                // 保留客户端在 200 OK 前发送的乐观 0-RTT 数据帧。
                let (send, recv) = stream.split();
                let (tx, rx) = mpsc::channel(8);
                let writer =
                    writers.spawn(
                        ctx.children
                            .track_future(pump(send, rx, force.clone(), wait)),
                    );
                let _abort = AbortOnDrop(writer.abort_handle());
                let tunnel = Tunnel::new(H3Reader::new(recv), H3Writer::new(tx));
                let tunnel = ctx.stats.count_user(tag, Some(&user), tunnel);
                let result =
                    serve_udp_mux(tunnel, ctx.clone(), tag.to_owned(), idle, stop, force).await;
                let sent = writer.await.map_err(io_err)?;
                result?;
                sent
            })
            .await
        }
        ConnectRoute::Tcp(target) => {
            if !ctx.stats.admit_user(tag, Some(&user)) {
                return reject(&mut stream, StatusCode::FORBIDDEN, &ctx).await;
            }
            ctx.run_for_user(tag, Some(&user), async {
                let upstream = match ctx.connect(tag, &target).await {
                    Ok(upstream) => upstream,
                    Err(error) => {
                        let status = if crate::forward::is_route_rejection(&error) {
                            StatusCode::FORBIDDEN
                        } else {
                            StatusCode::BAD_GATEWAY
                        };
                        return reject(&mut stream, status, &ctx).await;
                    }
                };
                stream
                    .send_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .expect("合法响应"),
                    )
                    .await
                    .map_err(io_err)?;
                // 保留客户端在 200 OK 前发送的乐观 0-RTT 数据帧。
                let (send, recv) = stream.split();
                let (tx, rx) = mpsc::channel(8);
                let writer = writers.spawn(ctx.children.track_future(pump(send, rx, force, wait)));
                let _abort = AbortOnDrop(writer.abort_handle());
                let tunnel = Tunnel::new(H3Reader::new(recv), H3Writer::new(tx));
                let tunnel = ctx.stats.count_user(tag, Some(&user), tunnel);
                let result = crate::forward::relay(tunnel, upstream, ctx.stats.clone()).await;
                let sent = writer.await.map_err(io_err)?;
                result?;
                sent
            })
            .await
        }
    }
}

enum Write {
    Data(Bytes),
    Flush(oneshot::Sender<io::Result<()>>),
    Finish(oneshot::Sender<io::Result<()>>),
}

async fn pump(
    mut stream: H3SendStream,
    mut rx: mpsc::Receiver<Write>,
    force: CancellationToken,
    wait: Duration,
) -> io::Result<()> {
    while let Some(item) = rx.recv().await {
        let finishing = matches!(&item, Write::Finish(_));
        let write = async {
            match item {
                Write::Data(data) => stream.send_data(data).await.map_err(io_err),
                Write::Flush(done) => {
                    let _ = done.send(Ok(()));
                    Ok(())
                }
                Write::Finish(done) => {
                    let result = stream.finish().await.map_err(io_err);
                    let _ = done.send(
                        result
                            .as_ref()
                            .map(|_| ())
                            .map_err(|err| io::Error::new(err.kind(), err.to_string())),
                    );
                    result
                }
            }
        };
        tokio::select! {
            biased;
            _ = force.cancelled() => return Ok(()),
            result = timeout(wait, write) => result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H3 写超时"))??,
        }
        if finishing {
            return Ok(());
        }
    }
    tokio::select! {
        biased;
        _ = force.cancelled() => Ok(()),
        result = timeout(wait, stream.finish()) => result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H3 FIN 超时"))?.map_err(io_err),
    }
}

struct H3Writer {
    tx: PollSender<Write>,
    pending: Option<oneshot::Receiver<io::Result<()>>>,
    finishing: bool,
    closed: bool,
}

impl H3Writer {
    fn new(tx: mpsc::Sender<Write>) -> Self {
        Self {
            tx: PollSender::new(tx),
            pending: None,
            finishing: false,
            closed: false,
        }
    }

    fn barrier(&mut self, cx: &mut TaskContext<'_>, finish: bool) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_none() {
            std::task::ready!(self.tx.poll_reserve(cx)).map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "TrustTunnel H3 写任务结束")
            })?;
            let (tx, rx) = oneshot::channel();
            self.tx
                .send_item(if finish {
                    Write::Finish(tx)
                } else {
                    Write::Flush(tx)
                })
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "TrustTunnel H3 写任务结束")
                })?;
            self.finishing = finish;
            self.pending = Some(rx);
        }
        let pending = self.pending.as_mut().expect("已设置确认");
        let result = std::task::ready!(Pin::new(pending).poll(cx));
        self.pending = None;
        result.map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "TrustTunnel H3 写任务未确认")
        })??;
        if self.finishing {
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for H3Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TrustTunnel H3 已关闭",
            )));
        }
        if self.pending.is_some() {
            std::task::ready!(self.barrier(cx, false))?;
        }
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TrustTunnel H3 已关闭",
            )));
        }
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(self.tx.poll_reserve(cx))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TrustTunnel H3 写任务结束"))?;
        let count = buffer.len().min(16 * 1024);
        self.tx
            .send_item(Write::Data(Bytes::copy_from_slice(&buffer[..count])))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TrustTunnel H3 写任务结束"))?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.barrier(cx, false)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_some() {
            std::task::ready!(self.barrier(cx, false))?;
        }
        self.barrier(cx, true)
    }
}
