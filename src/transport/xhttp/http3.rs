use super::*;

// ---------------------------------------------------------------------------
// HTTP/3（QUIC）承载
// ---------------------------------------------------------------------------

pub(super) const H3_MAX_BIDI_STREAMS: u32 = 64;
pub(super) const H3_MAX_UNI_STREAMS: u32 = 8;
pub(super) const H3_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// h3 错误类型只保证 `Display`，统一转成 io 错误。
pub(super) fn h3_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

/// 运行 XHTTP/3 监听：一个 QUIC 端点承载多个连接，每个连接承载多个请求流。
///
/// `socket` 必须是 UDP 套接字；`tls` 来自 `tls::load`，此处只覆盖 ALPN 为 `h3`。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve_quic(
    socket: tokio::net::UdpSocket,
    tls: Arc<rustls::ServerConfig>,
    config: Arc<Inbound>,
    vmess: Option<Arc<vmess::Prepared>>,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    pool: Arc<Pool>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    let server = quic_server_config(tls)?;
    let runtime =
        quinn::default_runtime().ok_or_else(|| io::Error::other("XHTTP/3 需要异步运行时"))?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server),
        socket.into_std()?,
        runtime,
    )
    .map_err(|_| io::Error::other("XHTTP/3 QUIC 端点创建失败"))?;
    let connections = Arc::new(Semaphore::new(ctx.limits.max_connections.max(1)));
    let handshakes = Arc::new(Semaphore::new(ctx.limits.max_handshakes.max(1)));
    let per_ip = crate::admission::PerIpHandshakes::new(ctx.limits.per_ip_handshakes);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = force.cancelled() => break,
            _ = stop.cancelled() => break,
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let Ok(permit) = connections.clone().try_acquire_owned() else { metrics_reject(&ctx); continue };
                let Some(ip_guard) = per_ip.admit(incoming.remote_address().ip()) else { metrics_reject(&ctx); continue };
                let Ok(handshake) = handshakes.clone().try_acquire_owned() else { metrics_reject(&ctx); continue };
                let deadline = Instant::now() + Duration::from_millis(ctx.limits.handshake_timeout_ms);
                let config = config.clone();
                let vmess = vmess.clone();
                let ctx = shared.snapshot_or(&ctx);
                let shared = shared.clone();
                let pool = pool.clone();
                let stop = stop.clone();
                let force = force.clone();
                let tracker = ctx.children.clone();
                tasks.spawn(tracker.track_future(async move {
                    let _permit = permit;
                    let accepted = timeout_at(deadline, async move { incoming.await }).await;
                    let Ok(Ok(connection)) = accepted else { return };
                    // 许可由认证成功释放，不是 QUIC 握手完成。
                    let auth = crate::admission::AuthSlot::new(
                        crate::admission::HandshakePermits::new(handshake, Some(ip_guard)),
                    );
                    let _ = serve_h3_connection(connection, config, vmess, ctx, shared, pool, stop, force, auth, deadline).await;
                }));
            }
            Some(_) = tasks.join_next() => {}
        }
    }
    if !force.is_cancelled() {
        tokio::select! {
            biased;
            _ = force.cancelled() => {}
            _ = timeout(
                Duration::from_millis(ctx.limits.shutdown_timeout_ms),
                async { while tasks.join_next().await.is_some() {} },
            ) => {}
        }
    }
    tasks.abort_all();
    // 连接任务里还有流任务与 gauge；abort 只是请求取消，这里等它们 drop。
    let _ = timeout(Duration::from_secs(2), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    endpoint.close(quinn::VarInt::from_u32(0), b"");
    let _ = timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
    Ok(())
}

/// 构造只协商 `h3` 的 QUIC 服务配置。
pub(super) fn quic_server_config(
    tls: Arc<rustls::ServerConfig>,
) -> io::Result<quinn::ServerConfig> {
    let mut tls = (*tls).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // QUIC 不使用 0-RTT；rustls 要求该值为 0 或 u32::MAX。
    tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "XHTTP/3 TLS 配置不支持 QUIC"))?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(H3_MAX_BIDI_STREAMS));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(H3_MAX_UNI_STREAMS));
    let idle = quinn::IdleTimeout::try_from(H3_IDLE_TIMEOUT)
        .map_err(|_| io::Error::other("XHTTP/3 空闲超时超出范围"))?;
    transport.max_idle_timeout(Some(idle));
    server.transport_config(Arc::new(transport));
    Ok(server)
}

/// 单个 QUIC 连接内的 HTTP/3 请求循环。
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_h3_connection(
    connection: quinn::Connection,
    config: Arc<Inbound>,
    vmess: Option<Arc<vmess::Prepared>>,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    pool: Arc<Pool>,
    stop: CancellationToken,
    force: CancellationToken,
    auth: crate::admission::AuthSlot,
    absolute: Instant,
) -> io::Result<()> {
    struct CloseQuic(quinn::Connection);
    impl Drop for CloseQuic {
        fn drop(&mut self) {
            self.0.close(0u32.into(), b"");
        }
    }
    let _close = CloseQuic(connection.clone());
    let max_header_bytes = match &config.transport {
        Some(crate::config::InboundTransport::Xhttp(x)) => {
            (x.server_max_header_bytes() as u64).max(16 * 1024)
        }
        _ => 16 * 1024,
    };
    let mut h3_builder = h3::server::builder();
    h3_builder.max_field_section_size(max_header_bytes);
    let mut connection = timeout_at(
        absolute,
        h3_builder.build::<_, Bytes>(h3_quinn::Connection::new(connection)),
    )
    .await
    .map_err(|_| auth_timeout())?
    .map_err(h3_error)?;
    let duration = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = force.cancelled() => break,
            _ = stop.cancelled() => break,
            _ = tokio::time::sleep_until(absolute), if auth.pending() => {
                if auth.pending() { return Err(auth_timeout()); }
            }
            Some(_) = streams.join_next() => {}
            accepted = connection.accept() => {
                let Some(resolver) = accepted.map_err(h3_error)? else { break };
                if streams.len() >= H3_MAX_BIDI_STREAMS as usize {
                    metrics_reject(&ctx);
                    continue;
                }
                let deadline = if auth.pending() { absolute } else { Instant::now() + duration };
                let config = config.clone();
                let vmess = vmess.clone();
                let ctx = shared.snapshot_or(&ctx);
                let pool = pool.clone();
                let auth = auth.clone();
                let tracker = ctx.children.clone();
                streams.spawn(tracker.track_future(async move {
                    let result = async {
                        let (request, stream) = timeout_at(deadline, resolver.resolve_request())
                            .await.map_err(|_| auth_timeout())?.map_err(h3_error)?;
                        handle_h3(request, stream, &config, &vmess, &ctx, &pool, deadline, &auth).await
                    }.await;
                    if let Err(error) = result {
                        metrics_reject(&ctx);
                        let _ = error;
                    }
                }));
            }
        }
    }
    let shutdown = Duration::from_millis(ctx.limits.shutdown_timeout_ms);
    let _ = timeout(shutdown, connection.shutdown(0)).await;
    let _ = timeout(shutdown, async {
        while streams.join_next().await.is_some() {}
    })
    .await;
    // 上面的宽限 drain 可能超时；abort 之后仍要等到任务真正 drop，
    // 否则它们持有的 `Gauge::Tcp` 会晚于连接任务结束。
    streams.abort_all();
    let _ = timeout(shutdown, async {
        while streams.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_h3(
    request: http::Request<()>,
    mut stream: RequestStream<BidiStream<Bytes>, Bytes>,
    config: &Inbound,
    vmess: &Option<Arc<vmess::Prepared>>,
    ctx: &Arc<Context>,
    pool: &Arc<Pool>,
    absolute: Instant,
    auth: &crate::admission::AuthSlot,
) -> io::Result<()> {
    let xhttp = xhttp_config(config)?;
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let (session, seq) = extract_meta(xhttp, &path, &query, request.headers())?;
    validate_host(
        xhttp,
        request.headers(),
        request
            .uri()
            .authority()
            .map(|authority| authority.as_str()),
    )?;
    if is_cors_preflight(request.method(), request.headers()) {
        if let Ok(head) = cors_preflight_head(xhttp) {
            let _ = timeout_at(absolute, async {
                stream.send_response(head).await?;
                stream.finish().await
            })
            .await;
        }
        return Ok(());
    }
    padding(xhttp, &query, request.headers())?;
    if !mode_allows(xhttp, request.method(), session.is_some(), seq.is_some()) {
        reject_h3(&mut stream, xhttp, StatusCode::BAD_REQUEST, absolute).await;
        return Ok(());
    }
    if *request.method() == Method::GET {
        let (Some(session_id), None) = (session, seq) else {
            reject_h3(&mut stream, xhttp, StatusCode::BAD_REQUEST, absolute).await;
            return Ok(());
        };
        let lane = match pool.get(&session_id) {
            Some(lane) => lane,
            None => pool.open(session_id.clone())?,
        };
        let Some(rx) = lane.take_reader() else {
            reject_h3(&mut stream, xhttp, StatusCode::CONFLICT, absolute).await;
            return Ok(());
        };
        let _session = lane.claim(pool)?;
        timeout_at(absolute, stream.send_response(response_head(xhttp)?))
            .await
            .map_err(|_| auth_timeout())?
            .map_err(h3_error)?;
        let (send, recv) = stream.split();
        let (tx, out) = mpsc::channel::<Bytes>(8);
        let cancelled = h3_cancelled(send.quic_stream().stopped());
        // recv 只用于保持请求句柄存活到下行结束，不读取客户端请求体。
        let writer = tokio_util::task::AbortOnDropHandle::new(ctx.children.spawn(async move {
            let _recv = recv;
            pump_h3(send, out).await
        }));
        let tunnel = Tunnel::new(ChannelReader::new(rx, &lane), H3Sender::new(tx));
        let relay = dispatch(
            tunnel,
            config,
            vmess,
            ctx,
            absolute,
            Some(&lane),
            Some(auth),
        );
        tokio::select! {
            biased;
            _ = cancelled => return Err(closed()),
            result = relay => result?,
        }
        timeout(
            Duration::from_millis(ctx.limits.handshake_timeout_ms),
            writer,
        )
        .await
        .map_err(|_| auth_timeout())?
        .map_err(io::Error::other)?
    } else if is_uplink_method(request.method(), request.headers()) {
        if session.is_none() {
            timeout_at(absolute, stream.send_response(response_head(xhttp)?))
                .await
                .map_err(|_| auth_timeout())?
                .map_err(h3_error)?;
            let (send, recv) = stream.split();
            let (tx, out) = mpsc::channel::<Bytes>(8);
            let cancelled = h3_cancelled(send.quic_stream().stopped());
            let writer =
                tokio_util::task::AbortOnDropHandle::new(ctx.children.spawn(pump_h3(send, out)));
            let tunnel = Tunnel::new(H3Reader::new(recv), H3Sender::new(tx));
            tokio::select! {
                biased;
                _ = cancelled => return Err(closed()),
                result = dispatch(tunnel, config, vmess, ctx, absolute, None, Some(auth)) => result?,
            }
            return timeout(
                Duration::from_millis(ctx.limits.handshake_timeout_ms),
                writer,
            )
            .await
            .map_err(|_| auth_timeout())?
            .map_err(io::Error::other)?;
        }
        let Some(session_id) = session else {
            reject_h3(&mut stream, xhttp, StatusCode::BAD_REQUEST, absolute).await;
            return Ok(());
        };
        if seq.is_none() {
            let lane = match pool.get(&session_id) {
                Some(lane) => lane,
                None => pool.open(session_id.clone())?,
            };
            if !lane.attach_upload(auth) {
                reject_h3(&mut stream, xhttp, StatusCode::CONFLICT, absolute).await;
                return Ok(());
            }
            if let Some(secs_range) = xhttp.sc_stream_up_server_secs {
                let response = status_head(xhttp, StatusCode::OK)?;
                timeout_at(absolute, stream.send_response(response))
                    .await
                    .map_err(|_| auth_timeout())?
                    .map_err(h3_error)?;
                let (mut send, mut recv) = stream.split();
                let cancelled = h3_cancelled(send.quic_stream().stopped());
                let upload = async {
                    while let Some(mut chunk) = recv.recv_data().await.map_err(h3_error)? {
                        while chunk.has_remaining() {
                            let bytes = chunk.chunk();
                            let take = bytes.len().min(STREAM_CHUNK);
                            lane.push_with_budget(&bytes[..take]).await?;
                            chunk.advance(take);
                        }
                    }
                    Ok(())
                };
                let keepalive = async {
                    loop {
                        let delay = random_stream_up_interval(secs_range)?;
                        tokio::time::sleep(delay).await;
                        let pad = random_padding_bytes(xhttp)?;
                        send.send_data(Bytes::from(pad)).await.map_err(h3_error)?;
                    }
                };
                drive_upload(&lane, absolute, async {
                    tokio::select! {
                        biased;
                        _ = cancelled => Err(closed()),
                        result = keepalive => result,
                        result = upload => result,
                    }
                })
                .await?;
                let deadline =
                    Instant::now() + Duration::from_millis(ctx.limits.handshake_timeout_ms);
                let _ = timeout_at(deadline, send.finish()).await;
            } else {
                let cancelled = h3_cancelled(stream.quic_stream().stopped());
                drive_upload(&lane, absolute, async {
                    let upload = async {
                        while let Some(mut chunk) = stream.recv_data().await.map_err(h3_error)? {
                            while chunk.has_remaining() {
                                let bytes = chunk.chunk();
                                let take = bytes.len().min(STREAM_CHUNK);
                                lane.push_with_budget(&bytes[..take]).await?;
                                chunk.advance(take);
                            }
                        }
                        Ok(())
                    };
                    tokio::select! {
                        biased;
                        _ = cancelled => Err(closed()),
                        result = upload => result,
                    }
                })
                .await?;
                let deadline =
                    Instant::now() + Duration::from_millis(ctx.limits.handshake_timeout_ms);
                timeout_at(deadline, finish_h3(&mut stream, xhttp))
                    .await
                    .map_err(|_| auth_timeout())?;
            }
            return Ok(());
        }
        let Some(seq) = seq else {
            reject_h3(&mut stream, xhttp, StatusCode::BAD_REQUEST, absolute).await;
            return Ok(());
        };
        let cancelled = h3_cancelled(stream.quic_stream().stopped());
        let upload = async {
            let result = async {
                let mut packet = PacketBody::new(&pool.buffer_bytes, xhttp, request.headers())?;
                while let Some(chunk) = stream.recv_data().await.map_err(h3_error)? {
                    packet.append(chunk)?;
                }
                let lane = pool.open(session_id)?;
                lane.push_seq(seq, packet.chunk, packet.limit, Some(auth))
                    .await
            }
            .await;
            match result {
                Ok(()) => finish_h3(&mut stream, xhttp).await,
                Err(error) => {
                    reject_h3(&mut stream, xhttp, packet_error_status(&error)?, absolute).await
                }
            }
            Ok::<(), io::Error>(())
        };
        tokio::select! {
            biased;
            _ = cancelled => return Err(closed()),
            result = timeout_at(absolute, upload) => result.map_err(|_| auth_timeout())??,
        }
        Ok(())
    } else {
        reject_h3(&mut stream, xhttp, StatusCode::METHOD_NOT_ALLOWED, absolute).await;
        Ok(())
    }
}

/// 先写成功响应头，再结束流；用于没有响应体的上行 POST。
pub(super) async fn finish_h3(stream: &mut RequestStream<BidiStream<Bytes>, Bytes>, xhttp: &Xhttp) {
    let Ok(response) = status_head(xhttp, StatusCode::OK) else {
        return;
    };
    let _ = stream.send_response(response).await;
    let _ = stream.finish().await;
}

pub(super) async fn reject_h3(
    stream: &mut RequestStream<BidiStream<Bytes>, Bytes>,
    xhttp: &Xhttp,
    status: StatusCode,
    deadline: Instant,
) {
    let Ok(response) = status_head(xhttp, status) else {
        return;
    };
    let _ = timeout_at(deadline, async {
        stream.send_response(response).await?;
        stream.finish().await
    })
    .await;
}

/// 把下行字节写入 HTTP/3 响应体；通道关闭即结束流。
pub(super) async fn pump_h3(
    mut send: RequestStream<H3SendStream<Bytes>, Bytes>,
    mut rx: mpsc::Receiver<Bytes>,
) -> io::Result<()> {
    while let Some(chunk) = rx.recv().await {
        send.send_data(chunk).await.map_err(h3_error)?;
    }
    send.finish().await.map_err(h3_error)
}

pub(super) async fn h3_cancelled(
    stopped: impl Future<Output = Result<Option<quinn::VarInt>, quinn::StoppedError>>,
) {
    if matches!(stopped.await, Ok(None)) {
        // 正常下行 FIN 不取消仍在进行的上行。
        std::future::pending::<()>().await;
    }
}

/// HTTP/3 请求体读取器（复用 `http_connect::h3_io::H3Reader`）。
pub(crate) use crate::transport::http_connect::h3_io::H3Reader;

/// HTTP/3 下行写入器；实际发送由 `pump_h3` 在独立任务中完成。
pub(super) struct H3Sender {
    pub(super) tx: Option<PollSender<Bytes>>,
}

impl H3Sender {
    pub(super) fn new(tx: mpsc::Sender<Bytes>) -> Self {
        Self {
            tx: Some(PollSender::new(tx)),
        }
    }
}

impl AsyncWrite for H3Sender {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let Some(tx) = this.tx.as_mut() else {
            return Poll::Ready(Err(closed()));
        };
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(tx.poll_reserve(cx)).map_err(|_| closed())?;
        let take = buf.len().min(STREAM_CHUNK);
        tx.send_item(Bytes::copy_from_slice(&buf[..take]))
            .map_err(|_| closed())?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}
