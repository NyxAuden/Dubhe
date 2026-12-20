//! TrustTunnel 出站客户端（HTTP/2 over TLS 与 HTTP/3 over QUIC，含多路复用连接池）。

use std::{
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode};
use tokio::{sync::mpsc, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{
    forward::{Context, TaskTracker, Upstream},
    route::ProxyOutbound,
    session::Target,
    transport::{
        h2_progress::{FlushIo, H2Data, H2Progress, flush as h2_flush, send as h2_send},
        h2_stream::H2Reader,
        http_connect::{
            client_core::{
                ClientReader, ClientStream, ClientWriter, H3ClientReader, Lifetime, MAX_BLOCK,
                MAX_HEAD, Shared, WRITE_QUEUE, Write, check_head_size, closed as core_closed,
                connect_h3_peer, format_authority, h2_pump, h3_pump, io_err, spawn_io,
                spawn_stream_io,
            },
            h3_connect,
        },
        trusttunnel::protocol::{HEALTH_CHECK_MAGIC_HOST, UDP_MAGIC_HOST, build_basic_auth},
    },
};

const LABEL: &str = "TrustTunnel";
const DROP_REASON: &[u8] = b"trusttunnel session dropped";
const SINGLE_STREAM_WINDOW: u32 = 256 * 1024;
const SINGLE_CONN_WINDOW: u32 = 1024 * 1024;
const POOL_STREAM_WINDOW: u32 = 256 * 1024;
const POOL_CONN_WINDOW: u32 = 4 * 1024 * 1024;
const MAX_POOLED_CONNS: usize = 8;
const MAX_STREAMS_PER_CONN: usize = 64;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn closed() -> io::Error {
    core_closed(LABEL)
}

fn driver_of(proxy: &ProxyOutbound) -> io::Result<&crate::outbound::drivers::TrustTunnelDriver> {
    proxy
        .driver::<crate::outbound::drivers::TrustTunnelDriver>()
        .ok_or_else(|| invalid("TrustTunnel 出站未初始化"))
}

fn build_request(
    proxy: &ProxyOutbound,
    authority: &str,
    user_agent: &str,
) -> io::Result<Request<()>> {
    let driver = driver_of(proxy)?;
    let (username, password) = &driver.credentials;
    let mut authorization = HeaderValue::from_str(&build_basic_auth(username, password))
        .map_err(|_| invalid("TrustTunnel Basic 凭据无效"))?;
    authorization.set_sensitive(true);
    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(authority)
        .header(http::header::USER_AGENT, user_agent)
        .header(http::header::PROXY_AUTHORIZATION, authorization)
        .body(())
        .map_err(io_err)?;
    check_head_size(&request, authority, 128, LABEL)?;
    Ok(request)
}

fn check_status(status: StatusCode) -> io::Result<()> {
    match status {
        StatusCode::OK => Ok(()),
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TrustTunnel 代理认证失败 (407)",
        )),
        other => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("TrustTunnel 上游返回 HTTP {other}"),
        )),
    }
}

/// 区分连接级可重试错误、单流可换连接重试错误与服务端已响应的 HTTP 状态错误。
enum OpenError {
    Status(io::Error),
    StreamRejected(io::Error),
    Transport(io::Error),
}

impl From<OpenError> for io::Error {
    fn from(value: OpenError) -> Self {
        match value {
            OpenError::Status(err) | OpenError::StreamRejected(err) | OpenError::Transport(err) => {
                err
            }
        }
    }
}

fn classify_h2_error(err: h2::Error) -> OpenError {
    if err.is_reset() && !err.is_go_away() {
        OpenError::StreamRejected(io_err(err))
    } else {
        OpenError::Transport(io_err(err))
    }
}

struct StreamLease(Arc<AtomicUsize>);

impl StreamLease {
    fn acquire(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter.clone())
    }
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct PooledH2 {
    sender: h2::client::SendRequest<H2Data>,
    progress: Arc<H2Progress>,
    /// `H2Progress::waker` 是单槽 `AtomicWaker`，池化多流共享同一 `FlushIo` 时
    /// 必须串行化 `h2_flush` 等待，防止并发流互相覆盖 waker 导致唤醒丢失。
    flush_lock: Arc<tokio::sync::Mutex<()>>,
    active_streams: Arc<AtomicUsize>,
    conn_cancel: CancellationToken,
    healthy: Arc<AtomicBool>,
    local: Option<SocketAddr>,
}

impl PooledH2 {
    fn is_usable(&self) -> bool {
        self.healthy.load(Ordering::Acquire) && !self.conn_cancel.is_cancelled()
    }

    fn invalidate(&self) {
        self.healthy.store(false, Ordering::Release);
        self.conn_cancel.cancel();
    }
}

struct PooledH3 {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    sender: h3::client::SendRequest<h3_connect::Opener, Bytes>,
    send_lock: Arc<tokio::sync::Mutex<()>>,
    header_slot: h3_connect::HeaderSlot,
    active_streams: Arc<AtomicUsize>,
    conn_cancel: CancellationToken,
    healthy: Arc<AtomicBool>,
    local: Option<SocketAddr>,
}

impl PooledH3 {
    fn is_usable(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
            && !self.conn_cancel.is_cancelled()
            && self.connection.close_reason().is_none()
    }

    fn invalidate(&self) {
        self.healthy.store(false, Ordering::Release);
        self.conn_cancel.cancel();
        self.connection.close(0u32.into(), DROP_REASON);
        self.endpoint.close(0u32.into(), DROP_REASON);
    }
}

#[derive(Default)]
struct PoolState {
    h2: Vec<Arc<PooledH2>>,
    h3: Vec<Arc<PooledH3>>,
}

/// TrustTunnel H2/H3 多路复用连接池。
pub(crate) struct TrustTunnelPool {
    h2_dial_lock: tokio::sync::Mutex<()>,
    h3_dial_lock: tokio::sync::Mutex<()>,
    state: Mutex<PoolState>,
    closed: AtomicBool,
}

impl Default for TrustTunnelPool {
    fn default() -> Self {
        Self {
            h2_dial_lock: tokio::sync::Mutex::new(()),
            h3_dial_lock: tokio::sync::Mutex::new(()),
            state: Mutex::new(PoolState::default()),
            closed: AtomicBool::new(false),
        }
    }
}

impl TrustTunnelPool {
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let (h2_list, h3_list) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (std::mem::take(&mut state.h2), std::mem::take(&mut state.h3))
        };
        for entry in h2_list {
            entry.invalidate();
        }
        for entry in h3_list {
            entry.invalidate();
        }
    }

    fn try_lease_h2(&self) -> Option<(Arc<PooledH2>, StreamLease)> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.h2.retain(|entry| entry.is_usable());
        let entry = state
            .h2
            .iter()
            .filter(|e| e.active_streams.load(Ordering::Acquire) < MAX_STREAMS_PER_CONN)
            .min_by_key(|e| e.active_streams.load(Ordering::Acquire))?
            .clone();
        let lease = StreamLease::acquire(&entry.active_streams);
        Some((entry, lease))
    }

    fn evict_h2(&self, target: &Arc<PooledH2>) {
        target.invalidate();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.h2.retain(|entry| !Arc::ptr_eq(entry, target));
    }

    fn h2_count(&self) -> usize {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.h2.retain(|entry| entry.is_usable());
        state.h2.len()
    }

    fn try_lease_h3(&self) -> Option<(Arc<PooledH3>, StreamLease)> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.h3.retain(|entry| entry.is_usable());
        let entry = state
            .h3
            .iter()
            .filter(|e| e.active_streams.load(Ordering::Acquire) < MAX_STREAMS_PER_CONN)
            .min_by_key(|e| e.active_streams.load(Ordering::Acquire))?
            .clone();
        let lease = StreamLease::acquire(&entry.active_streams);
        Some((entry, lease))
    }

    fn evict_h3(&self, target: &Arc<PooledH3>) {
        target.invalidate();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.h3.retain(|entry| !Arc::ptr_eq(entry, target));
    }

    fn h3_count(&self) -> usize {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.h3.retain(|entry| entry.is_usable());
        state.h3.len()
    }
}

impl Drop for TrustTunnelPool {
    fn drop(&mut self) {
        self.close();
    }
}

#[allow(dead_code)]
enum Keepalive {
    SingleH2(h2::client::SendRequest<H2Data>),
    PooledH2 {
        sender: h2::client::SendRequest<H2Data>,
        _lease: StreamLease,
    },
    PooledH3 {
        sender: h3::client::SendRequest<h3_connect::Opener, Bytes>,
        _lease: StreamLease,
    },
}

pub(crate) fn connect<'a>(
    ctx: &'a Context,
    proxy: &'a ProxyOutbound,
    target: &'a Target,
) -> Pin<Box<dyn Future<Output = io::Result<Upstream>> + Send + 'a>> {
    Box::pin(async move {
        let authority = format_authority(target, None, LABEL)?;
        connect_authority(ctx, proxy, &authority, "dubhe/0.1").await
    })
}

pub(crate) async fn open_udp(ctx: &Context, proxy: &ProxyOutbound) -> io::Result<Upstream> {
    connect_authority(ctx, proxy, UDP_MAGIC_HOST, "dubhe _udp2").await
}

/// 发送 `CONNECT _check` 探测 TrustTunnel 上游连通性与认证状态。
#[allow(dead_code)]
pub(crate) async fn health_check(ctx: &Context, proxy: &ProxyOutbound) -> io::Result<()> {
    let stream = connect_authority(ctx, proxy, HEALTH_CHECK_MAGIC_HOST, "dubhe/0.1").await?;
    drop(stream);
    Ok(())
}

async fn connect_authority(
    ctx: &Context,
    proxy: &ProxyOutbound,
    authority: &str,
    user_agent: &str,
) -> io::Result<Upstream> {
    let driver = driver_of(proxy)?;
    if driver.quic {
        connect_h3_pooled(ctx, proxy, &driver.pool, authority, user_agent).await
    } else if proxy.via.is_some() {
        let wire = ctx.dial_proxy_transport(proxy, false).await?;
        connect_h2_single(
            wire,
            proxy,
            authority,
            user_agent,
            ctx.children.clone(),
            ctx.outbound_stop.clone(),
            Duration::from_millis(ctx.limits.dial_timeout_ms),
        )
        .await
    } else {
        connect_h2_pooled(ctx, proxy, &driver.pool, authority, user_agent).await
    }
}

pub(crate) fn connect_via_hop<'a>(
    wire: Upstream,
    proxy: &'a ProxyOutbound,
    target: &'a Target,
    tracker: TaskTracker,
    stop: CancellationToken,
    wait: Duration,
) -> Pin<Box<dyn Future<Output = io::Result<Upstream>> + Send + 'a>> {
    Box::pin(async move {
        let driver = driver_of(proxy)?;
        if driver.quic {
            return Err(invalid("TrustTunnel QUIC/H3 不能使用 TCP via 承载"));
        }
        let authority = format_authority(target, None, LABEL)?;
        connect_h2_single(wire, proxy, &authority, "dubhe/0.1", tracker, stop, wait).await
    })
}

async fn connect_h2_single(
    wire: Upstream,
    proxy: &ProxyOutbound,
    authority: &str,
    user_agent: &str,
    tracker: TaskTracker,
    stop: CancellationToken,
    wait: Duration,
) -> io::Result<Upstream> {
    let request = build_request(proxy, authority, user_agent)?;
    let local = wire.local_addr().ok();
    let shared = Shared::new();
    let lifetime = Lifetime::new(&shared, DROP_REASON);
    let progress = Arc::new(H2Progress::default());
    let io = FlushIo {
        inner: wire,
        progress: progress.clone(),
    };
    let (mut sender, driver) = timeout(
        wait,
        h2::client::Builder::new()
            .initial_window_size(SINGLE_STREAM_WINDOW)
            .initial_connection_window_size(SINGLE_CONN_WINDOW)
            .max_header_list_size(MAX_HEAD as u32)
            .max_frame_size(MAX_BLOCK as u32)
            .max_concurrent_streams(1)
            .handshake::<_, H2Data>(io),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H2 握手超时"))?
    .map_err(io_err)?;
    let driver_progress = progress.clone();
    spawn_io(&tracker, &shared, stop.clone(), LABEL, async move {
        tokio::pin!(driver);
        poll_fn(|cx| {
            driver_progress.driver_waker.register(cx.waker());
            driver.as_mut().poll(cx)
        })
        .await
        .map_err(io_err)
    });
    timeout(wait, poll_fn(|cx| sender.poll_ready(cx)))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H2 就绪超时"))?
        .map_err(io_err)?;
    let (response, send) = sender.send_request(request, false).map_err(io_err)?;
    let response = timeout(wait, response)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H2 响应超时"))?
        .map_err(io_err)?;
    let (parts, body) = response.into_parts();
    check_status(parts.status)?;
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    spawn_io(
        &tracker,
        &shared,
        stop,
        LABEL,
        h2_pump(send, rx, progress, wait, LABEL),
    );
    let stream = ClientStream {
        reader: ClientReader::H2(H2Reader::new(body)),
        writer: ClientWriter::with_label(tx, shared.clone(), LABEL),
        shared,
        read_eof: false,
        _keepalive: Keepalive::SingleH2(sender),
        _lifetime: Some(lifetime),
    };
    Ok(Upstream::new_send(stream, local))
}

async fn dial_pooled_h2(
    ctx: &Context,
    proxy: &ProxyOutbound,
    pool: &TrustTunnelPool,
    wait: Duration,
) -> io::Result<(Arc<PooledH2>, StreamLease)> {
    let _guard = pool.h2_dial_lock.lock().await;
    if pool.closed.load(Ordering::Acquire) {
        return Err(closed());
    }
    if let Some(leased) = pool.try_lease_h2() {
        return Ok(leased);
    }
    if pool.h2_count() >= MAX_POOLED_CONNS {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "TrustTunnel H2 连接池已满",
        ));
    }
    let wire = ctx.dial_proxy_transport(proxy, false).await?;
    let local = wire.local_addr().ok();
    let progress = Arc::new(H2Progress::default());
    let io = FlushIo {
        inner: wire,
        progress: progress.clone(),
    };
    let (sender, driver) = timeout(
        wait,
        h2::client::Builder::new()
            .initial_window_size(POOL_STREAM_WINDOW)
            .initial_connection_window_size(POOL_CONN_WINDOW)
            .max_header_list_size(MAX_HEAD as u32)
            .max_frame_size(MAX_BLOCK as u32)
            .max_concurrent_streams(MAX_STREAMS_PER_CONN as u32)
            .handshake::<_, H2Data>(io),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H2 握手超时"))?
    .map_err(io_err)?;
    let conn_cancel = CancellationToken::new();
    let healthy = Arc::new(AtomicBool::new(true));
    let entry = Arc::new(PooledH2 {
        sender,
        progress: progress.clone(),
        flush_lock: Arc::new(tokio::sync::Mutex::new(())),
        active_streams: Arc::new(AtomicUsize::new(0)),
        conn_cancel: conn_cancel.clone(),
        healthy: healthy.clone(),
        local,
    });
    let lease = StreamLease::acquire(&entry.active_streams);
    let stop = ctx.outbound_stop.clone();
    let driver_progress = progress;
    ctx.children.spawn(async move {
        tokio::pin!(driver);
        tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => {},
            _ = stop.cancelled() => {},
            _ = poll_fn(|cx| {
                driver_progress.driver_waker.register(cx.waker());
                driver.as_mut().poll(cx)
            }) => {},
        }
        healthy.store(false, Ordering::Release);
        conn_cancel.cancel();
    });
    pool.state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .h2
        .push(entry.clone());
    Ok((entry, lease))
}

async fn h2_pump_pooled(
    mut send: h2::SendStream<H2Data>,
    mut rx: mpsc::Receiver<Write>,
    progress: Arc<H2Progress>,
    flush_lock: Arc<tokio::sync::Mutex<()>>,
    wait: Duration,
) -> io::Result<()> {
    while let Some(item) = rx.recv().await {
        let finishing = matches!(&item, Write::Finish(_));
        timeout(wait, async {
            let _flush_guard = flush_lock.lock().await;
            match item {
                Write::Data(bytes) => h2_send(&mut send, bytes, &progress).await,
                Write::Flush(ack) => {
                    h2_flush(&progress).await?;
                    let _ = ack.send(());
                    Ok(())
                }
                Write::Finish(ack) => {
                    send.send_data(H2Data::new(Bytes::new(), &progress), true)
                        .map_err(io_err)?;
                    h2_flush(&progress).await?;
                    let _ = ack.send(());
                    Ok(())
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H2 写超时"))??;
        if finishing {
            return Ok(());
        }
    }
    Ok(())
}

async fn open_h2_stream(
    ctx: &Context,
    entry: &Arc<PooledH2>,
    lease: StreamLease,
    request: Request<()>,
    wait: Duration,
) -> Result<Upstream, OpenError> {
    let mut sender = entry.sender.clone();
    timeout(wait, poll_fn(|cx| sender.poll_ready(cx)))
        .await
        .map_err(|_| {
            OpenError::Transport(io::Error::new(
                io::ErrorKind::TimedOut,
                "TrustTunnel H2 就绪超时",
            ))
        })?
        .map_err(classify_h2_error)?;
    let (response, send) = sender
        .send_request(request, false)
        .map_err(classify_h2_error)?;
    let response = timeout(wait, response)
        .await
        .map_err(|_| {
            OpenError::Transport(io::Error::new(
                io::ErrorKind::TimedOut,
                "TrustTunnel H2 响应超时",
            ))
        })?
        .map_err(classify_h2_error)?;
    let (parts, body) = response.into_parts();
    check_status(parts.status).map_err(OpenError::Status)?;
    let stream_shared = Shared::new();
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    spawn_stream_io(
        &ctx.children,
        &stream_shared,
        entry.conn_cancel.clone(),
        ctx.outbound_stop.clone(),
        LABEL,
        h2_pump_pooled(
            send,
            rx,
            entry.progress.clone(),
            entry.flush_lock.clone(),
            wait,
        ),
    );
    let stream = ClientStream {
        reader: ClientReader::H2(H2Reader::new(body)),
        writer: ClientWriter::with_label(tx, stream_shared.clone(), LABEL),
        shared: stream_shared,
        read_eof: false,
        _keepalive: Keepalive::PooledH2 {
            sender,
            _lease: lease,
        },
        _lifetime: None,
    };
    Ok(Upstream::new_send(stream, entry.local))
}

async fn connect_h2_pooled(
    ctx: &Context,
    proxy: &ProxyOutbound,
    pool: &TrustTunnelPool,
    authority: &str,
    user_agent: &str,
) -> io::Result<Upstream> {
    let wait = Duration::from_millis(ctx.limits.dial_timeout_ms);
    for attempt in 0..2 {
        let request = build_request(proxy, authority, user_agent)?;
        let (entry, lease, reused) = if attempt == 0 {
            match pool.try_lease_h2() {
                Some((entry, lease)) => (entry, lease, true),
                None => {
                    let (entry, lease) = dial_pooled_h2(ctx, proxy, pool, wait).await?;
                    (entry, lease, false)
                }
            }
        } else {
            let (entry, lease) = dial_pooled_h2(ctx, proxy, pool, wait).await?;
            (entry, lease, false)
        };
        match open_h2_stream(ctx, &entry, lease, request, wait).await {
            Ok(stream) => return Ok(stream),
            Err(OpenError::Status(err)) => return Err(err),
            Err(OpenError::StreamRejected(err)) => {
                // 单流被对端拒绝（如 REFUSED_STREAM/CANCEL）不摘除仍健康的复用连接。
                if !reused || attempt == 1 {
                    return Err(err);
                }
            }
            Err(OpenError::Transport(err)) => {
                pool.evict_h2(&entry);
                if !reused || attempt == 1 {
                    return Err(err);
                }
            }
        }
    }
    Err(closed())
}

async fn dial_pooled_h3(
    ctx: &Context,
    proxy: &ProxyOutbound,
    pool: &TrustTunnelPool,
    wait: Duration,
) -> io::Result<(Arc<PooledH3>, StreamLease)> {
    let _guard = pool.h3_dial_lock.lock().await;
    if pool.closed.load(Ordering::Acquire) {
        return Err(closed());
    }
    if let Some(leased) = pool.try_lease_h3() {
        return Ok(leased);
    }
    if pool.h3_count() >= MAX_POOLED_CONNS {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "TrustTunnel H3 连接池已满",
        ));
    }
    let tls = proxy
        .tls
        .as_ref()
        .ok_or_else(|| invalid("TrustTunnel 缺少 TLS"))?;
    let addresses = ctx.dns.resolve(&proxy.endpoint).await?;
    if addresses.is_empty() {
        return Err(invalid("TrustTunnel 上游无地址"));
    }
    let attempt = Duration::from_millis(ctx.limits.dial_attempt_timeout_ms);
    let deadline = Instant::now() + wait;
    let mut last_error = None;
    let mut established = None;
    for peer in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match connect_h3_peer(
            ctx,
            tls,
            peer,
            attempt.min(remaining),
            POOL_STREAM_WINDOW,
            POOL_CONN_WINDOW,
            LABEL,
            DROP_REASON,
        )
        .await
        {
            Ok(value) => {
                established = Some(value);
                break;
            }
            Err(err) => last_error = Some(err),
        }
    }
    let Some((endpoint, connection, conn_shared, mut lifetime)) = established else {
        return Err(last_error.unwrap_or_else(|| invalid("TrustTunnel H3 连接失败")));
    };
    let negotiated = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    if negotiated
        .as_ref()
        .and_then(|data| data.protocol.as_deref())
        != Some(b"h3".as_slice())
    {
        return Err(invalid("TrustTunnel H3 ALPN 不匹配"));
    }
    let local = endpoint.local_addr().ok();
    let backend = h3_connect::Connect::new_dynamic(connection.clone(), LABEL);
    let header_slot = backend.header_slot();
    let (mut driver, sender) = h3::client::builder()
        .max_field_section_size(MAX_HEAD as u64)
        .build::<_, _, Bytes>(backend)
        .await
        .map_err(io_err)?;
    // 连接所有权转移至池化条目与后台 driver 任务；解除本地 lifetime 自动取消。
    lifetime.disarm();

    let conn_cancel = conn_shared.cancel.clone();
    let healthy = Arc::new(AtomicBool::new(true));
    let entry = Arc::new(PooledH3 {
        endpoint: endpoint.clone(),
        connection: connection.clone(),
        sender,
        send_lock: Arc::new(tokio::sync::Mutex::new(())),
        header_slot,
        active_streams: Arc::new(AtomicUsize::new(0)),
        conn_cancel: conn_cancel.clone(),
        healthy: healthy.clone(),
        local,
    });
    let lease = StreamLease::acquire(&entry.active_streams);
    let stop = ctx.outbound_stop.clone();
    let status = conn_shared;
    ctx.children.spawn(async move {
        tokio::select! {
            biased;
            _ = conn_cancel.cancelled() => {},
            _ = stop.cancelled() => status.fail(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "TrustTunnel 实例已停止",
            )),
            _ = poll_fn(|cx| driver.poll_close(cx)) => status.fail(closed()),
        }
        healthy.store(false, Ordering::Release);
        conn_cancel.cancel();
        connection.close(0u32.into(), DROP_REASON);
        endpoint.close(0u32.into(), DROP_REASON);
    });
    pool.state
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .h3
        .push(entry.clone());
    Ok((entry, lease))
}

async fn open_h3_stream(
    ctx: &Context,
    entry: &Arc<PooledH3>,
    lease: StreamLease,
    request: Request<()>,
    encoded_headers: Bytes,
    wait: Duration,
) -> Result<Upstream, OpenError> {
    let mut sender = entry.sender.clone();
    let mut request_stream = {
        let _send_guard = entry.send_lock.lock().await;
        let _header_guard = entry.header_slot.arm(encoded_headers);
        timeout(wait, sender.send_request(request))
            .await
            .map_err(|_| {
                OpenError::Transport(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TrustTunnel H3 请求发送超时",
                ))
            })?
            .map_err(|err| OpenError::Transport(io_err(err)))?
    };
    let response = timeout(wait, request_stream.recv_response())
        .await
        .map_err(|_| {
            OpenError::Transport(io::Error::new(
                io::ErrorKind::TimedOut,
                "TrustTunnel H3 响应超时",
            ))
        })?
        .map_err(|err| OpenError::Transport(io_err(err)))?;
    check_status(response.status()).map_err(OpenError::Status)?;
    let (send, recv) = request_stream.split();
    let stream_shared = Shared::new();
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    spawn_stream_io(
        &ctx.children,
        &stream_shared,
        entry.conn_cancel.clone(),
        ctx.outbound_stop.clone(),
        LABEL,
        h3_pump(send, rx, wait, LABEL),
    );
    let stream = ClientStream {
        reader: ClientReader::H3(Box::new(H3ClientReader::new(recv))),
        writer: ClientWriter::with_label(tx, stream_shared.clone(), LABEL),
        shared: stream_shared,
        read_eof: false,
        _keepalive: Keepalive::PooledH3 {
            sender,
            _lease: lease,
        },
        _lifetime: None,
    };
    Ok(Upstream::new_send(stream, entry.local))
}

async fn connect_h3_pooled(
    ctx: &Context,
    proxy: &ProxyOutbound,
    pool: &TrustTunnelPool,
    authority: &str,
    user_agent: &str,
) -> io::Result<Upstream> {
    if proxy.via.is_some() {
        return Err(invalid("TrustTunnel QUIC/H3 不能嵌入 TCP via 链"));
    }
    let wait = Duration::from_millis(ctx.limits.dial_timeout_ms);
    for attempt in 0..2 {
        let request = build_request(proxy, authority, user_agent)?;
        let encoded_headers = h3_connect::encode_connect_headers(&request, LABEL)?;
        let (entry, lease, reused) = if attempt == 0 {
            match pool.try_lease_h3() {
                Some((entry, lease)) => (entry, lease, true),
                None => {
                    let (entry, lease) = dial_pooled_h3(ctx, proxy, pool, wait).await?;
                    (entry, lease, false)
                }
            }
        } else {
            let (entry, lease) = dial_pooled_h3(ctx, proxy, pool, wait).await?;
            (entry, lease, false)
        };
        match open_h3_stream(ctx, &entry, lease, request, encoded_headers, wait).await {
            Ok(stream) => return Ok(stream),
            Err(OpenError::Status(err)) => return Err(err),
            Err(OpenError::StreamRejected(err)) => {
                if !reused || attempt == 1 {
                    return Err(err);
                }
            }
            Err(OpenError::Transport(err)) => {
                pool.evict_h3(&entry);
                if !reused || attempt == 1 {
                    return Err(err);
                }
            }
        }
    }
    Err(closed())
}
