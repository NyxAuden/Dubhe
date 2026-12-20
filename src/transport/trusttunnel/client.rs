//! TrustTunnel 出站客户端（HTTP/2 over TLS 与 HTTP/3 over QUIC）。

use std::{
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};

use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use http::{HeaderValue, Method, Request, StatusCode};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_util::sync::{CancellationToken, PollSender};

use crate::{
    forward::{Context, TaskTracker, Upstream},
    route::ProxyOutbound,
    session::{Host, Target},
    tls::ClientTls,
    transport::{
        h2_progress::{FlushIo, H2Data, H2Progress, flush as h2_flush, send as h2_send},
        h2_stream::H2Reader,
        tracked_quic_runtime::Runtime as QuicRuntime,
        trusttunnel::{
            h3_connect,
            protocol::{UDP_MAGIC_HOST, build_basic_auth},
        },
    },
};

const MAX_HEAD: usize = 8192;
const MAX_BLOCK: usize = 16 * 1024;
const WRITE_QUEUE: usize = 8;
const STREAM_WINDOW: u32 = 256 * 1024;

type H3Send = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type H3Recv = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn io_err(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

fn closed() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "TrustTunnel 连接或发送任务已结束",
    )
}

fn driver_of(proxy: &ProxyOutbound) -> io::Result<&crate::outbound::drivers::TrustTunnelDriver> {
    proxy
        .driver::<crate::outbound::drivers::TrustTunnelDriver>()
        .ok_or_else(|| invalid("TrustTunnel 出站未初始化"))
}

fn format_authority(target: &Target) -> io::Result<String> {
    let host = match &target.host {
        Host::Ip(std::net::IpAddr::V6(ip)) => format!("[{ip}]"),
        Host::Ip(ip) => ip.to_string(),
        Host::Domain(name)
            if !name.is_empty()
                && name.len() <= 255
                && name.bytes().all(|b| {
                    b.is_ascii_graphic() && !matches!(b, b'@' | b':' | b'/' | b'\\' | b'?' | b'#')
                }) =>
        {
            name.clone()
        }
        _ => return Err(invalid("TrustTunnel 目标主机无效")),
    };
    if target.port == 0 {
        return Err(invalid("TrustTunnel 目标端口无效"));
    }
    Ok(format!("{host}:{}", target.port))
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
    let head_len = (":method".len() + Method::CONNECT.as_str().len() + 32)
        + (":authority".len() + authority.len() + 32)
        + request
            .headers()
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len() + 32)
            .sum::<usize>();
    if head_len > MAX_HEAD {
        return Err(invalid("TrustTunnel 请求头总长度超过上限"));
    }
    Ok(request)
}

pub(crate) fn connect<'a>(
    ctx: &'a Context,
    proxy: &'a ProxyOutbound,
    target: &'a Target,
) -> Pin<Box<dyn Future<Output = io::Result<Upstream>> + Send + 'a>> {
    Box::pin(async move {
        let authority = format_authority(target)?;
        connect_authority(ctx, proxy, &authority, "dubhe/0.1").await
    })
}

pub(crate) async fn open_udp(ctx: &Context, proxy: &ProxyOutbound) -> io::Result<Upstream> {
    connect_authority(ctx, proxy, UDP_MAGIC_HOST, "dubhe _udp2").await
}

async fn connect_authority(
    ctx: &Context,
    proxy: &ProxyOutbound,
    authority: &str,
    user_agent: &str,
) -> io::Result<Upstream> {
    let driver = driver_of(proxy)?;
    if driver.quic {
        connect_h3(ctx, proxy, authority, user_agent).await
    } else {
        let wire = ctx.dial_proxy_transport(proxy, false).await?;
        connect_h2(
            wire,
            proxy,
            authority,
            user_agent,
            ctx.children.clone(),
            ctx.outbound_stop.clone(),
            Duration::from_millis(ctx.limits.dial_timeout_ms),
        )
        .await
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
        let authority = format_authority(target)?;
        connect_h2(wire, proxy, &authority, "dubhe/0.1", tracker, stop, wait).await
    })
}

#[derive(Clone)]
struct Failure {
    kind: io::ErrorKind,
    message: String,
}

struct Shared {
    cancel: CancellationToken,
    failure: Mutex<Option<Failure>>,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Shared {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cancel: CancellationToken::new(),
            failure: Mutex::new(None),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
        })
    }

    fn error(&self) -> Option<io::Error> {
        self.failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|f| io::Error::new(f.kind, f.message.clone()))
    }

    fn fail(&self, error: io::Error) {
        let mut slot = self.failure.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some(Failure {
                kind: error.kind(),
                message: error.to_string(),
            });
        }
        drop(slot);
        self.cancel.cancel();
        self.reader.wake();
        self.writer.wake();
    }
}

struct Lifetime {
    cancel: CancellationToken,
    endpoint: Option<quinn::Endpoint>,
    connection: Option<quinn::Connection>,
}

impl Lifetime {
    fn new(shared: &Shared) -> Self {
        Self {
            cancel: shared.cancel.clone(),
            endpoint: None,
            connection: None,
        }
    }
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(connection) = &self.connection {
            connection.close(0u32.into(), b"trusttunnel session dropped");
        }
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"trusttunnel session dropped");
        }
    }
}

fn spawn_io(
    tracker: &TaskTracker,
    shared: &Arc<Shared>,
    stop: CancellationToken,
    task: impl Future<Output = io::Result<()>> + Send + 'static,
) {
    let shared = shared.clone();
    tracker.spawn(async move {
        tokio::select! {
            biased;
            _ = shared.cancel.cancelled() => {},
            _ = stop.cancelled() => shared.fail(io::Error::new(io::ErrorKind::ConnectionAborted, "TrustTunnel 实例已停止")),
            result = task => if let Err(error) = result { shared.fail(error); },
        }
    });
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

async fn connect_h2(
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
    let lifetime = Lifetime::new(&shared);
    let progress = Arc::new(H2Progress::default());
    let io = FlushIo {
        inner: wire,
        progress: progress.clone(),
    };
    let (mut sender, driver) = timeout(
        wait,
        h2::client::Builder::new()
            .initial_window_size(STREAM_WINDOW)
            .initial_connection_window_size(1024 * 1024)
            .max_header_list_size(MAX_HEAD as u32)
            .max_frame_size(MAX_BLOCK as u32)
            .max_concurrent_streams(1)
            .handshake::<_, H2Data>(io),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H2 握手超时"))?
    .map_err(io_err)?;
    let driver_progress = progress.clone();
    spawn_io(&tracker, &shared, stop.clone(), async move {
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
    spawn_io(&tracker, &shared, stop, h2_pump(send, rx, progress, wait));
    let stream = Stream {
        reader: Reader::H2(H2Reader::new(body)),
        writer: Writer::new(tx, shared.clone()),
        shared,
        read_eof: false,
        _keepalive: Keepalive::H2(sender),
        _lifetime: lifetime,
    };
    Ok(Upstream::new_send(stream, local))
}

async fn h2_pump(
    mut send: h2::SendStream<H2Data>,
    mut rx: mpsc::Receiver<Write>,
    progress: Arc<H2Progress>,
    wait: Duration,
) -> io::Result<()> {
    while let Some(item) = rx.recv().await {
        let finishing = matches!(&item, Write::Finish(_));
        timeout(wait, async {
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

async fn connect_h3(
    ctx: &Context,
    proxy: &ProxyOutbound,
    authority: &str,
    user_agent: &str,
) -> io::Result<Upstream> {
    if proxy.via.is_some() {
        return Err(invalid("TrustTunnel QUIC/H3 不能嵌入 TCP via 链"));
    }
    let request = build_request(proxy, authority, user_agent)?;
    let tls = proxy
        .tls
        .as_ref()
        .ok_or_else(|| invalid("TrustTunnel 缺少 TLS"))?;
    let addresses = ctx.dns.resolve(&proxy.endpoint).await?;
    if addresses.is_empty() {
        return Err(invalid("TrustTunnel 上游无地址"));
    }
    let attempt = Duration::from_millis(ctx.limits.dial_attempt_timeout_ms);
    let deadline = Instant::now() + Duration::from_millis(ctx.limits.dial_timeout_ms);
    let mut last_error = None;
    let mut established = None;
    for peer in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match connect_h3_peer(ctx, tls, peer, attempt.min(remaining)).await {
            Ok(value) => {
                established = Some(value);
                break;
            }
            Err(err) => last_error = Some(err),
        }
    }
    let Some((endpoint, connection, shared, lifetime)) = established else {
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
    let backend = h3_connect::Connect::new(connection.clone(), &request)?;
    let (mut driver, mut sender) = h3::client::builder()
        .max_field_section_size(MAX_HEAD as u64)
        .build::<_, _, Bytes>(backend)
        .await
        .map_err(io_err)?;
    let cancel = shared.cancel.clone();
    let stop = ctx.outbound_stop.clone();
    let status = shared.clone();
    ctx.children.spawn(async move {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {},
            _ = stop.cancelled() => status.fail(io::Error::new(io::ErrorKind::ConnectionAborted, "TrustTunnel 实例已停止")),
            _ = poll_fn(|cx| driver.poll_close(cx)) => status.fail(closed()),
        }
        connection.close(0u32.into(), b"trusttunnel driver stopped");
        endpoint.close(0u32.into(), b"trusttunnel driver stopped");
    });
    let wait = Duration::from_millis(ctx.limits.dial_timeout_ms);
    let mut request_stream = timeout(wait, sender.send_request(request))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H3 请求发送超时"))?
        .map_err(io_err)?;
    let response = timeout(wait, request_stream.recv_response())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H3 响应超时"))?
        .map_err(io_err)?;
    check_status(response.status())?;
    let (send, recv) = request_stream.split();
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    spawn_io(
        &ctx.children,
        &shared,
        ctx.outbound_stop.clone(),
        h3_pump(send, rx, wait),
    );
    let stream = Stream {
        reader: Reader::H3(Box::new(H3ClientReader {
            recv,
            current: Bytes::new(),
        })),
        writer: Writer::new(tx, shared.clone()),
        shared,
        read_eof: false,
        _keepalive: Keepalive::H3(sender),
        _lifetime: lifetime,
    };
    Ok(Upstream::new_send(stream, local))
}

async fn connect_h3_peer(
    ctx: &Context,
    tls: &ClientTls,
    peer: SocketAddr,
    budget: Duration,
) -> io::Result<(quinn::Endpoint, quinn::Connection, Arc<Shared>, Lifetime)> {
    let shared = Shared::new();
    let mut lifetime = Lifetime::new(&shared);
    let socket = std::net::UdpSocket::bind(if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    let runtime = QuicRuntime::new(ctx.children.clone());
    let mut endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime.clone(),
    )?;
    lifetime.endpoint = Some(endpoint.clone());
    let cleanup_endpoint = endpoint.clone();
    let cleanup_cancel = shared.cancel.clone();
    let cleanup_stop = ctx.outbound_stop.clone();
    ctx.children.spawn(async move {
        tokio::select! {
            biased;
            _ = cleanup_cancel.cancelled() => {},
            _ = cleanup_stop.cancelled() => {},
        }
        cleanup_endpoint.close(0u32.into(), b"trusttunnel endpoint cleanup");
        let _ = timeout(Duration::from_secs(2), cleanup_endpoint.wait_idle()).await;
        drop(cleanup_endpoint);
        runtime.shutdown().await;
    });
    let mut config = (*tls.config).clone();
    config.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config).map_err(io_err)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(0u32.into());
    transport.max_concurrent_uni_streams(3u32.into());
    transport.stream_receive_window(STREAM_WINDOW.into());
    transport.receive_window((1024u32 * 1024).into());
    transport.send_window(1024 * 1024);
    transport.datagram_receive_buffer_size(None);
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_millis(ctx.limits.udp_idle_timeout_ms))
            .map_err(io_err)?,
    ));
    config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(config);
    let connecting = endpoint
        .connect(peer, &tls.server_name.to_str())
        .map_err(io_err)?;
    let connection = match timeout(budget, connecting).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(cause)) => return Err(io_err(cause)),
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TrustTunnel H3 握手超时",
            ));
        }
    };
    lifetime.connection = Some(connection.clone());
    Ok((endpoint, connection, shared, lifetime))
}

async fn h3_pump(
    mut send: H3Send,
    mut rx: mpsc::Receiver<Write>,
    wait: Duration,
) -> io::Result<()> {
    while let Some(item) = rx.recv().await {
        let finishing = matches!(&item, Write::Finish(_));
        timeout(wait, async {
            match item {
                Write::Data(bytes) => send.send_data(bytes).await.map_err(io_err),
                Write::Flush(ack) => {
                    let _ = ack.send(());
                    Ok(())
                }
                Write::Finish(ack) => {
                    send.finish().await.map_err(io_err)?;
                    let _ = ack.send(());
                    Ok(())
                }
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel H3 写超时"))??;
        if finishing {
            return Ok(());
        }
    }
    Ok(())
}

#[allow(dead_code)]
enum Keepalive {
    H2(h2::client::SendRequest<H2Data>),
    H3(h3::client::SendRequest<h3_connect::Opener, Bytes>),
}

struct Stream {
    reader: Reader,
    writer: Writer,
    shared: Arc<Shared>,
    read_eof: bool,
    _keepalive: Keepalive,
    _lifetime: Lifetime,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 || self.read_eof {
            return Poll::Ready(Ok(()));
        }
        self.shared.reader.register(cx.waker());
        let before = out.filled().len();
        let result = Pin::new(&mut self.reader).poll_read(cx, out);
        if matches!(&result, Poll::Ready(Ok(()))) {
            if out.filled().len() == before {
                self.read_eof = true;
            }
            return result;
        }
        if let Some(error) = self.shared.error() {
            return Poll::Ready(Err(error));
        }
        result
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

enum Reader {
    H2(H2Reader),
    H3(Box<H3ClientReader>),
}

impl AsyncRead for Reader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::H2(reader) => Pin::new(reader).poll_read(cx, out),
            Self::H3(reader) => Pin::new(reader).poll_read(cx, out),
        }
    }
}

struct H3ClientReader {
    recv: H3Recv,
    current: Bytes,
}

impl AsyncRead for H3ClientReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.current.has_remaining() {
                let take = self.current.remaining().min(out.remaining());
                out.put_slice(&self.current[..take]);
                self.current.advance(take);
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(self.recv.poll_recv_data(cx)) {
                Ok(Some(mut data)) => {
                    let size = data.remaining();
                    self.current = data.copy_to_bytes(size);
                }
                Ok(None) => return Poll::Ready(Ok(())),
                Err(e) => return Poll::Ready(Err(io_err(e))),
            }
        }
    }
}

enum Write {
    Data(Bytes),
    Flush(oneshot::Sender<()>),
    Finish(oneshot::Sender<()>),
}

struct Writer {
    tx: PollSender<Write>,
    pending: Option<oneshot::Receiver<()>>,
    finishing: bool,
    closed: bool,
    shared: Arc<Shared>,
}

impl Writer {
    fn new(tx: mpsc::Sender<Write>, shared: Arc<Shared>) -> Self {
        Self {
            tx: PollSender::new(tx),
            pending: None,
            finishing: false,
            closed: false,
            shared,
        }
    }

    fn barrier(&mut self, cx: &mut TaskContext<'_>, finish: bool) -> Poll<io::Result<()>> {
        self.shared.writer.register(cx.waker());
        if let Some(e) = self.shared.error() {
            return Poll::Ready(Err(e));
        }
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_none() {
            std::task::ready!(self.tx.poll_reserve(cx)).map_err(|_| closed())?;
            let (tx, rx) = oneshot::channel();
            self.tx
                .send_item(if finish {
                    Write::Finish(tx)
                } else {
                    Write::Flush(tx)
                })
                .map_err(|_| closed())?;
            self.finishing = finish;
            self.pending = Some(rx);
        }
        let result =
            std::task::ready!(Pin::new(self.pending.as_mut().expect("已设置屏障")).poll(cx));
        self.pending = None;
        result.map_err(|_| self.shared.error().unwrap_or_else(closed))?;
        if self.finishing {
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.shared.writer.register(cx.waker());
        if let Some(e) = self.shared.error() {
            return Poll::Ready(Err(e));
        }
        if self.pending.is_some() {
            std::task::ready!(self.barrier(cx, false))?;
        }
        if self.closed {
            return Poll::Ready(Err(closed()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(self.tx.poll_reserve(cx)).map_err(|_| closed())?;
        let take = bytes.len().min(MAX_BLOCK);
        self.tx
            .send_item(Write::Data(Bytes::copy_from_slice(&bytes[..take])))
            .map_err(|_| closed())?;
        Poll::Ready(Ok(take))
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
