//! Naive 与 TrustTunnel 出站客户端共享的流状态、泵循环与 QUIC 建连辅助。

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, oneshot},
    time::timeout,
};
use tokio_util::sync::{CancellationToken, PollSender};

use crate::{
    forward::{Context, TaskTracker},
    session::{Host, Target},
    tls::ClientTls,
    transport::{
        h2_progress::{H2Data, H2Progress, flush as h2_flush, send as h2_send},
        h2_stream::H2Reader,
        tracked_quic_runtime::Runtime as QuicRuntime,
    },
};

pub(crate) const MAX_HEAD: usize = 8192;
pub(crate) const MAX_BLOCK: usize = 16 * 1024;
pub(crate) const WRITE_QUEUE: usize = 64;

pub(crate) type H3Send = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
pub(crate) type H3Recv = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

pub(crate) fn io_err(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

pub(crate) fn closed(label: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        format!("{label} 连接或发送任务已结束"),
    )
}

pub(crate) fn format_authority(
    target: &Target,
    allow_zero_port_host: Option<&str>,
    label: &'static str,
) -> io::Result<String> {
    let invalid = |msg| io::Error::new(io::ErrorKind::InvalidData, msg);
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
        _ => return Err(invalid(format!("{label} 目标主机无效"))),
    };
    let zero_ok = target.port == 0
        && allow_zero_port_host
            .is_some_and(|magic| matches!(&target.host, Host::Domain(name) if name == magic));
    if target.port == 0 && !zero_ok {
        return Err(invalid(format!("{label} 目标端口无效")));
    }
    Ok(format!("{host}:{}", target.port))
}

pub(crate) fn check_head_size(
    request: &http::Request<()>,
    authority: &str,
    extra_bias: usize,
    label: &'static str,
) -> io::Result<()> {
    let size = request
        .headers()
        .iter()
        .map(|(n, v)| n.as_str().len() + v.len() + 32)
        .sum::<usize>()
        + authority.len()
        + extra_bias;
    if size > MAX_HEAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label} CONNECT 头过大"),
        ));
    }
    Ok(())
}

#[derive(Clone)]
struct Failure {
    kind: io::ErrorKind,
    message: String,
}

pub(crate) struct Shared {
    pub(crate) cancel: CancellationToken,
    failure: Mutex<Option<Failure>>,
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Shared {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            cancel: CancellationToken::new(),
            failure: Mutex::new(None),
            reader: AtomicWaker::new(),
            writer: AtomicWaker::new(),
        })
    }

    pub(crate) fn error(&self) -> Option<io::Error> {
        self.failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|f| io::Error::new(f.kind, f.message.clone()))
    }

    pub(crate) fn fail(&self, error: io::Error) {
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

pub(crate) struct Lifetime {
    cancel: CancellationToken,
    pub(crate) endpoint: Option<quinn::Endpoint>,
    pub(crate) connection: Option<quinn::Connection>,
    reason: &'static [u8],
    disarmed: bool,
}

impl Lifetime {
    pub(crate) fn new(shared: &Shared, reason: &'static [u8]) -> Self {
        Self {
            cancel: shared.cancel.clone(),
            endpoint: None,
            connection: None,
            reason,
            disarmed: false,
        }
    }

    /// 连接所有权移交连接池管理后解除自动取消，保留正常 `Drop` 回收能力。
    #[cfg(feature = "trusttunnel")]
    pub(crate) fn disarm(&mut self) {
        self.disarmed = true;
        self.endpoint = None;
        self.connection = None;
    }
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        self.cancel.cancel();
        if let Some(connection) = &self.connection {
            connection.close(0u32.into(), self.reason);
        }
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), self.reason);
        }
    }
}

pub(crate) fn spawn_io(
    tracker: &TaskTracker,
    shared: &Arc<Shared>,
    stop: CancellationToken,
    label: &'static str,
    task: impl Future<Output = io::Result<()>> + Send + 'static,
) {
    let shared = shared.clone();
    tracker.spawn(async move {
        tokio::select! {
            biased;
            _ = shared.cancel.cancelled() => {},
            _ = stop.cancelled() => shared.fail(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("{label} 实例已停止"),
            )),
            result = task => if let Err(error) = result { shared.fail(error); },
        }
    });
}

/// 复用连接池中的单条流 I/O 监督：任一侧取消（流取消、连接关闭或实例停止）均结束泵任务。
#[cfg(feature = "trusttunnel")]
pub(crate) fn spawn_stream_io(
    tracker: &TaskTracker,
    stream_shared: &Arc<Shared>,
    conn_cancel: CancellationToken,
    stop: CancellationToken,
    label: &'static str,
    task: impl Future<Output = io::Result<()>> + Send + 'static,
) {
    let shared = stream_shared.clone();
    tracker.spawn(async move {
        tokio::select! {
            biased;
            _ = shared.cancel.cancelled() => {},
            _ = conn_cancel.cancelled() => shared.fail(closed(label)),
            _ = stop.cancelled() => shared.fail(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("{label} 实例已停止"),
            )),
            result = task => if let Err(error) = result { shared.fail(error); },
        }
    });
}

pub(crate) struct ClientStream<K> {
    pub(crate) reader: ClientReader,
    pub(crate) writer: ClientWriter,
    pub(crate) shared: Arc<Shared>,
    pub(crate) read_eof: bool,
    pub(crate) _keepalive: K,
    pub(crate) _lifetime: Option<Lifetime>,
}

impl<K: Unpin> AsyncRead for ClientStream<K> {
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
            // 流已明确收到 END_STREAM/FIN 后，读方向 EOF 不被后续连接关闭改写。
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

impl<K: Unpin> AsyncWrite for ClientStream<K> {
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

pub(crate) enum ClientReader {
    H2(H2Reader),
    H3(Box<H3ClientReader>),
}

impl AsyncRead for ClientReader {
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

pub(crate) struct H3ClientReader {
    recv: H3Recv,
    current: Bytes,
}

impl H3ClientReader {
    pub(crate) fn new(recv: H3Recv) -> Self {
        Self {
            recv,
            current: Bytes::new(),
        }
    }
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

pub(crate) enum Write {
    Data(Bytes),
    Flush(oneshot::Sender<()>),
    Finish(oneshot::Sender<()>),
}

pub(crate) struct ClientWriter {
    tx: PollSender<Write>,
    pending: Option<oneshot::Receiver<()>>,
    finishing: bool,
    closed: bool,
    shared: Arc<Shared>,
    label: &'static str,
}

impl ClientWriter {
    #[cfg(all(test, feature = "naive"))]
    pub(crate) fn new(tx: mpsc::Sender<Write>, shared: Arc<Shared>) -> Self {
        Self::with_label(tx, shared, "HTTP CONNECT")
    }

    pub(crate) fn with_label(
        tx: mpsc::Sender<Write>,
        shared: Arc<Shared>,
        label: &'static str,
    ) -> Self {
        Self {
            tx: PollSender::new(tx),
            pending: None,
            finishing: false,
            closed: false,
            shared,
            label,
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
            std::task::ready!(self.tx.poll_reserve(cx)).map_err(|_| closed(self.label))?;
            let (tx, rx) = oneshot::channel();
            self.tx
                .send_item(if finish {
                    Write::Finish(tx)
                } else {
                    Write::Flush(tx)
                })
                .map_err(|_| closed(self.label))?;
            self.finishing = finish;
            self.pending = Some(rx);
        }
        let result =
            std::task::ready!(Pin::new(self.pending.as_mut().expect("已设置屏障")).poll(cx));
        self.pending = None;
        result.map_err(|_| self.shared.error().unwrap_or_else(|| closed(self.label)))?;
        if self.finishing {
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ClientWriter {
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
            return Poll::Ready(Err(closed(self.label)));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(self.tx.poll_reserve(cx)).map_err(|_| closed(self.label))?;
        let take = bytes.len().min(MAX_BLOCK);
        self.tx
            .send_item(Write::Data(Bytes::copy_from_slice(&bytes[..take])))
            .map_err(|_| closed(self.label))?;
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

pub(in crate::transport) async fn h2_pump(
    mut send: h2::SendStream<H2Data>,
    mut rx: mpsc::Receiver<Write>,
    progress: Arc<H2Progress>,
    wait: Duration,
    label: &'static str,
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
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{label} H2 写超时")))??;
        if finishing {
            return Ok(());
        }
    }
    Ok(())
}

pub(crate) async fn h3_pump(
    mut send: H3Send,
    mut rx: mpsc::Receiver<Write>,
    wait: Duration,
    label: &'static str,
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
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{label} H3 写超时")))??;
        if finishing {
            return Ok(());
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_h3_peer(
    ctx: &Context,
    tls: &ClientTls,
    peer: SocketAddr,
    budget: Duration,
    stream_window: u32,
    conn_window: u32,
    label: &'static str,
    drop_reason: &'static [u8],
) -> io::Result<(quinn::Endpoint, quinn::Connection, Arc<Shared>, Lifetime)> {
    let shared = Shared::new();
    let mut lifetime = Lifetime::new(&shared, drop_reason);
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
        cleanup_endpoint.close(0u32.into(), drop_reason);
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
    transport.stream_receive_window(stream_window.into());
    transport.receive_window(conn_window.into());
    transport.send_window(conn_window.into());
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
                format!("{label} H3 握手超时"),
            ));
        }
    };
    lifetime.connection = Some(connection.clone());
    Ok((endpoint, connection, shared, lifetime))
}
