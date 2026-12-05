//! XHTTP 出站：在既有 TCP（明文或 TLS）或 QUIC 连接上承载业务字节。
//!
//! 本模块只负责 HTTP 语义与字节桥接，不处理 VLESS/VMess/Trojan 认证与路由。
//! 服务端行为见 `transport::xhttp`；客户端必须生成与之完全一致的请求形状：
//!
//! - stream-one：`POST {path}`，请求体与响应体都是长连接字节流；
//! - stream-up：`POST {path}/{session}` 持续上行，`GET {path}/{session}` 单独下行；
//! - packet-up：`POST {path}/{session}/{seq}` 逐块上行，`GET {path}/{session}` 下行；
//! - auto 由客户端选择 stream-one（服务端接受任一合法形状）。
//!
//! HTTP/1.1 的分离模式必须由调用方提供独立连接工厂，不能把同一连接当成多路复用。
//! 本模块不推测 ALPN；调用方负责选择与实际协商结果一致的入口。

use std::collections::BTreeMap;
use std::fmt;
use std::future::{Future, poll_fn};
use std::io;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use crate::forward::TaskTracker;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use h3::client::RequestStream;
use h3_quinn::{OpenStreams, RecvStream as H3RecvStream, SendStream as H3SendStream};
use http::{Method, Request, StatusCode};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    ReadBuf,
};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tokio_util::sync::{CancellationToken, PollSender};

use crate::config::{Mode, XhttpPadding};
use crate::forward::Upstream;

/// 请求/响应头与 chunk 行的统一上限；服务端允许最多 16 个 1KiB 自定义响应头。
const MAX_HEAD: usize = 16 * 1024;
/// 单次写入/单块上行的上限，与服务端 `CHUNK_LIMIT` 一致。
const MAX_BLOCK: usize = 64 * 1024;
/// 解析 chunked 下行时允许的最大单块声明长度；仅用于拒绝明显异常的帧。
const MAX_DOWNLINK_CHUNK: usize = 16 * 1024 * 1024;
/// HTTP/2 单帧大小。
const STREAM_CHUNK: usize = 16 * 1024;
/// H2 初始流控窗口。
///
/// 不能沿用协议默认的 65535：`stream-one` 在单条 H2 流上双向承载，
/// 上传要在同一条流里等下载让出窗口；窗口太小（< 一次传输量）时
/// 上传与回写会互等，表现为挂起而非报错。
///
/// 实测：96 KiB 双跳在 64 KiB 窗口下 8 次跑出 4 次 30s 超时，
/// 改为 4 MiB 后 8/8 通过。真实大文件传输同样受益。
const H2_INITIAL_WINDOW: u32 = 4 * 1024 * 1024;
const H2_MAX_FRAME: u32 = 16_384;
const H2_MAX_CONCURRENT: u32 = 64;
/// 上行待写队列长度：队列 × 单块上限 = 有界内存。
const WRITE_QUEUE: usize = 16;
/// 下行待读队列长度。
const READ_QUEUE: usize = 16;
/// 响应头、拨号、单块传输与 flush 屏障分别有界；空闲隧道不受此限制。
const OP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_POST_RESPONSE: usize = 16 * 1024;
const MAX_REQUEST_HEAD: usize = 8_192;

/// H1 分离模式需要新的端点流；工厂必须保留调用方的 TLS、via 与路由语义。
pub(crate) use crate::forward::OpenStream;

/// XHTTP `download_settings` 独立下行拉取器：给定共享 `session_id`、下行字节通道
/// 与是否对 404 重试，在独立端点/安全层/HTTP 版本上建立 `GET {path}/{session}` 下行流。
pub(crate) type DownlinkStarter = Arc<
    dyn Fn(
            String,
            mpsc::Sender<Vec<u8>>,
            bool,
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone, Debug)]
pub(crate) struct ClientOptions {
    pub path: String,
    pub host: Option<String>,
    pub mode: Mode,
    pub h3: bool,
    pub headers: BTreeMap<String, String>,
    pub x_padding: Option<XhttpPadding>,
    pub max_post_bytes: usize,
}

#[derive(Clone)]
struct Failure {
    kind: io::ErrorKind,
    message: String,
}

impl Failure {
    fn error(&self) -> io::Error {
        io::Error::new(self.kind, self.message.clone())
    }
}

/// 错误保存在通道之外，队列堵塞或任务被取消时也不能把失败变成 EOF。
struct Shared {
    cancel: CancellationToken,
    error: Mutex<Option<Failure>>,
    read_waker: AtomicWaker,
    write_waker: AtomicWaker,
}

impl Shared {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cancel: CancellationToken::new(),
            error: Mutex::new(None),
            read_waker: AtomicWaker::new(),
            write_waker: AtomicWaker::new(),
        })
    }

    fn error(&self) -> Option<io::Error> {
        crate::sync::locked(&self.error)
            .as_ref()
            .map(Failure::error)
    }

    fn fail(&self, error: io::Error) {
        let mut slot = self.error.lock().unwrap_or_else(|error| error.into_inner());
        if slot.is_none() {
            *slot = Some(Failure {
                kind: error.kind(),
                message: error.to_string(),
            });
        }
        drop(slot);
        self.cancel.cancel();
        self.read_waker.wake();
        self.write_waker.wake();
    }
}

/// 在第一次 await 之前创建；握手 future 被丢弃时也会终止已经派生的任务。
struct Lifetime {
    cancel: CancellationToken,
    quic: Option<quinn::Connection>,
}

impl Lifetime {
    fn new(shared: &Shared) -> Self {
        Self {
            cancel: shared.cancel.clone(),
            quic: None,
        }
    }
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(connection) = &self.quic {
            connection.close(0u32.into(), b"XHTTP client dropped");
        }
    }
}

fn spawn_io<F>(tracker: &TaskTracker, shared: &Arc<Shared>, future: F)
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let shared = shared.clone();
    tracker.spawn(async move {
        tokio::select! {
            biased;
            _ = shared.cancel.cancelled() => {}
            result = future => if let Err(error) = result { shared.fail(error); },
        }
    });
}

async fn bounded<T>(future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    timeout(OP_TIMEOUT, future)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XHTTP请求或写入超时"))?
}

/// XHTTP 字节流：读方向还原下行字节，写方向按所选模式发送上行。
///
/// `S` 只用于类型归属（HTTP/1.1 的底层流已被拆成后台任务），
/// 因此 HTTP/2 与 HTTP/3 也可以复用同一个类型。
pub(crate) struct XhttpStream<S> {
    reader: ChannelReader,
    writer: ChannelWriter,
    _keepalive: KeepAlive,
    shared: Arc<Shared>,
    _lifetime: Lifetime,
    _marker: PhantomData<fn() -> S>,
}

impl<S> XhttpStream<S> {
    fn new(
        rx: mpsc::Receiver<Vec<u8>>,
        tx: mpsc::Sender<Upload>,
        keepalive: KeepAlive,
        shared: Arc<Shared>,
        lifetime: Lifetime,
        max_block: usize,
    ) -> Self {
        Self {
            reader: ChannelReader::new(rx),
            writer: ChannelWriter::new(tx, shared.clone(), max_block),
            _keepalive: keepalive,
            shared,
            _lifetime: lifetime,
            _marker: PhantomData,
        }
    }
}

impl<S> Drop for XhttpStream<S> {
    fn drop(&mut self) {
        self.shared.cancel.cancel();
    }
}

/// 没有工厂时，H1 只能承载 stream-one（含 auto）。
pub(crate) async fn connect_h1<S>(stream: S, options: &ClientOptions) -> io::Result<XhttpStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_h1_tracked(stream, options, &TaskTracker::new()).await
}

pub(crate) async fn connect_h1_tracked<S>(
    stream: S,
    options: &ClientOptions,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    validate_options(options)?;
    if effective_mode(options.mode, false) != Mode::StreamOne {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "XHTTP/1.1分离模式需要独立连接工厂",
        ));
    }
    let shared = Shared::new();
    let lifetime = Lifetime::new(&shared);
    let (read, mut write) = tokio::io::split(stream);
    let head = h1_request(Method::POST, options, None, None, None)?;
    bounded(async {
        write.write_all(head.as_bytes()).await?;
        write.flush().await
    })
    .await?;
    // 必须允许调用方先写认证字节；不能等服务器响应头才返回隧道。
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let (out, out_rx) = mpsc::channel(READ_QUEUE);
    spawn_io(tracker, &shared, h1_upload_pump(write, rx, None));
    spawn_io(tracker, &shared, async move {
        let mut read = BufReader::with_capacity(4096, read);
        let response = bounded(read_h1_response_head(&mut read)).await?;
        ensure_ok("XHTTP/1.1", response.status)?;
        require_chunked(&response)?;
        h1_downlink_pump(H1BodyReader::new(read), out).await
    });
    Ok(XhttpStream::new(
        out_rx,
        tx,
        KeepAlive::None,
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

pub(crate) async fn connect_h1_with_downlink_tracked(
    initial: Upstream,
    options: &ClientOptions,
    opener: OpenStream,
    downlink: Option<DownlinkStarter>,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<Upstream>> {
    let mode = effective_mode(options.mode, downlink.is_some());
    if mode == Mode::StreamOne {
        return connect_h1_tracked(initial, options, tracker).await;
    }
    validate_options(options)?;
    let shared = Shared::new();
    let lifetime = Lifetime::new(&shared);
    let session = unique_session_id()?;
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let (out, out_rx) = mpsc::channel(READ_QUEUE);
    let (started, wait_started) = oneshot::channel();
    let get_options = options.clone();
    let get_session = session.clone();
    let get_opener = opener.clone();
    let retry_get = mode == Mode::StreamUp || downlink.is_some();
    spawn_io(tracker, &shared, async move {
        wait_started.await.map_err(|_| closed())?;
        if let Some(starter) = downlink {
            starter(get_session, out, retry_get).await
        } else {
            h1_downlink_get(get_opener, &get_options, &get_session, out, retry_get).await
        }
    });
    match mode {
        Mode::StreamUp => {
            spawn_io(
                tracker,
                &shared,
                h1_stream_up_manager(
                    initial,
                    opener,
                    options.clone(),
                    session,
                    rx,
                    started,
                    tracker.clone(),
                    shared.clone(),
                ),
            );
        }
        Mode::PacketUp => {
            spawn_io(
                tracker,
                &shared,
                h1_packet_up_manager(initial, opener, options.clone(), session, rx, started),
            );
        }
        _ => unreachable!("分离模式已归一化"),
    }
    Ok(XhttpStream::new(
        out_rx,
        tx,
        KeepAlive::None,
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

/// 调用方必须已经确认 ALPN 为 h2，或明确选择明文 h2c prior-knowledge。
pub(crate) async fn connect_h2<S>(stream: S, options: &ClientOptions) -> io::Result<XhttpStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_h2_tracked(stream, options, &TaskTracker::new()).await
}

pub(crate) async fn connect_h2_tracked<S>(
    stream: S,
    options: &ClientOptions,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    connect_h2_with_downlink_tracked(stream, options, None, tracker).await
}

pub(crate) async fn connect_h2_with_downlink_tracked<S>(
    stream: S,
    options: &ClientOptions,
    downlink: Option<DownlinkStarter>,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    validate_options(options)?;
    let mode = effective_mode(options.mode, downlink.is_some());
    let shared = Shared::new();
    let lifetime = Lifetime::new(&shared);
    let progress = Arc::new(H2Progress::default());
    let stream = FlushIo {
        inner: stream,
        progress: progress.clone(),
    };
    let (send_request, connection) = bounded(async {
        h2::client::Builder::new()
            .initial_window_size(H2_INITIAL_WINDOW)
            .initial_connection_window_size(H2_INITIAL_WINDOW)
            .max_frame_size(H2_MAX_FRAME)
            .max_header_list_size(MAX_HEAD as u32)
            .max_concurrent_streams(H2_MAX_CONCURRENT)
            .handshake::<_, H2Data>(stream)
            .await
            .map_err(h2_error)
    })
    .await?;
    let driver_progress = progress.clone();
    spawn_io(tracker, &shared, async move {
        tokio::pin!(connection);
        poll_fn(|cx| {
            driver_progress.driver_waker.register(cx.waker());
            connection.as_mut().poll(cx)
        })
        .await
        .map_err(h2_error)?;
        Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "XHTTP/2连接已结束",
        ))
    });
    match mode {
        Mode::StreamOne => {
            h2_stream_one(send_request, options, shared, lifetime, progress, tracker).await
        }
        Mode::StreamUp => {
            h2_stream_up(
                send_request,
                options,
                downlink,
                shared,
                lifetime,
                progress,
                tracker,
            )
            .await
        }
        Mode::PacketUp => h2_packet_up(
            send_request,
            options,
            downlink,
            shared,
            lifetime,
            progress,
            tracker,
        ),
        Mode::Auto => unreachable!("auto已归一化"),
    }
}

pub(crate) async fn connect_h3_with_downlink_tracked(
    connection: quinn::Connection,
    options: &ClientOptions,
    downlink: Option<DownlinkStarter>,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<quinn::Connection>> {
    let shared = Shared::new();
    let mut lifetime = Lifetime::new(&shared);
    lifetime.quic = Some(connection.clone());
    validate_options(options)?;
    let mode = effective_mode(options.mode, downlink.is_some());
    let handshake = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "XHTTP/3缺少真实TLS握手信息"))?;
    if handshake.protocol.as_deref() != Some(b"h3".as_slice()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP/3协商ALPN不是h3",
        ));
    }
    let mut builder = h3::client::builder();
    builder.max_field_section_size(MAX_HEAD as u64);
    let (mut driver, send_request) = bounded(async {
        builder
            .build::<_, OpenStreams, Bytes>(h3_quinn::Connection::new(connection))
            .await
            .map_err(h3_error)
    })
    .await?;
    spawn_io(tracker, &shared, async move {
        // 此vendor的poll_close/wait_idle返回ConnectionError，而非Result。
        Err(h3_error(driver.wait_idle().await))
    });
    match mode {
        Mode::StreamOne => h3_stream_one(send_request, options, shared, lifetime, tracker).await,
        Mode::StreamUp => {
            h3_stream_up(send_request, options, downlink, shared, lifetime, tracker).await
        }
        Mode::PacketUp => h3_packet_up(send_request, options, downlink, shared, lifetime, tracker),
        Mode::Auto => unreachable!("auto已归一化"),
    }
}

/// 在独立连接上执行 HTTP/1.1 `GET {path}/{session}` 下行（供 `download_settings` 使用）。
pub(crate) async fn run_h1_downlink(
    opener: OpenStream,
    options: ClientOptions,
    session: String,
    out: mpsc::Sender<Vec<u8>>,
    retry: bool,
) -> io::Result<()> {
    validate_options(&options)?;
    h1_downlink_get(opener, &options, &session, out, retry).await
}

/// 在独立连接上执行 HTTP/2 `GET {path}/{session}` 下行（供 `download_settings` 使用）。
pub(crate) async fn run_h2_downlink(
    opener: OpenStream,
    options: ClientOptions,
    session: String,
    out: mpsc::Sender<Vec<u8>>,
    retry: bool,
    tracker: TaskTracker,
) -> io::Result<()> {
    validate_options(&options)?;
    let stream = bounded(opener()).await?;
    let progress = Arc::new(H2Progress::default());
    let stream = FlushIo {
        inner: stream,
        progress: progress.clone(),
    };
    let (send_request, connection) = bounded(async {
        h2::client::Builder::new()
            .initial_window_size(H2_INITIAL_WINDOW)
            .initial_connection_window_size(H2_INITIAL_WINDOW)
            .max_frame_size(H2_MAX_FRAME)
            .max_header_list_size(MAX_HEAD as u32)
            .max_concurrent_streams(H2_MAX_CONCURRENT)
            .handshake::<_, H2Data>(stream)
            .await
            .map_err(h2_error)
    })
    .await?;
    let driver_progress = progress.clone();
    let driver_cancel = CancellationToken::new();
    let cancel_driver = driver_cancel.clone();
    tracker.spawn(async move {
        tokio::pin!(connection);
        tokio::select! {
            biased;
            _ = cancel_driver.cancelled() => {}
            _ = poll_fn(|cx| {
                driver_progress.driver_waker.register(cx.waker());
                connection.as_mut().poll(cx)
            }) => {}
        }
    });
    let result = h2_downlink_get(send_request, &options, &session, out, retry).await;
    driver_cancel.cancel();
    result
}

/// 在独立 QUIC 连接上执行 HTTP/3 `GET {path}/{session}` 下行（供 `download_settings` 使用）。
pub(crate) async fn run_h3_downlink(
    connection: quinn::Connection,
    options: ClientOptions,
    session: String,
    out: mpsc::Sender<Vec<u8>>,
    retry: bool,
    tracker: TaskTracker,
) -> io::Result<()> {
    validate_options(&options)?;
    let handshake = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "XHTTP/3下行缺少真实TLS握手信息")
        })?;
    if handshake.protocol.as_deref() != Some(b"h3".as_slice()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP/3下行协商ALPN不是h3",
        ));
    }
    let mut builder = h3::client::builder();
    builder.max_field_section_size(MAX_HEAD as u64);
    let (mut driver, send_request) = bounded(async {
        builder
            .build::<_, OpenStreams, Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(h3_error)
    })
    .await?;
    let driver_cancel = CancellationToken::new();
    let cancel_driver = driver_cancel.clone();
    tracker.spawn(async move {
        tokio::select! {
            biased;
            _ = cancel_driver.cancelled() => {}
            _ = driver.wait_idle() => {}
        }
    });
    let result = h3_downlink_get(send_request, &options, &session, out, retry).await;
    driver_cancel.cancel();
    connection.close(0u32.into(), b"XHTTP downlink done");
    result
}

use crate::transport::h2_progress::{FlushIo, H2Data, H2Progress};
mod http1;
mod http2;
mod http3;

use http1::*;
use http2::*;
use http3::*;

// ---------------------------------------------------------------------------
// 公共字节流适配
// ---------------------------------------------------------------------------

/// 只有业务下行任务拥有sender；上传响应完成不能关闭业务下行。
struct ChannelReader {
    rx: mpsc::Receiver<Vec<u8>>,
    current: Vec<u8>,
    offset: usize,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            rx,
            current: Vec::new(),
            offset: 0,
        }
    }
}

impl AsyncRead for ChannelReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.offset < self.current.len() {
                let take = buf.remaining().min(self.current.len() - self.offset);
                buf.put_slice(&self.current[self.offset..self.offset + take]);
                self.offset += take;
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(self.rx.poll_recv(cx)) {
                Some(next) => {
                    self.current = next;
                    self.offset = 0;
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

enum Upload {
    Data(Vec<u8>),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

struct ChannelWriter {
    tx: Option<PollSender<Upload>>,
    shared: Arc<Shared>,
    max_block: usize,
    pending: Option<oneshot::Receiver<()>>,
    closing: bool,
    shutdown_done: bool,
}

impl ChannelWriter {
    fn new(tx: mpsc::Sender<Upload>, shared: Arc<Shared>, max_block: usize) -> Self {
        Self {
            tx: Some(PollSender::new(tx)),
            shared,
            max_block,
            pending: None,
            closing: false,
            shutdown_done: false,
        }
    }

    fn check(&self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        self.shared.write_waker.register(cx.waker());
        if let Some(error) = self.shared.error() {
            return Err(error);
        }
        Ok(())
    }

    fn poll_ack(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        if let Some(pending) = &mut self.pending {
            let result = std::task::ready!(Pin::new(pending).poll(cx));
            self.pending = None;
            result.map_err(|_| self.shared.error().unwrap_or_else(closed))?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_barrier(&mut self, cx: &mut TaskContext<'_>, shutdown: bool) -> Poll<io::Result<()>> {
        self.check(cx)?;
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_some() {
            std::task::ready!(self.poll_ack(cx))?;
            if self.closing {
                self.shutdown_done = true;
                self.tx = None;
                return Poll::Ready(Ok(()));
            }
            if !shutdown {
                return Poll::Ready(Ok(()));
            }
        }
        let tx = self.tx.as_mut().ok_or_else(closed)?;
        std::task::ready!(tx.poll_reserve(cx))
            .map_err(|_| self.shared.error().unwrap_or_else(closed))?;
        let (ack, pending) = oneshot::channel();
        let command = if shutdown {
            Upload::Shutdown(ack)
        } else {
            Upload::Flush(ack)
        };
        tx.send_item(command)
            .map_err(|_| self.shared.error().unwrap_or_else(closed))?;
        self.pending = Some(pending);
        self.closing = shutdown;
        std::task::ready!(self.poll_ack(cx))?;
        if shutdown {
            self.shutdown_done = true;
            self.tx = None;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ChannelWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        if self.closing || self.shutdown_done {
            return Poll::Ready(Err(closed()));
        }
        std::task::ready!(self.poll_ack(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(self.max_block);
        let this = &mut *self;
        let tx = this.tx.as_mut().ok_or_else(closed)?;
        std::task::ready!(tx.poll_reserve(cx))
            .map_err(|_| this.shared.error().unwrap_or_else(closed))?;
        tx.send_item(Upload::Data(buf[..take].to_vec()))
            .map_err(|_| this.shared.error().unwrap_or_else(closed))?;
        Poll::Ready(Ok(take))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_barrier(cx, false)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_barrier(cx, true)
    }
}

impl<S: Unpin> AsyncRead for XhttpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        self.shared.read_waker.register(cx.waker());
        if let Some(error) = self.shared.error() {
            return Poll::Ready(Err(error));
        }
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<S: Unpin> AsyncWrite for XhttpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

/// 保持协议连接存活；HTTP/3 的最后一个 `SendRequest` 被丢弃会关闭连接。
/// 变体字段只持有连接，不读取；删除字段会让 sender 提前 drop。
#[allow(dead_code)]
enum KeepAlive {
    None,
    H2(H2Sender),
    H3(h3::client::SendRequest<OpenStreams, Bytes>),
}

// ---------------------------------------------------------------------------
// 请求构造与错误
// ---------------------------------------------------------------------------

fn effective_mode(mode: Mode, has_downlink: bool) -> Mode {
    match mode {
        Mode::Auto if has_downlink => Mode::PacketUp,
        Mode::Auto => Mode::StreamOne,
        other => other,
    }
}

/// 在基础路径后追加会话与序号，并保留基础路径中的查询串。
fn target_path(
    options: &ClientOptions,
    session: Option<&str>,
    seq: Option<u64>,
) -> io::Result<String> {
    let (path, query) = match options.path.split_once('?') {
        Some((path, query)) => (path, query),
        None => (options.path.as_str(), ""),
    };
    let base = path.trim_end_matches('/');
    let mut out = String::with_capacity(base.len() + 96);
    out.push_str(base);
    if let Some(session) = session {
        out.push('/');
        out.push_str(session);
    } else if seq.is_none() {
        // Xray 的 XHTTP 服务端按 `path/` 规范化；stream-one 也使用尾斜杠。
        out.push('/');
    }
    if let Some(seq) = seq {
        out.push('/');
        out.push_str(&seq.to_string());
    }
    if out.is_empty() {
        out.push('/');
    }
    if !query.is_empty() {
        out.push('?');
        out.push_str(query);
    }
    if let Some(padding) = options.x_padding {
        let mut selector = [0u8; 4];
        aws_lc_rs::rand::fill(&mut selector).map_err(|_| io::Error::other("随机数生成失败"))?;
        let length =
            padding.from + u32::from_be_bytes(selector) as usize % (padding.to - padding.from + 1);
        // Xray 以原文长度校验 x_padding，不发 base64；使用固定可见字符。
        out.push(if query.is_empty() { '?' } else { '&' });
        out.push_str("x_padding=");
        out.push_str(&"X".repeat(length));
    }
    Ok(out)
}

fn h1_request(
    method: Method,
    options: &ClientOptions,
    session: Option<&str>,
    seq: Option<u64>,
    length: Option<usize>,
) -> io::Result<String> {
    let target = target_path(options, session, seq)?;
    let mut head = format!(
        "{method} {target} HTTP/1.1\r\nHost: {}\r\n",
        options.host.as_deref().unwrap_or("localhost")
    );
    if method == Method::POST {
        if let Some(length) = length {
            head.push_str(&format!("Content-Length: {length}\r\n"));
        } else {
            head.push_str("Transfer-Encoding: chunked\r\n");
        }
    }
    for (name, value) in &options.headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    if head.len() > MAX_REQUEST_HEAD {
        return Err(invalid("XHTTP请求头超限"));
    }
    Ok(head)
}

fn h2_request(
    method: Method,
    options: &ClientOptions,
    session: Option<&str>,
    seq: Option<u64>,
) -> io::Result<Request<()>> {
    let path = target_path(options, session, seq)?;
    let host = options.host.as_deref().unwrap_or("localhost");
    let uri = format!(
        "{}://{host}{path}",
        if options.h3 { "https" } else { "http" }
    );
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in &options.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder.body(()).map_err(|_| invalid("XHTTP请求头非法"))
}

fn h3_request(
    method: Method,
    options: &ClientOptions,
    session: Option<&str>,
    seq: Option<u64>,
) -> io::Result<Request<()>> {
    let mut request = h2_request(method, options, session, seq)?;
    let host = options.host.as_deref().unwrap_or("localhost");
    let path = request
        .uri()
        .path_and_query()
        .ok_or_else(|| invalid("XHTTP路径非法"))?
        .as_str()
        .to_owned();
    *request.uri_mut() = format!("https://{host}{path}")
        .parse()
        .map_err(|_| invalid("XHTTP/3 URI非法"))?;
    Ok(request)
}

fn validate_options(options: &ClientOptions) -> io::Result<()> {
    let path = options.path.split('?').next().unwrap_or("");
    if path.is_empty()
        || path.len() > 1024
        || !path.starts_with('/')
        || options.path.len() > 2048
        || !options
            .path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'#')
    {
        return Err(invalid("XHTTP路径必须是有界ASCII绝对路径"));
    }
    if !(64..=MAX_BLOCK).contains(&options.max_post_bytes) {
        return Err(invalid("XHTTP max_post_bytes必须为64..=65536"));
    }
    if let Some(host) = &options.host
        && (host.is_empty()
            || host.len() > 255
            || host.parse::<http::uri::Authority>().is_err()
            || host.contains('@'))
    {
        return Err(invalid("XHTTP host不是合法authority"));
    }
    let mut budget = 256 + options.path.len() + options.host.as_ref().map_or(9, String::len);
    if options.headers.len() > 16 {
        return Err(invalid("XHTTP自定义头超过16项"));
    }
    for (name, value) in &options.headers {
        let parsed = http::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| invalid("XHTTP头名称非法"))?;
        let protected = [
            "host",
            "content-length",
            "transfer-encoding",
            "connection",
            "keep-alive",
            "proxy-connection",
            "upgrade",
            "te",
            "trailer",
        ];
        if name.len() > 64
            || protected.contains(&parsed.as_str())
            || value.len() > 1024
            || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(invalid("XHTTP自定义头非法或受保护"));
        }
        http::header::HeaderValue::from_str(value).map_err(|_| invalid("XHTTP头值非法"))?;
        budget += name.len() + value.len() + 4 + 32;
    }
    if let Some(padding) = options.x_padding {
        if padding.from > padding.to || padding.to > 16_384 {
            return Err(invalid("XHTTP padding范围非法"));
        }
        if options.path.split('?').nth(1).is_some_and(|query| {
            query
                .split('&')
                .any(|item| item.split('=').next() == Some("x_padding"))
        }) {
            return Err(invalid("XHTTP padding不能重复配置"));
        }
        budget += 12 + padding.to.div_ceil(3) * 4;
    }
    if budget > MAX_REQUEST_HEAD {
        return Err(invalid("XHTTP请求头最坏预算超过8192字节"));
    }
    Ok(())
}

fn ensure_ok(protocol: &str, status: StatusCode) -> io::Result<()> {
    if status == StatusCode::OK {
        Ok(())
    } else {
        Err(status_error(protocol, status))
    }
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_h1(bytes: &[u8]) {
    use std::task::{Context, Waker};
    let mut cx = Context::from_waker(Waker::noop());
    let mut reader = BufReader::with_capacity(4096, std::io::Cursor::new(bytes));
    let _ = std::pin::pin!(async {
        if let Ok(head) = read_h1_response_head(&mut reader).await
            && head.chunked
        {
            let mut body = H1BodyReader::new(reader);
            let mut out = [0u8; 4096];
            let mut total = 0usize;
            while total < 64 * 1024 {
                match body.read(&mut out).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
        }
    })
    .poll(&mut cx);
}

fn status_error(protocol: &str, status: StatusCode) -> io::Error {
    io::Error::other(format!("{protocol} 上游返回状态 {status}"))
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "XHTTP 会话已关闭")
}

fn h2_error(error: h2::Error) -> io::Error {
    io::Error::other(format!("XHTTP/2 传输失败: {error}"))
}

fn h3_error(error: impl fmt::Display) -> io::Error {
    io::Error::other(format!("XHTTP/3 传输失败: {error}"))
}

/// 服务端会校验会话标识为 1..=64 字节的 `[A-Za-z0-9_-]`。
fn unique_session_id() -> io::Result<String> {
    let mut random = [0u8; 24];
    aws_lc_rs::rand::fill(&mut random).map_err(|_| io::Error::other("XHTTP会话随机数生成失败"))?;
    Ok(URL_SAFE_NO_PAD.encode(random))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
