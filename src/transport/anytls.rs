//! AnyTLS 入站：TLS 之上的密码哈希认证、会话复用与多流。
//!
//! 线协议以本地固定上游 `sing-anytls@v0.0.0-20260902142641-43bb1cbea74e` 为准：
//! 32 字节 `sha256(password)`、2 字节大端握手填充长度与填充，随后是
//! `命令(1) + 流ID(4, 大端) + 长度(2, 大端)` 的 7 字节帧头。
//! 客户端的首个流是 `SYN(长度 0)` 后紧跟 `PSH(目标地址)`；服务端只做认证、
//! 流建立/关闭与字节中继。上行（服务端→客户端）不做填充——上游
//! `newServerSession` 同样不打开 `sendPadding`，客户端读路径按帧解析，天然兼容；
//! 服务端也不主动发送心跳请求，仅在收到 `HeartRequest` 时回 `HeartResponse`。
//! 服务端按规范解析客户端 Settings 的 `padding-md5`；与本地默认方案不一致时，
//! 通过 `UpdatePaddingScheme` 帧原样下发方案字符串，供客户端后续会话使用。

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::{CancellationToken, PollSender};

use crate::config::{Fallback, Inbound};
use crate::forward::{self, Context};
use crate::session::{Host, Target};

const PASSWORD_LEN: usize = 32;
const FRAME_OVERHEAD: usize = 7;
/// 每个 AnyTLS 流的排队帧上限；与本地双工缓冲共同限制单连接内存。
const STREAM_BUFFER: usize = 16;
/// 单流 PSH 派发背压上限；防止单一慢消费流永久拖死整条多路复用会话。
const STREAM_SEND_TIMEOUT: Duration = Duration::from_secs(15);
/// 每会话并发流上限；超出后新 SYN 立即发送 FIN。
const MAX_STREAMS: usize = 64;
const BRIDGE_BUFFER: usize = 64 * 1024;
/// 上游 `settings.Bytes()` 对 `v=2` 不追加换行，此处保持逐字节一致。
const SERVER_SETTINGS: &[u8] = b"v=2";
/// 上游 `protocolVersion`；客户端 Settings 达到该版本才启用 SYNACK/ServerSettings。
const PROTOCOL_VERSION: u32 = 2;
/// 上游 `padding.defaultPaddingScheme` 的逐字节副本：UTF-8、行间 `\n`、无结尾换行。
///
/// 规范只定义 `padding-md5` 用于协商，不传输方案正文之外的结构化信息；
/// 下发时必须原样发送该字符串，不能重排 key、补行或改写尚未识别的语法。
const DEFAULT_PADDING_SCHEME: &str = super::anytls_padding::DEFAULT_SCHEME;

const COMMAND_WASTE: u8 = 0;
const COMMAND_SYN: u8 = 1;
const COMMAND_PSH: u8 = 2;
const COMMAND_FIN: u8 = 3;
const COMMAND_SETTINGS: u8 = 4;
const COMMAND_ALERT: u8 = 5;
const COMMAND_UPDATE_PADDING_SCHEME: u8 = 6;
const COMMAND_SYNACK: u8 = 7;
const COMMAND_HEART_REQUEST: u8 = 8;
const COMMAND_HEART_RESPONSE: u8 = 9;

/// 单个 PSH 帧的负载上限。
///
/// 协议长度字段是大端 `u16`，故硬上限 65535。取满这个值而不是原来的
/// 16 KiB：relay 下行块是 64 KiB，16 KiB 会把一个块切成 4 帧，每帧多一次
/// 7 字节头、一次 Vec 分配和一次会话 writer 排队。与 WS 那次放大同理。
///
/// 不能取 65536：长度字段写不下，会静默截断或溢出。
const MAX_PSH: usize = 65_535;
const COMMAND_SERVER_SETTINGS: u8 = 10;

/// AnyTLS 预计算入站状态：启动时完成用户摘要哈希与 padding scheme 解析，
/// 避免每次握手重复 SHA-256 与方案解析。
pub(crate) struct Prepared {
    tag: String,
    users: Vec<([u8; PASSWORD_LEN], String)>,
    scheme: super::anytls_padding::Scheme,
    fallbacks: Vec<Fallback>,
    idle_session_timeout: Option<Duration>,
}

impl fmt::Debug for Prepared {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyTlsPrepared")
            .field("tag", &self.tag)
            .field("users", &self.users.len())
            .field("fallbacks", &self.fallbacks.len())
            .field("idle_session_timeout", &self.idle_session_timeout)
            .finish()
    }
}

/// 预计算 AnyTLS 用户摘要表（供绑定与热重载共用）。
pub(crate) fn prepare_users(users: &[crate::config::User]) -> Vec<([u8; PASSWORD_LEN], String)> {
    users
        .iter()
        .map(|user| {
            let digest: [u8; PASSWORD_LEN] = Sha256::digest(user.password.as_bytes()).into();
            (digest, user.name.clone())
        })
        .collect()
}

impl Prepared {
    pub(crate) fn from_inbound(config: &Inbound) -> io::Result<Self> {
        let crate::config::InboundSpec::AnyTls(anytls) = &config.spec else {
            return Err(io::Error::other("入口不是 AnyTLS"));
        };
        let raw_scheme = anytls
            .padding_scheme
            .as_deref()
            .unwrap_or(DEFAULT_PADDING_SCHEME);
        let scheme = super::anytls_padding::Scheme::parse(raw_scheme)?;
        let users = prepare_users(&anytls.users);
        Ok(Self {
            tag: config.tag.clone(),
            users,
            scheme,
            fallbacks: anytls.fallbacks.clone(),
            idle_session_timeout: anytls.idle_session_timeout_ms.map(Duration::from_millis),
        })
    }
}

pub(crate) async fn serve(
    stream: TcpStream,
    prepared: Arc<Prepared>,
    tls: Option<crate::tls::ServerTls>,
    conn: crate::plugin::TcpConnectionContext,
) -> io::Result<()> {
    let crate::plugin::TcpConnectionContext {
        ctx,
        peer,
        handshake,
        stop,
        force,
        ..
    } = conn;
    let deadline = Instant::now() + Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let acceptor = tls.ok_or_else(|| io::Error::other("AnyTLS 入口需要 TLS"))?;
    let (mut accepted, user, handshake) = match crate::fallback::accept_tls_with_fallback(
        stream,
        peer,
        &acceptor,
        prepared.fallbacks.as_slice(),
        &ctx,
        handshake,
        deadline,
        "AnyTLS 认证失败",
        async |recording| {
            let password = read_password(recording).await?;
            let auth = ctx.auth.snapshot();
            let users = auth
                .anytls(&prepared.tag)
                .map(|users| users.as_slice())
                .unwrap_or(&prepared.users);
            authenticate(&password, users)
                .map(str::to_owned)
                .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "AnyTLS 认证失败"))
        },
    )
    .await?
    {
        crate::fallback::TlsAuthOutcome::Authenticated {
            stream,
            value,
            handshake,
        } => (stream, value, handshake),
        crate::fallback::TlsAuthOutcome::Fallback => return Ok(()),
    };
    timeout_at(deadline, read_handshake_padding(&mut accepted))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "AnyTLS 认证超时"))??;
    drop(handshake);
    let (read, write) = accepted.into_split();
    session_split(
        read,
        write,
        SessionParams {
            tag: &prepared.tag,
            ctx: &ctx,
            scheme: &prepared.scheme,
            user,
            idle_session_timeout: prepared.idle_session_timeout,
            stop,
            force,
        },
    )
    .await
}

/// 读取 32 字节 `sha256(password)`。
async fn read_password<S: AsyncRead + Unpin>(io: &mut S) -> io::Result<[u8; PASSWORD_LEN]> {
    let mut password = [0u8; PASSWORD_LEN];
    io.read_exact(&mut password).await?;
    Ok(password)
}

/// 密码校验通过后再读取握手填充长度与填充，避免非 AnyTLS 探测包触发任意长度跳过。
async fn read_handshake_padding<S: AsyncRead + Unpin>(io: &mut S) -> io::Result<()> {
    let padding = io.read_u16().await? as usize;
    let mut buffer = [0u8; 1024];
    let mut remaining = padding;
    while remaining > 0 {
        let take = remaining.min(buffer.len());
        io.read_exact(&mut buffer[..take]).await?;
        remaining -= take;
    }
    Ok(())
}

/// 对所有预计算用户摘要执行常量时间比较，不因命中顺序提前返回。
/// 常量时间比对后返回命中的用户名；找不到返回 None。
fn authenticate<'a>(
    received: &[u8; PASSWORD_LEN],
    users: &'a [([u8; PASSWORD_LEN], String)],
) -> Option<&'a str> {
    let mut matched = 0u8;
    let mut index = 0usize;
    for (position, (digest, _)) in users.iter().enumerate() {
        let hit = digest.ct_eq(received).unwrap_u8();
        // 无分支常量时间记录首次命中位置，且始终遍历全部用户。
        let take = (hit & (matched ^ 1)) as usize;
        let mask = 0usize.wrapping_sub(take);
        index = (index & !mask) | (position & mask);
        matched |= hit;
    }
    (matched == 1).then(|| users[index].1.as_str())
}

struct SessionParams<'a> {
    tag: &'a str,
    ctx: &'a Arc<Context>,
    scheme: &'a super::anytls_padding::Scheme,
    user: String,
    idle_session_timeout: Option<Duration>,
    stop: CancellationToken,
    force: CancellationToken,
}

struct StreamParams {
    id: u32,
    tag: String,
    ctx: Arc<Context>,
    synack: bool,
    peer_closed: CancellationToken,
    user: String,
}

async fn session_split<R, W>(read: R, mut write: W, params: SessionParams<'_>) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut read = BufReader::with_capacity(32 * 1024, read);
    let (frames, mut outgoing) = mpsc::channel(32);
    let writer = params.ctx.children.spawn(async move {
        let _ = write_frames(&mut write, &mut outgoing).await;
    });
    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _writer_guard = AbortOnDrop(writer.abort_handle());
    let force = params.force.clone();
    let result = read_loop(&mut read, frames, params).await;
    if force.is_cancelled() {
        writer.abort();
    }
    let _ = writer.await;
    result
}

/// 每批最多合并的帧数。
///
/// 不设上限时一个快消费者会把所有排队帧合成一次巨大的写；`MAX_BATCH` 保证
/// 公平性，并让控制帧在有限个数据帧之后就能出队。
const MAX_WRITE_BATCH: usize = 16;
/// 单条满载 PSH 帧的总字节数（7 字节帧头 + 65535 字节负载 = 65542）。
const MAX_FRAME_LEN: usize = FRAME_OVERHEAD + MAX_PSH;
/// 小帧/短连接惰性 slab 起步容量（16 KiB），避免空闲会话或 4 KiB 短连接白占大块内存。
const SMALL_SLAB_SIZE: usize = 16 * 1024;
/// 大流上下行 `BytesMut` 分片池容量：精确容纳 2 个满载 PSH 帧（131,084 字节）。
/// 原 `128 * 1024 = 131,072` 比 2 个满帧少 12 字节，导致每发 1 帧 64 KiB 都触发重分配并钉住半块死空间。
const FRAME_SLAB_SIZE: usize = 2 * MAX_FRAME_LEN;

enum Outgoing {
    Frame(bytes::Bytes),
    Flush(oneshot::Sender<()>),
}

/// TCP 下行只在会话队列给出空位后切片写入共享 `BytesMut` 池，避免逐帧 `Vec` 分配。
struct PshWriter {
    id: u32,
    tx: PollSender<Outgoing>,
    ack: Option<oneshot::Receiver<()>>,
    on_fin: Option<CancellationToken>,
    slab: bytes::BytesMut,
    fin: bool,
    dirty: bool,
}

fn writer_closed() -> io::Error {
    io::ErrorKind::BrokenPipe.into()
}

impl PshWriter {
    fn new(id: u32, tx: mpsc::Sender<Outgoing>, on_fin: CancellationToken) -> Self {
        Self {
            id,
            tx: PollSender::new(tx),
            ack: None,
            on_fin: Some(on_fin),
            slab: bytes::BytesMut::new(),
            fin: false,
            dirty: false,
        }
    }
    fn reserve(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.tx.poll_reserve(cx).map_err(|_| writer_closed())
    }
    fn send(&mut self, item: Outgoing) -> io::Result<()> {
        self.tx.send_item(item).map_err(|_| writer_closed())
    }
    fn encode_psh(&mut self, payload: &[u8]) -> bytes::Bytes {
        use bytes::BufMut as _;
        let total = FRAME_OVERHEAD + payload.len();
        if self.slab.capacity() < total {
            let alloc = if total <= SMALL_SLAB_SIZE / 2 {
                SMALL_SLAB_SIZE
            } else {
                total.max(FRAME_SLAB_SIZE)
            };
            self.slab = bytes::BytesMut::with_capacity(alloc);
        }
        self.slab.put_u8(COMMAND_PSH);
        self.slab.put_u32(self.id);
        self.slab.put_u16(payload.len() as u16);
        self.slab.put_slice(payload);
        self.slab.split().freeze()
    }
}

impl AsyncWrite for PshWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.fin {
            return Poll::Ready(Err(writer_closed()));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.ack.is_some() {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        ready!(self.reserve(cx))?;
        let n = bytes.len().min(MAX_PSH);
        let frame = self.encode_psh(&bytes[..n]);
        self.send(Outgoing::Frame(frame))?;
        self.dirty = true;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.dirty {
            return Poll::Ready(Ok(()));
        }
        if self.ack.is_none() {
            ready!(self.reserve(cx))?;
            let (tx, rx) = oneshot::channel();
            self.send(Outgoing::Flush(tx))?;
            self.ack = Some(rx);
        }
        let ack = self.ack.as_mut().expect("已入队的 flush 屏障");
        let result = ready!(Pin::new(ack).poll(cx));
        self.ack = None;
        result.map_err(|_| writer_closed())?;
        self.dirty = false;
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if !self.fin {
            if self.ack.is_some() {
                ready!(self.as_mut().poll_flush(cx))?;
            }
            ready!(self.reserve(cx))?;
            let id = self.id;
            self.send(control(COMMAND_FIN, id, &[]))?;
            self.fin = true;
            self.dirty = true;
        }
        let result = ready!(self.as_mut().poll_flush(cx));
        // AnyTLS 线协议没有半关闭帧：服务端发出并刷出 COMMAND_FIN 后，对端立即整条关闭流且不再回送 FIN。
        // 立刻触发取消令牌，避免 `forward::relay` 无限等待客户端上行 EOF 导致上游 FD、缓冲与 streams 槽位泄漏。
        if let Some(done) = self.on_fin.take() {
            done.cancel();
        }
        Poll::Ready(result)
    }
}

/// 把排队中的帧写到下游。
///
/// 只合并**已经在队列里**的帧，绝不为凑批等待下一帧：队列空时立即写出。
/// 单帧时直接写出避免二次拷贝；多帧时复用持久化暂存区合并写入，
/// 帧按入队顺序拼接，所以 FIN / SYNACK 等控制帧不会被它前面的数据帧越过。
async fn write_frames<W>(write: &mut W, frames: &mut mpsc::Receiver<Outgoing>) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt as _;
    const MAX_RETAINED_CAP: usize = 256 * 1024;
    let mut batch: Vec<u8> = Vec::new();
    while let Some(first) = frames.recv().await {
        let first_frame = match first {
            Outgoing::Frame(frame) => frame,
            Outgoing::Flush(ack) => {
                // 每批末尾已经 flush；即使前面没有数据也要传播底层错误。
                write.flush().await?;
                let _ = ack.send(());
                continue;
            }
        };
        let mut barrier = None;
        let mut batched = false;
        for _ in 1..MAX_WRITE_BATCH {
            match frames.try_recv() {
                Ok(Outgoing::Frame(frame)) => {
                    if !batched {
                        batch.clear();
                        batch.extend_from_slice(&first_frame);
                        batched = true;
                    }
                    batch.extend_from_slice(&frame);
                }
                Ok(Outgoing::Flush(ack)) => {
                    barrier = Some(ack);
                    break;
                }
                Err(_) => break,
            }
        }
        if batched {
            write.write_all(&batch).await?;
            if batch.capacity() > MAX_RETAINED_CAP {
                batch = Vec::new();
            } else {
                batch.clear();
            }
        } else {
            write.write_all(&first_frame).await?;
        }
        write.flush().await?;
        if let Some(ack) = barrier {
            let _ = ack.send(());
        }
    }
    write.shutdown().await
}

/// 发送控制帧并防止对端停读 TCP 窗口导致 `read_loop` 无限阻塞。
/// 返回 `false` 表示已触发强制取消、用户吊销、超时或发送通道关闭。
async fn send_control_frame(
    frames: &mpsc::Sender<Outgoing>,
    frame: Outgoing,
    force: &CancellationToken,
    user_token: &CancellationToken,
    send_timeout: Duration,
) -> bool {
    tokio::select! {
        biased;
        _ = force.cancelled() => false,
        _ = user_token.cancelled() => false,
        result = tokio::time::timeout(send_timeout, frames.send(frame)) => {
            matches!(result, Ok(Ok(())))
        }
    }
}

async fn read_loop<R>(
    read: &mut BufReader<R>,
    frames: mpsc::Sender<Outgoing>,
    params: SessionParams<'_>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut tasks: JoinSet<()> = JoinSet::new();
    let result = read_loop_inner(read, frames, params, &mut tasks).await;
    crate::util::abort_and_join(&mut tasks).await;
    result
}

async fn read_loop_inner<R>(
    read: &mut BufReader<R>,
    frames: mpsc::Sender<Outgoing>,
    params: SessionParams<'_>,
    tasks: &mut JoinSet<()>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let SessionParams {
        tag,
        ctx,
        scheme,
        user,
        idle_session_timeout,
        stop,
        force,
    } = params;
    let mut streams: HashMap<u32, StreamHandle> = HashMap::new();
    let mut rx_slab = bytes::BytesMut::new();
    let mut settings_received = false;
    let mut peer_version = 0u32;
    let frame_timeout = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let stream_send_timeout = frame_timeout.min(STREAM_SEND_TIMEOUT);
    let user_token = ctx.user_sessions.token(tag, &user);
    loop {
        // 先用 cancel-safe 的 `BufReader::fill_buf()` 等到至少有帧头首字节到达，
        // 同时回收已结束子流任务、响应停机信号并在无活跃子流时执行 `idle_session_timeout`。
        // 真正进入 `read_header` 后不再被 select 取消，确保帧边界绝不错位。
        loop {
            while let Some(result) = tasks.try_join_next() {
                if result.is_err() {
                    return Err(io::Error::other("AnyTLS 流任务异常"));
                }
            }
            streams.retain(|_, handle| !handle.data.is_closed());
            if force.is_cancelled() || user_token.is_cancelled() {
                return Ok(());
            }
            if stop.is_cancelled() && streams.is_empty() && tasks.is_empty() {
                return Ok(());
            }
            if !read.buffer().is_empty() {
                break;
            }
            let idle = streams.is_empty() && tasks.is_empty();
            if idle && rx_slab.capacity() > SMALL_SLAB_SIZE {
                rx_slab = bytes::BytesMut::new();
            }
            tokio::select! {
                biased;
                _ = force.cancelled() => return Ok(()),
                _ = user_token.cancelled() => return Ok(()),
                _ = stop.cancelled(), if idle => return Ok(()),
                ready = read.fill_buf() => {
                    if ready?.is_empty() {
                        return Ok(());
                    }
                    break;
                }
                finished = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(_)) = finished {
                        return Err(io::Error::other("AnyTLS 流任务异常"));
                    }
                }
                _ = async {
                    match idle_session_timeout {
                        Some(duration) if idle => tokio::time::sleep(duration).await,
                        _ => std::future::pending().await,
                    }
                } => return Ok(()),
            }
        }
        // 首字节到达后限时完成帧头与帧体读取，防止发送 1 字节半帧永久绕过空闲超时。
        let header_timeout = idle_session_timeout
            .map(|idle| idle.min(frame_timeout))
            .unwrap_or(frame_timeout);
        let Some((command, id, length)) = (tokio::select! {
            biased;
            _ = force.cancelled() => return Ok(()),
            _ = user_token.cancelled() => return Ok(()),
            result = tokio::time::timeout(header_timeout, read_header(read)) => {
                result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "AnyTLS 帧头读取超时"))??
            }
        }) else {
            return Ok(());
        };
        match command {
            COMMAND_SYN => {
                skip_frame(read, length, frame_timeout).await?;
                if !settings_received {
                    let _ = send_control_frame(
                        &frames,
                        control(COMMAND_ALERT, 0, b"settings required"),
                        &force,
                        &user_token,
                        stream_send_timeout,
                    )
                    .await;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "AnyTLS 客户端未先发送 Settings",
                    ));
                }
                if stop.is_cancelled() {
                    if !send_control_frame(
                        &frames,
                        control(COMMAND_FIN, id, &[]),
                        &force,
                        &user_token,
                        stream_send_timeout,
                    )
                    .await
                    {
                        return Ok(());
                    }
                    continue;
                }
                if streams.contains_key(&id) {
                    continue;
                }
                streams.retain(|_, handle| !handle.data.is_closed());
                if streams.len() >= MAX_STREAMS {
                    if !send_control_frame(
                        &frames,
                        control(COMMAND_FIN, id, &[]),
                        &force,
                        &user_token,
                        stream_send_timeout,
                    )
                    .await
                    {
                        return Ok(());
                    }
                    continue;
                }
                let (data, incoming) = mpsc::channel(STREAM_BUFFER);
                let peer_closed = CancellationToken::new();
                streams.insert(
                    id,
                    StreamHandle {
                        data,
                        peer_closed: peer_closed.clone(),
                    },
                );
                let frames = frames.clone();
                let ctx = ctx.clone();
                let tag = tag.to_owned();
                let user = user.clone();
                // 上游 SYNACK 只在客户端声明了协议版本 2 及以上时发送。
                let synack = peer_version >= PROTOCOL_VERSION;
                let children = ctx.children.clone();
                tasks.spawn(children.track_future(async move {
                    let user_for_scope = user.clone();
                    forward::with_connection_user(
                        user_for_scope,
                        serve_stream(
                            incoming,
                            frames,
                            StreamParams {
                                id,
                                tag,
                                ctx,
                                synack,
                                peer_closed,
                                user,
                            },
                        ),
                    )
                    .await;
                }));
            }
            COMMAND_PSH => {
                // 上游 handlePush 对零长度 PSH 直接返回；跳过可避免地址解析任务
                // 在空块上空转。
                if length == 0 {
                    continue;
                }
                if rx_slab.capacity() < length {
                    let alloc = if length <= SMALL_SLAB_SIZE / 2 {
                        SMALL_SLAB_SIZE
                    } else {
                        length.max(2 * MAX_PSH)
                    };
                    rx_slab = bytes::BytesMut::with_capacity(alloc);
                }
                rx_slab.resize(length, 0);
                tokio::time::timeout(frame_timeout, read.read_exact(&mut rx_slab[..length]))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "AnyTLS 帧体读取超时")
                    })??;
                let payload = rx_slab.split().freeze();
                if let Some(sender) = streams.get(&id).map(|handle| handle.data.clone()) {
                    match sender.try_send(payload) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            streams.remove(&id);
                        }
                        Err(mpsc::error::TrySendError::Full(payload)) => {
                            tokio::select! {
                                biased;
                                _ = force.cancelled() => return Ok(()),
                                _ = user_token.cancelled() => return Ok(()),
                                sent = tokio::time::timeout(stream_send_timeout, sender.send(payload)) => {
                                    match sent {
                                        Ok(Ok(())) => {}
                                        Ok(Err(_)) => {
                                            streams.remove(&id);
                                        }
                                        Err(_) => {
                                            if let Some(handle) = streams.remove(&id) {
                                                handle.peer_closed.cancel();
                                            }
                                            // 尽力通知客户端关闭卡死流；使用 try_send 避免 frames 队列满反向死锁。
                                            let _ = frames.try_send(control(COMMAND_FIN, id, &[]));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            COMMAND_FIN => {
                skip_frame(read, length, frame_timeout).await?;
                // 上游 closeByPeer：FIN 关闭整条流且不再回送 FIN。取消令牌让
                // 桥接任务立即结束并释放上游连接。
                if let Some(handle) = streams.remove(&id) {
                    handle.peer_closed.cancel();
                }
            }
            COMMAND_SETTINGS => {
                let mut payload = vec![0u8; length];
                tokio::time::timeout(frame_timeout, read.read_exact(&mut payload))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "AnyTLS 帧体读取超时")
                    })??;
                if payload.is_empty() {
                    continue;
                }
                settings_received = true;
                // 上游 `recvLoop` 的 cmdSettings 分支：客户端只上报当前方案的
                // `padding-md5`，不会携带方案正文。md5 与服务端不一致（含缺失
                // 该键）时，在 ServerSettings 之前原样下发服务端方案。
                // 未识别的键（例如客户端自造的 padding-scheme）一律不参与比较，
                // 更不能把其内容当作方案回显。
                if settings_field(&payload, "padding-md5") != Some(scheme.md5())
                    && !send_control_frame(
                        &frames,
                        control(COMMAND_UPDATE_PADDING_SCHEME, 0, scheme.raw().as_bytes()),
                        &force,
                        &user_token,
                        stream_send_timeout,
                    )
                    .await
                {
                    return Ok(());
                }
                // 上游 `handleSettings`：解析失败或版本低于 2 时只记录，不回
                // ServerSettings；达到 2 才更新 peerVersion 并回 `v=2`。
                let version = settings_version(&payload);
                if version >= PROTOCOL_VERSION {
                    peer_version = version;
                    if !send_control_frame(
                        &frames,
                        control(COMMAND_SERVER_SETTINGS, 0, SERVER_SETTINGS),
                        &force,
                        &user_token,
                        stream_send_timeout,
                    )
                    .await
                    {
                        return Ok(());
                    }
                }
            }
            COMMAND_ALERT => {
                // 上游对零长度告警直接忽略；非空告警结束整个会话。
                if length == 0 {
                    continue;
                }
                skip_frame(read, length, frame_timeout).await?;
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "AnyTLS 对端发送告警",
                ));
            }
            // 填充帧：内容为占位零字节，直接丢弃即可。
            COMMAND_WASTE => {
                skip_frame(read, length, frame_timeout).await?;
            }
            // 上游服务端收到客户端发来的填充方案更新也只做丢弃。
            COMMAND_UPDATE_PADDING_SCHEME => {
                skip_frame(read, length, frame_timeout).await?;
            }
            COMMAND_HEART_REQUEST => {
                skip_frame(read, length, frame_timeout).await?;
                if !send_control_frame(
                    &frames,
                    control(COMMAND_HEART_RESPONSE, id, &[]),
                    &force,
                    &user_token,
                    stream_send_timeout,
                )
                .await
                {
                    return Ok(());
                }
            }
            _ => {
                skip_frame(read, length, frame_timeout).await?;
            }
        }
    }
}

/// 单个流：先读目标地址，拨号成功后再把剩余的上下行字节桥接到本地双工流。
async fn serve_stream(
    incoming: mpsc::Receiver<bytes::Bytes>,
    frames: mpsc::Sender<Outgoing>,
    params: StreamParams,
) {
    let StreamParams {
        id,
        tag,
        ctx,
        synack,
        peer_closed,
        user,
    } = params;
    let mut incoming = Incoming::new(incoming);
    let target_timeout = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let target = match tokio::time::timeout(target_timeout, read_target(&mut incoming)).await {
        Ok(Ok(target)) => target,
        Ok(Err(_)) | Err(_) => {
            // 上游 acceptStream 读取目标地址失败时走 HandshakeFailure：协议版本
            // >= 2 先回带错误文本的 SYNACK，再关闭流。
            if synack {
                let _ = frames
                    .send(control(COMMAND_SYNACK, id, b"invalid destination"))
                    .await;
            }
            // 对端已发 FIN 时不再回送 FIN（上游对已关闭的流 Close 为空操作）。
            if !peer_closed.is_cancelled() {
                let _ = frames.send(control(COMMAND_FIN, id, &[])).await;
            }
            return;
        }
    };
    // AnyTLS 没有原生 UDP 帧；协议层 UoT 目标在目标地址解析后分流。
    //
    // 这里**必须先做准入并保留已认证身份**。此前直接传 `None` 给 `udp::uot`，
    // 而 `admit_user(None)` 恒为真（`telemetry.rs` 的 `let Some(user) = user
    // else { return true }`），于是配额耗尽或已到期的账户仍能无限新建 UoT
    // 会话，且不计入用户统计——与 TCP 分支的准入不一致。
    if let Some(version) = crate::udp::uot_version(&target) {
        if !ctx.stats.admit_user(&tag, Some(user.as_str())) {
            if synack {
                let _ = frames
                    .send(control(COMMAND_SYNACK, id, b"unauthorized"))
                    .await;
            }
            if !peer_closed.is_cancelled() {
                let _ = frames.send(control(COMMAND_FIN, id, &[])).await;
            }
            return;
        }
        if synack {
            let _ = frames.send(control(COMMAND_SYNACK, id, &[])).await;
        }
        let (relay, bridge) =
            start_bridge(id, incoming, frames, peer_closed.clone(), &ctx.children);
        tokio::select! {
            _ = peer_closed.cancelled() => {}
            _ = crate::udp::uot(relay, ctx, tag, version, Some(user.as_str())) => {}
        }
        bridge.finish().await;
        return;
    }
    // 准入在拨号之前：到期账户不应触发 DNS 或上游连接。
    if !ctx.stats.admit_user(&tag, Some(user.as_str())) {
        if synack {
            let _ = frames
                .send(control(COMMAND_SYNACK, id, b"unauthorized"))
                .await;
        }
        if !peer_closed.is_cancelled() {
            let _ = frames.send(control(COMMAND_FIN, id, &[])).await;
        }
        return;
    }
    let upstream = match ctx.connect(&tag, &target).await {
        Ok(upstream) => upstream,
        Err(_) => {
            // 上游 HandshakeFailure 在协议版本 >= 2 时把错误文本放进 SYNACK，
            // 随后关闭流（即 FIN）。
            if synack {
                let _ = frames
                    .send(control(COMMAND_SYNACK, id, b"connect failed"))
                    .await;
            }
            if !peer_closed.is_cancelled() {
                let _ = frames.send(control(COMMAND_FIN, id, &[])).await;
            }
            return;
        }
    };
    // 上游 HandshakeSuccess：协议版本 >= 2 时发送空 SYNACK。
    if synack {
        let _ = frames.send(control(COMMAND_SYNACK, id, &[])).await;
    }

    let stream_closed = CancellationToken::new();
    let mut down = PshWriter::new(id, frames, stream_closed.clone());
    tokio::select! {
        biased;
        _ = peer_closed.cancelled() => {}
        _ = stream_closed.cancelled() => {}
        _ = async {
            // `Incoming` 直接实现 `AsyncRead`，省去每条流 64 KiB `simplex` 缓冲、
            // 额外 `copy_uplink` 任务派生以及一次上行内存拷贝。
            let relay = ctx.stats.count_user(&tag, Some(user.as_str()), tokio::io::join(incoming, &mut down));
            // 下行块对齐单帧负载上限 `MAX_PSH (65,535)` 而非 `RELAY_DOWNLINK (65,536)`：
            // 避免每读满 64 KiB 多出 1 字节被迫拆成「65535B + 1B」双帧，消除帧数翻倍与 slab 错位。
            let _ = forward::relay_sized(relay, upstream, ctx.stats.clone(), 32 * 1024, MAX_PSH).await;
            // relay 出错也关闭流；正常 EOF 已由 relay 的 shutdown 发过 FIN。
            let _ = down.shutdown().await;
        } => {}
    }
}

async fn copy_uplink(mut incoming: Incoming, mut write: impl AsyncWrite + Unpin) {
    if write.write_all(&incoming.take_rest()).await.is_err() {
        return;
    }
    while let Some(chunk) = incoming.recv().await {
        if write.write_all(&chunk).await.is_err() {
            return;
        }
    }
    let _ = write.shutdown().await;
}

/// UoT 保留原来的双向字节流桥。
fn start_bridge(
    id: u32,
    incoming: Incoming,
    frames: mpsc::Sender<Outgoing>,
    peer_closed: CancellationToken,
    children: &crate::forward::TaskTracker,
) -> (tokio::io::DuplexStream, Bridge) {
    let (relay, bridge) = tokio::io::duplex(BRIDGE_BUFFER);
    let (mut bridge_read, bridge_write) = tokio::io::split(bridge);
    let uplink = children.spawn(copy_uplink(incoming, bridge_write));
    let downlink = children.spawn(async move {
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            let read = tokio::select! {
                _ = peer_closed.cancelled() => return,
                result = bridge_read.read(&mut buffer) => result,
            };
            match read {
                Ok(0) | Err(_) => {
                    if !peer_closed.is_cancelled() {
                        let _ = frames.send(control(COMMAND_FIN, id, &[])).await;
                    }
                    return;
                }
                Ok(read) => {
                    if frames
                        .send(control(COMMAND_PSH, id, &buffer[..read]))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            }
        }
    });
    (relay, Bridge { uplink, downlink })
}

struct Bridge {
    uplink: tokio::task::JoinHandle<()>,
    downlink: tokio::task::JoinHandle<()>,
}
impl Bridge {
    async fn finish(mut self) {
        // 下行任务在读到EOF时负责发送FIN；强制取消由Drop回收两端。
        let _ = (&mut self.downlink).await;
        self.uplink.abort();
        let _ = (&mut self.uplink).await;
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.uplink.abort();
        self.downlink.abort();
    }
}

/// `COMMAND_SERVER_SETTINGS` 与其它控制帧共用的 7 字节头编码。
fn control(command: u8, id: u32, payload: &[u8]) -> Outgoing {
    Outgoing::Frame(bytes::Bytes::from(encode(command, id, payload)))
}

fn encode(command: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    // 上游 `writeFrame` 对超过 0xffff 的控制帧直接报错；本模块的调用点都远小于上限。
    debug_assert!(payload.len() <= usize::from(u16::MAX));
    let mut frame = Vec::with_capacity(FRAME_OVERHEAD + payload.len());
    frame.push(command);
    frame.extend_from_slice(&id.to_be_bytes());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

async fn read_header<R: AsyncRead + Unpin>(read: &mut R) -> io::Result<Option<(u8, u32, usize)>> {
    let mut header = [0u8; FRAME_OVERHEAD];
    let mut filled = 0;
    while filled < header.len() {
        let count = read.read(&mut header[filled..]).await?;
        if count == 0 {
            return if filled == 0 {
                Ok(None)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "AnyTLS 帧头不完整",
                ))
            };
        }
        filled += count;
    }
    let id = u32::from_be_bytes([header[1], header[2], header[3], header[4]]);
    let length = usize::from(u16::from_be_bytes([header[5], header[6]]));
    Ok(Some((header[0], id, length)))
}

async fn skip_frame<R: AsyncRead + Unpin>(
    read: &mut R,
    length: usize,
    frame_timeout: Duration,
) -> io::Result<()> {
    tokio::time::timeout(frame_timeout, skip(read, length))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "AnyTLS 帧体读取超时"))?
}

async fn skip<R: AsyncRead + Unpin>(read: &mut R, mut length: usize) -> io::Result<()> {
    let mut buffer = [0u8; 1024];
    while length > 0 {
        let take = length.min(buffer.len());
        read.read_exact(&mut buffer[..take]).await?;
        length -= take;
    }
    Ok(())
}

/// 读取 Settings 中最后一个 `key=value`；同键后出现的值覆盖前值（上游 StringMap）。
fn settings_field<'a>(payload: &'a [u8], key: &str) -> Option<&'a str> {
    std::str::from_utf8(payload)
        .ok()?
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(name, _)| *name == key)
        .map(|(_, value)| value)
        .next_back()
}

fn settings_version(payload: &[u8]) -> u32 {
    settings_field(payload, "v")
        .and_then(|value| value.trim().parse::<u32>().ok())
        .unwrap_or(0)
}

/// 计算与客户端 Settings `padding-md5` 同格式的小写十六进制 MD5。
#[cfg(test)]
fn padding_scheme_md5(scheme: &str) -> String {
    super::anytls_padding::md5_text(scheme)
}

/// 流开头的目标地址（SOCKS5 格式：类型、地址、端口）。
async fn read_target(incoming: &mut Incoming) -> io::Result<Target> {
    let host = match incoming.read_u8().await? {
        1 => {
            let mut octets = [0u8; 4];
            incoming.read_into(&mut octets).await?;
            Host::Ip(Ipv4Addr::from(octets).into())
        }
        4 => {
            let mut octets = [0u8; 16];
            incoming.read_into(&mut octets).await?;
            Host::Ip(Ipv6Addr::from(octets).into())
        }
        3 => {
            let length = usize::from(incoming.read_u8().await?);
            if length == 0 {
                return Err(invalid_target());
            }
            let mut bytes = [0u8; 255];
            let domain = &mut bytes[..length];
            incoming.read_into(domain).await?;
            if !domain.iter().all(u8::is_ascii_graphic) {
                return Err(invalid_target());
            }
            let domain = std::str::from_utf8(domain).map_err(|_| invalid_target())?;
            Host::Domain(domain.to_ascii_lowercase())
        }
        _ => return Err(invalid_target()),
    };
    let mut port = [0u8; 2];
    incoming.read_into(&mut port).await?;
    let port = u16::from_be_bytes(port);
    // UoT 魔数目标沿用 `port=0` 的约定；普通目标仍拒绝 0。
    let uot = matches!(&host, Host::Domain(domain) if crate::udp::is_uot_domain(domain));
    if port == 0 && !uot {
        return Err(invalid_target());
    }
    Ok(Target { host, port })
}

fn invalid_target() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "AnyTLS 目标地址无效")
}

/// 活跃流句柄：数据通道与“对端已关闭该流”的取消令牌。
///
/// 上游收到对端 FIN 后走 `closeByPeer`：整条流立即关闭且不再回送 FIN。
/// 取消令牌同时用于终止桥接、释放上游连接，并避免迟到的 FIN 误关复用流 ID 的新流。
struct StreamHandle {
    data: mpsc::Sender<bytes::Bytes>,
    peer_closed: CancellationToken,
}

/// 按需从 PSH 通道取字节，供目标地址解析使用；解析完成后的剩余字节直接经 `AsyncRead` 零拷贝交付。
struct Incoming {
    rx: mpsc::Receiver<bytes::Bytes>,
    buffer: Vec<u8>,
    offset: usize,
    current: bytes::Bytes,
}

impl Incoming {
    fn new(rx: mpsc::Receiver<bytes::Bytes>) -> Self {
        Self {
            rx,
            buffer: Vec::new(),
            offset: 0,
            current: bytes::Bytes::new(),
        }
    }

    fn available(&self) -> usize {
        self.buffer.len() - self.offset
    }

    async fn fill(&mut self, count: usize) -> io::Result<()> {
        while self.available() < count {
            match self.rx.recv().await {
                Some(chunk) => self.buffer.extend_from_slice(&chunk),
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "AnyTLS 流在目标地址前结束",
                    ));
                }
            }
        }
        Ok(())
    }

    async fn read_u8(&mut self) -> io::Result<u8> {
        self.fill(1).await?;
        let value = self.buffer[self.offset];
        self.offset += 1;
        Ok(value)
    }

    async fn read_into(&mut self, target: &mut [u8]) -> io::Result<()> {
        self.fill(target.len()).await?;
        let end = self.offset + target.len();
        target.copy_from_slice(&self.buffer[self.offset..end]);
        self.offset = end;
        Ok(())
    }

    fn take_rest(&mut self) -> Vec<u8> {
        let mut rest = self.buffer[self.offset..].to_vec();
        self.buffer.clear();
        self.offset = 0;
        if !self.current.is_empty() {
            rest.extend_from_slice(&self.current);
            self.current = bytes::Bytes::new();
        }
        rest
    }

    async fn recv(&mut self) -> Option<bytes::Bytes> {
        self.rx.recv().await
    }
}

impl AsyncRead for Incoming {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        use bytes::Buf as _;
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.offset < self.buffer.len() {
                let count = out.remaining().min(self.buffer.len() - self.offset);
                out.put_slice(&self.buffer[self.offset..self.offset + count]);
                self.offset += count;
                if self.offset == self.buffer.len() {
                    self.buffer.clear();
                    self.offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if !self.current.is_empty() {
                let count = out.remaining().min(self.current.len());
                out.put_slice(&self.current[..count]);
                self.current.advance(count);
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(mut chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let count = out.remaining().min(chunk.len());
                    out.put_slice(&chunk[..count]);
                    chunk.advance(count);
                    if !chunk.is_empty() {
                        self.current = chunk;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "anytls_tests.rs"]
mod tests;
