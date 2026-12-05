use std::collections::BTreeMap;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant as StdInstant};

use h2::RecvStream;
use h2::server::{Connection, SendResponse};
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::Instant;

/// 每个driver外层poll重置一次的共享IO预算；库内部重入只消耗、不重置。
#[derive(Clone)]
pub(super) struct IoBudget {
    frames: Arc<AtomicU64>,
    read: Arc<AtomicU64>,
    write: Arc<AtomicU64>,
}

const POLL_FRAMES: u64 = 32;
const POLL_BYTES: u64 = 65_536;

impl IoBudget {
    pub(super) fn new() -> Self {
        Self {
            frames: Arc::new(AtomicU64::new(POLL_FRAMES)),
            read: Arc::new(AtomicU64::new(POLL_BYTES)),
            write: Arc::new(AtomicU64::new(POLL_BYTES)),
        }
    }

    pub(super) fn reset(&self) {
        self.frames.store(POLL_FRAMES, Ordering::Relaxed);
        self.read.store(POLL_BYTES, Ordering::Relaxed);
        self.write.store(POLL_BYTES, Ordering::Relaxed);
    }

    fn frames_left(&self) -> bool {
        self.frames.load(Ordering::Relaxed) > 0
    }

    fn saturating_sub(counter: &AtomicU64, delta: u64) {
        let mut current = counter.load(Ordering::Relaxed);
        while let Err(next) = counter.compare_exchange_weak(
            current,
            current.saturating_sub(delta),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            current = next;
        }
    }

    fn take_frame(&self) {
        Self::saturating_sub(&self.frames, 1);
    }

    fn read_left(&self) -> usize {
        self.read.load(Ordering::Relaxed) as usize
    }

    fn take_read(&self, count: usize) {
        Self::saturating_sub(&self.read, count as u64);
    }

    fn write_left(&self) -> usize {
        self.write.load(Ordering::Relaxed) as usize
    }

    fn take_write(&self, count: usize) {
        Self::saturating_sub(&self.write, count as u64);
    }
}

/// 观察本端写出的SETTINGS ACK；D7要求确认完整输出后才释放物理握手许可。
pub(super) struct AckIo<S> {
    pub(super) inner: S,
    ack: watch::Sender<bool>,
    tail: Vec<u8>,
    /// ACK 已确认：之后不再拼接、扫描或分配，直接把底层结果返回。
    ///
    /// 这个观察器只负责确认首个 SETTINGS ACK 已经写出。握手结束后它仍
    /// 留在写路径上，此前每成功写一次就重建 `tail + payload` 并做一次
    /// 窗口扫描——实测按 16 KiB 写 1 GiB 会分配 131,072 次。
    done: bool,
}

impl<S> AckIo<S> {
    pub(super) fn new(inner: S, ack: watch::Sender<bool>) -> Self {
        Self {
            inner,
            ack,
            tail: Vec::new(),
            done: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AckIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AckIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        if this.done {
            // 已确认过 ACK：这一步之后的每次写都只是普通数据。
            return Poll::Ready(Ok(written));
        }
        const ACK: [u8; 9] = [0, 0, 0, 4, 1, 0, 0, 0, 0];
        // ACK 可能跨两次短写，所以要把上次的尾巴和本次数据接起来看。
        // 只在确认之前做：`done` 置位后不再进入这段。
        let window = [this.tail.as_slice(), &buf[..written]].concat();
        if window.windows(ACK.len()).any(|part| part == ACK) {
            this.ack.send_replace(true);
            this.done = true;
            this.tail.clear();
            return Poll::Ready(Ok(written));
        }
        let keep = ACK.len() - 1;
        this.tail.clear();
        if window.len() > keep {
            this.tail.extend_from_slice(&window[window.len() - keep..]);
        } else {
            this.tail.extend_from_slice(&window);
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const PREFACE: usize = 24;
const MAX_FRAME_PAYLOAD: usize = 16_384;
const MAX_HEAD_BLOCK_BYTES: usize = 16_384;
const MAX_HEAD_BLOCK_FRAMES: usize = 8;
pub(super) const MAX_CONTROL_PER_SECOND: u32 = 256;
pub(super) const END_HEADERS: u8 = 0x4;

struct HeadBlock {
    stream: u32,
    deadline: StdInstant,
    frames: usize,
    bytes: usize,
}

/// 客户端方向的9字节帧头护栏：拒绝超过16384的声明长度并跟踪payload剩余。
/// 真正的HPACK/窗口/状态机仍由h2完成，本层只做结构上限、期限与调度预算。
pub(super) struct FrameGuard<S> {
    inner: S,
    buffer: Vec<u8>,
    offset: usize,
    preface: usize,
    header: [u8; 9],
    pub(super) header_len: usize,
    pub(super) payload_remaining: usize,
    budget: IoBudget,
    heads: Arc<Mutex<BTreeMap<u32, StdInstant>>>,
    head_limit: usize,
    head_block: Option<HeadBlock>,
    partial_since: Option<StdInstant>,
    control_window: StdInstant,
    control_count: u32,
    duration: Duration,
    /// 当前不完整帧头/头块的绝对期限，供driver独立计时，不依赖下一次IO。
    deadlines: Arc<Mutex<Option<StdInstant>>>,
}

impl<S> FrameGuard<S> {
    pub(super) fn new(
        inner: S,
        budget: IoBudget,
        heads: Arc<Mutex<BTreeMap<u32, StdInstant>>>,
        duration: Duration,
        head_limit: usize,
        deadlines: Arc<Mutex<Option<StdInstant>>>,
    ) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
            offset: 0,
            preface: PREFACE,
            header: [0; 9],
            header_len: 0,
            payload_remaining: 0,
            budget,
            heads,
            head_limit,
            head_block: None,
            partial_since: None,
            control_window: StdInstant::now(),
            control_count: 0,
            duration,
            deadlines,
        }
    }

    /// 把当前最近的结构期限交给driver；完成或清空时移除。
    /// 预算表中毒后失败关闭：不再记录期限，由调用方中止该连接。
    fn refresh_deadline(&self) -> io::Result<()> {
        let next = self
            .partial_since
            .map(|started| started + self.duration)
            .into_iter()
            .chain(self.head_block.as_ref().map(|head| head.deadline))
            .min();
        *self
            .deadlines
            .lock()
            .map_err(|_| io::Error::other("gRPC 期限预算表不可用"))? = next;
        Ok(())
    }

    pub(super) fn validate(&mut self, mut data: &[u8]) -> io::Result<()> {
        let now = StdInstant::now();
        if self
            .partial_since
            .is_some_and(|since| now.duration_since(since) > self.duration)
        {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "gRPC h2帧头组装超过绝对期限",
            ));
        }
        while !data.is_empty() {
            if self.preface > 0 {
                let take = self.preface.min(data.len());
                self.preface -= take;
                data = &data[take..];
                continue;
            }
            if self.payload_remaining == 0 && self.header_len < 9 {
                if self.header_len == 0 {
                    self.partial_since = Some(now);
                }
                let take = (9 - self.header_len).min(data.len());
                self.header[self.header_len..self.header_len + take].copy_from_slice(&data[..take]);
                self.header_len += take;
                data = &data[take..];
                if self.header_len == 9 {
                    let started = self.partial_since.take().unwrap_or(now);
                    let length = (u32::from(self.header[0]) << 16
                        | u32::from(self.header[1]) << 8
                        | u32::from(self.header[2])) as usize;
                    if length > MAX_FRAME_PAYLOAD {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "gRPC h2帧声明长度超过16384",
                        ));
                    }
                    let kind = self.header[3];
                    let flags = self.header[4];
                    let stream = u32::from_be_bytes([
                        self.header[5],
                        self.header[6],
                        self.header[7],
                        self.header[8],
                    ]) & 0x7fff_ffff;
                    self.budget.take_frame();
                    self.observe_frame(now, started, kind, flags, stream, length)?;
                    self.payload_remaining = length;
                    self.header_len = 0;
                }
                continue;
            }
            let take = self.payload_remaining.min(data.len());
            self.payload_remaining -= take;
            data = &data[take..];
        }
        self.refresh_deadline()?;
        Ok(())
    }

    fn observe_frame(
        &mut self,
        now: StdInstant,
        started: StdInstant,
        kind: u8,
        flags: u8,
        stream: u32,
        length: usize,
    ) -> io::Result<()> {
        match kind {
            0x1 => {
                if self.head_block.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "gRPC h2头块被新HEADERS交错",
                    ));
                }
                let mut heads = self
                    .heads
                    .lock()
                    .map_err(|_| io::Error::other("gRPC stream 预算表不可用"))?;
                if heads.len() >= self.head_limit && !heads.contains_key(&stream) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "gRPC h2 stream起点记录超限",
                    ));
                }
                heads.entry(stream).or_insert(started);
                drop(heads);
                self.head_block = Some(HeadBlock {
                    stream,
                    deadline: started + self.duration,
                    frames: 1,
                    bytes: length,
                });
                self.check_head(now)?;
                if flags & END_HEADERS != 0 {
                    self.head_block = None;
                }
            }
            0x9 => {
                let Some(head) = self.head_block.as_mut() else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "gRPC h2 CONTINUATION没有对应头块",
                    ));
                };
                if head.stream != stream {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "gRPC h2 CONTINUATION跨stream交错",
                    ));
                }
                head.frames += 1;
                head.bytes += length;
                self.check_head(now)?;
                if flags & END_HEADERS != 0 {
                    self.head_block = None;
                }
            }
            _ => {
                if self.head_block.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "gRPC h2头块期间出现其他帧",
                    ));
                }
                if !matches!(kind, 0x0 | 0x1 | 0x9) {
                    if now.duration_since(self.control_window) >= Duration::from_secs(1) {
                        self.control_window = now;
                        self.control_count = 0;
                    }
                    self.control_count += 1;
                    if self.control_count > MAX_CONTROL_PER_SECOND {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "gRPC h2控制帧频率超限",
                        ));
                    }
                }
                if kind == 0x3 {
                    crate::sync::locked(&self.heads).remove(&stream);
                }
            }
        }
        Ok(())
    }

    fn check_head(&self, now: StdInstant) -> io::Result<()> {
        let Some(head) = self.head_block.as_ref() else {
            return Ok(());
        };
        if head.bytes > MAX_HEAD_BLOCK_BYTES || head.frames > MAX_HEAD_BLOCK_FRAMES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC h2头块超过16384字节或8帧",
            ));
        }
        if now > head.deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "gRPC h2头块组装超过绝对期限",
            ));
        }
        Ok(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FrameGuard<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.offset == this.buffer.len() {
            this.buffer.clear();
            this.offset = 0;
            if !this.budget.frames_left() || this.budget.read_left() == 0 {
                // 预算耗尽：先自唤醒让出driver，下一轮外层poll重置预算。
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let limit = this.budget.read_left().min(MAX_FRAME_PAYLOAD);
            let mut staging = [0u8; MAX_FRAME_PAYLOAD];
            let mut read = ReadBuf::new(&mut staging[..limit]);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            let filled = read.filled().len();
            if filled == 0 {
                return Poll::Ready(Ok(()));
            }
            this.budget.take_read(filled);
            this.validate(&staging[..filled])?;
            this.buffer.extend_from_slice(&staging[..filled]);
            if !this.budget.frames_left() || this.budget.read_left() == 0 {
                cx.waker().wake_by_ref();
            }
        }
        let take = buf.remaining().min(this.buffer.len() - this.offset);
        buf.put_slice(&this.buffer[this.offset..this.offset + take]);
        this.offset += take;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FrameGuard<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let allowed = this.budget.write_left();
        if allowed == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let take = allowed.min(buf.len());
        let written = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &buf[..take]))?;
        this.budget.take_write(written);
        if this.budget.write_left() == 0 {
            cx.waker().wake_by_ref();
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(super) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub(super) type ServerConnection = Connection<FrameGuard<Box<dyn Io>>, bytes::Bytes>;

/// 每轮driver外层poll重置一次共享IO预算；h2内部重入不重置。
pub(super) async fn accept_budgeted(
    connection: &mut ServerConnection,
    budget: &IoBudget,
) -> Option<Result<(Request<RecvStream>, SendResponse<bytes::Bytes>), h2::Error>> {
    poll_fn(|cx| {
        budget.reset();
        connection.poll_accept(cx)
    })
    .await
}

/// 独立poll最近的结构期限；没有不完整帧头/头块时保持Pending。
/// 预算表中毒时立即返回错误，由 select 分支失败关闭。
pub(super) async fn structure_deadline(
    deadlines: &Arc<Mutex<Option<StdInstant>>>,
) -> io::Result<()> {
    let next = *deadlines
        .lock()
        .map_err(|_| io::Error::other("gRPC 期限预算表不可用"))?;
    match next {
        Some(at) => {
            tokio::time::sleep_until(Instant::from_std(at)).await;
            Ok(())
        }
        None => std::future::pending().await,
    }
}
