//! mKCP 出站：在独立 UDP 套接字上承载一条限定对端的可靠 KCP 流。
//!
//! 每条流绑定独立端口、生成随机非零 `conv`；协议、重传和密码全部复用
//! `transport::kcp`。收包与 driver 是同一任务中的两个 future，任一方退出都会
//! 回收另一方。取消时给现有 driver 一段发送 Terminate 的有界宽限期；Drop
//! 只发出取消信号，不派生清理任务。运行时应使用 `connect_tracked` 接入
//! `Context.children`，普通 `connect` 保留相同的连接所有权与回收行为。

use std::{
    future::Future,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use crate::forward::TaskTracker;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::{mpsc, mpsc::error::TrySendError},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use super::kcp::{
    Prepared,
    conn::{Driver, KcpStream, start},
    segment::{ACK_LIMIT, COMMAND_PING, COMMAND_TERMINATE, DATA_OVERHEAD, Segment, parse},
};

/// 足以容纳完整 UDP 报文；不能按 MSS 截短，driver 可能合并多个分段。
const UDP_BUFFER: usize = 65_536;
/// 队列满时丢包，由已有 KCP 重传机制恢复。
const RX_QUEUE: usize = 256;
/// 取消后允许 driver 发送 Terminate；超时直接丢弃其 future，释放 socket。
const CLOSE_GRACE: Duration = Duration::from_secs(1);
/// 显式关闭的额外保险；取消关闭 future 不会取走任务句柄。
#[cfg(test)]
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct Client {
    prepared: Arc<Prepared>,
}

impl Client {
    pub(crate) fn new(prepared: Arc<Prepared>) -> Self {
        Self { prepared }
    }

    /// 绑定同族本地地址并限定收包对端；不代表对端已经应答或认证成功。
    #[cfg(test)]
    pub(crate) async fn connect(&self, peer: SocketAddr) -> io::Result<KcpClientStream> {
        self.connect_tracked(peer, TaskTracker::new()).await
    }

    /// 与 `connect` 相同，但把整个连接任务纳入调用方的子任务跟踪器。
    ///
    /// 所有可能失败的异步初始化都发生在 spawn 之前；spawn 后没有 await，
    /// 因此取消建连不会留下没有流所有者的后台任务。
    pub(crate) async fn connect_tracked(
        &self,
        peer: SocketAddr,
        tasks: TaskTracker,
    ) -> io::Result<KcpClientStream> {
        let socket = Arc::new(UdpSocket::bind(local_addr(peer)).await?);
        // 保持未连接 socket：Driver 复用 send_to，receive_loop 显式校验来源。
        let conv = random_conv()?;
        let (stream, shared, wake) = start(&self.prepared);
        let stop = CancellationToken::new();
        let lifecycle = Arc::new(Lifecycle::default());
        let (sender, receiver) = mpsc::channel(RX_QUEUE);
        let receive = receive_loop(
            socket.clone(),
            peer,
            self.prepared.clone(),
            conv,
            sender,
            stop.clone(),
        );
        let driver = Driver {
            socket,
            dest: peer,
            mask: self.prepared.mask.clone(),
            conv,
            prepared: self.prepared.clone(),
            rx: receiver,
            stop: stop.clone(),
            on_exit: None,
        };
        // 在 spawn 前构造守卫，即使任务在首次 poll 前被取消也能发布结束状态。
        let completion = Completion {
            stop: stop.clone(),
            lifecycle: lifecycle.clone(),
            normal: false,
        };
        let task = tasks.spawn(async move {
            let mut completion = completion;
            run_connection(
                driver.run(shared, wake),
                receive,
                &completion.stop,
                &completion.lifecycle,
            )
            .await;
            completion.normal = true;
        });

        Ok(KcpClientStream {
            inner: stream,
            stop,
            lifecycle,
            task: Some(task),
        })
    }
}

/// 正常结束时允许读完内层缓冲；失败则所有后续操作持续返回首个错误。
#[derive(Default)]
struct Lifecycle {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    error: Option<io::Error>,
    finished: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Lifecycle {
    #[cfg(test)]
    fn error(&self) -> Option<io::Error> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        copy_error(&state.error)
    }

    /// 注册与检查共用一把锁，避免任务退出与外层 poll 之间丢失唤醒。
    fn poll_state(&self, cx: &Context<'_>, reading: bool) -> io::Result<bool> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(error) = copy_error(&state.error) {
            return Err(error);
        }
        let waker = if reading {
            &mut state.reader
        } else {
            &mut state.writer
        };
        if !waker
            .as_ref()
            .is_some_and(|waker| waker.will_wake(cx.waker()))
        {
            *waker = Some(cx.waker().clone());
        }
        Ok(state.finished)
    }

    fn fail(&self, error: io::Error) {
        let (reader, writer) = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            if state.error.is_none() {
                state.error = Some(error);
            }
            (state.reader.take(), state.writer.take())
        };
        wake(reader, writer);
    }

    fn finish(&self) {
        let (reader, writer) = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.finished = true;
            (state.reader.take(), state.writer.take())
        };
        wake(reader, writer);
    }
}

fn copy_error(error: &Option<io::Error>) -> Option<io::Error> {
    error
        .as_ref()
        .map(|error| io::Error::new(error.kind(), error.to_string()))
}

fn wake(reader: Option<Waker>, writer: Option<Waker>) {
    if let Some(waker) = reader {
        waker.wake();
    }
    if let Some(waker) = writer {
        waker.wake();
    }
}

/// 任务 panic/abort 时，内层 Shared 未必被 driver.close 更新，必须单独唤醒流。
struct Completion {
    stop: CancellationToken,
    lifecycle: Arc<Lifecycle>,
    normal: bool,
}

impl Drop for Completion {
    fn drop(&mut self) {
        self.stop.cancel();
        if !self.normal {
            self.lifecycle
                .fail(io::Error::other("mKCP 连接任务被取消或异常退出"));
        }
        self.lifecycle.finish();
    }
}

/// 不再 spawn driver 或 receiver：丢弃本任务就能释放两者及全部 socket 引用。
async fn run_connection(
    driver: impl Future<Output = ()>,
    receive: impl Future<Output = io::Result<()>>,
    stop: &CancellationToken,
    lifecycle: &Lifecycle,
) {
    let mut driver = Box::pin(driver);
    let mut receive = Box::pin(receive);
    let driver_done = tokio::select! {
        biased;
        _ = stop.cancelled() => false,
        _ = &mut driver => true,
        result = &mut receive => {
            match result {
                Err(error) => lifecycle.fail(error),
                Ok(()) if !stop.is_cancelled() => {
                    lifecycle.fail(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mKCP 收包通道意外关闭",
                    ));
                }
                Ok(()) => {}
            }
            false
        }
    };
    stop.cancel();
    // Driver 自然结束时也立即丢弃 recv future，不依赖下一份报文才能回收。
    drop(receive);
    if !driver_done && timeout(CLOSE_GRACE, &mut driver).await.is_err() {
        lifecycle.fail(io::Error::new(io::ErrorKind::TimedOut, "mKCP 驱动关闭超时"));
    }
    // 超时会在此直接丢弃 driver future，包括卡在 send_to 的关闭发送。
}

pub(crate) struct KcpClientStream {
    inner: KcpStream,
    stop: CancellationToken,
    lifecycle: Arc<Lifecycle>,
    /// 仅测试的 `shutdown()` 会等待该句柄；生产 Drop 只取消 `stop`，
    /// 任务由 `TaskTracker` 跟踪。保留句柄以便测试观察回收。
    #[cfg_attr(not(test), allow(dead_code))]
    task: Option<JoinHandle<()>>,
}

impl KcpClientStream {
    /// 完整关闭而非半关闭：取消收包，让 driver 尽力发送 Terminate 并等待回收。
    ///
    /// 取消此方法的 future 后句柄仍在流中，可再次等待；Drop 仍会发出取消。
    /// 首个失败保留在生命周期中，重复关闭也不会把失败变成成功。
    #[cfg(test)]
    pub(crate) async fn shutdown(&mut self) -> io::Result<()> {
        self.stop.cancel();
        if let Some(task) = self.task.as_mut() {
            match timeout(SHUTDOWN_TIMEOUT, &mut *task).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => self
                    .lifecycle
                    .fail(io::Error::other(format!("mKCP 连接任务退出失败: {error}"))),
                Err(_) => {
                    self.lifecycle.fail(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "mKCP 连接任务回收超时",
                    ));
                    task.abort();
                    let _ = task.await;
                }
            }
        }
        self.task.take();
        match self.lifecycle.error().or_else(|| self.inner.error()) {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl AsyncRead for KcpClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let finished = match this.lifecycle.poll_state(cx, true) {
            Ok(finished) => finished,
            Err(error) => return Poll::Ready(Err(error)),
        };
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            // 正常退出仍先读完已交付的字节；没有 driver 后不能再永久 Pending。
            Poll::Pending if finished => Poll::Ready(Ok(())),
            result => result,
        }
    }
}

impl AsyncWrite for KcpClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let finished = match this.lifecycle.poll_state(cx, false) {
            Ok(finished) => finished,
            Err(error) => return Poll::Ready(Err(error)),
        };
        if let Some(error) = this.inner.error() {
            return Poll::Ready(Err(error));
        }
        if finished || this.stop.is_cancelled() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mKCP 会话已关闭",
            )));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.lifecycle.poll_state(cx, false) {
            return Poll::Ready(Err(error));
        }
        // 与 KcpStream 一致：通知 driver 刷新即可，不额外等待对端 ACK。
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Err(error) = this.lifecycle.poll_state(cx, false) {
            return Poll::Ready(Err(error));
        }
        // 保留 KcpStream 的关闭/排空流程，不把 AsyncWrite 关闭改成立即取消。
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl Drop for KcpClientStream {
    fn drop(&mut self) {
        // 任务已在建连时创建（可被 Context.children 跟踪），Drop 不创建新任务。
        self.stop.cancel();
    }
}

fn local_addr(peer: SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
    } else {
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
    }
}

fn random_conv() -> io::Result<u16> {
    loop {
        let mut bytes = [0u8; 2];
        aws_lc_rs::rand::fill(&mut bytes).map_err(|_| io::Error::other("mKCP 无法生成会话号"))?;
        let conv = u16::from_be_bytes(bytes);
        if conv != 0 {
            return Ok(conv);
        }
    }
}

async fn receive_loop(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    prepared: Arc<Prepared>,
    conv: u16,
    sender: mpsc::Sender<Vec<Segment>>,
    stop: CancellationToken,
) -> io::Result<()> {
    let mut buffer = vec![0u8; UDP_BUFFER];
    let overhead = prepared
        .mask
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .overhead();
    // MTU 描述 KCP 明文层；外层混淆/认证开销额外占用 UDP 载荷。
    let udp_limit = prepared.mtu.saturating_add(overhead).min(65_507);
    loop {
        let received = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            _ = sender.closed() => return Ok(()),
            received = socket.recv_from(&mut buffer) => received,
        };
        let (length, source) = match received {
            Ok(received) => received,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!("mKCP 收包失败: {error}"),
                ));
            }
        };
        // socket 保持未连接以复用 Driver::send_to；来源不匹配时甚至不解码掩码。
        if source != peer || length == 0 || length > udp_limit {
            continue;
        }
        let decoded = prepared
            .mask
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .decode(&buffer[..length]);
        let Some(payload) = decoded else { continue };
        let Some(segments) = checked_segments(&payload, conv, prepared.mss) else {
            continue;
        };
        match sender.try_send(segments) {
            Ok(()) | Err(TrySendError::Full(_)) => {}
            Err(TrySendError::Closed(_)) => return Ok(()),
        }
    }
}

/// 复用解析器，但不接收其“有效前缀”：任何尾部截断、未知命令、混合 conv、
/// 保留 option 位、超长数据/ACK 都导致整份报文丢弃，控制段也不能例外。
fn checked_segments(payload: &[u8], conv: u16, mss: usize) -> Option<Vec<Segment>> {
    let segments = parse(payload);
    if segments.is_empty() {
        return None;
    }
    let mut consumed = 0;
    for segment in &segments {
        if segment.conv() != conv {
            return None;
        }
        let (option, length) = match segment {
            Segment::Data(data) if data.payload.len() <= mss => {
                (data.option, DATA_OVERHEAD + data.payload.len())
            }
            Segment::Ack(ack) if ack.numbers.len() <= ACK_LIMIT => {
                (ack.option, 17 + ack.numbers.len() * 4)
            }
            Segment::Cmd(cmd) if matches!(cmd.command, COMMAND_PING | COMMAND_TERMINATE) => {
                (cmd.option, 16)
            }
            _ => return None,
        };
        if option & !1 != 0 {
            return None;
        }
        consumed += length;
    }
    (consumed == payload.len()).then_some(segments)
}

#[cfg(test)]
#[path = "kcp_client_tests.rs"]
mod tests;
