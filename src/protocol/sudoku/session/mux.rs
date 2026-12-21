//! Sudoku Multiplex 多路复用（9B 帧头：`[type:1B][streamID:u32 BE][len:u32 BE]`）。

use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    task::{Context as TaskContext, Poll},
};

use futures_util::task::AtomicWaker;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, mpsc},
    task::{AbortHandle, JoinSet},
};
use tokio_util::sync::{CancellationToken, PollSender};

use super::{decode_address, encode_address};
use crate::{forward::Context, session::Target};

pub(crate) const MUX_FRAME_OPEN: u8 = 0x01;
pub(crate) const MUX_FRAME_DATA: u8 = 0x02;
pub(crate) const MUX_FRAME_CLOSE: u8 = 0x03;
pub(crate) const MUX_FRAME_RESET: u8 = 0x04;
pub(crate) const MUX_FRAME_PING: u8 = 0x05;
pub(crate) const MUX_FRAME_PONG: u8 = 0x06;
const MUX_HEADER_SIZE: usize = 9;
const MUX_MAX_FRAME_SIZE: usize = 256 * 1024;
const MUX_MAX_DATA_PAYLOAD: usize = 32_744;
const MUX_COALESCE_MAX_BYTES: usize = 65_507;
const MUX_MAX_QUEUED_PER_STREAM: usize = 4 * 1024 * 1024;
// 对端发送 CLOSE 后（可能是半关闭，也可能是 Mihomo 式的整条流关闭），
// 允许继续回写的有界预算：正常半关闭响应可完成，已丢弃流不会再无限灌入共享会话。
const MUX_POST_CLOSE_WRITE_LIMIT: usize = 8 * 1024 * 1024;

type MuxOutFrame = (u8, u32, Vec<u8>);
type MuxMap = Arc<Mutex<HashMap<u32, Arc<MuxStreamState>>>>;
type MuxAcceptRx = mpsc::Receiver<(MuxStream, Vec<u8>)>;

#[inline]
fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn send_reset_and_close(tx: &mpsc::Sender<MuxOutFrame>, sid: u32, reason: &[u8]) {
    let _ = tx.try_send((MUX_FRAME_RESET, sid, reason.to_vec()));
    let _ = tx.try_send((MUX_FRAME_CLOSE, sid, Vec::new()));
}

fn close_all_streams(streams: &MuxMap, closed: &AtomicBool, notify: &Notify) {
    closed.store(true, Ordering::Release);
    let all: Vec<_> = lock_unpoisoned(streams).drain().map(|(_, s)| s).collect();
    for st in all {
        st.mark_remote_closed(true);
    }
    notify.notify_waiters();
}

pub(crate) struct MuxSession {
    write_tx: mpsc::Sender<MuxOutFrame>,
    streams: MuxMap,
    next_id: AtomicU32,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
    cancel: CancellationToken,
    reader_abort: AbortHandle,
    writer_abort: AbortHandle,
}

impl Drop for MuxSession {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.reader_abort.abort();
        self.writer_abort.abort();
    }
}

struct MuxStreamState {
    buf: Mutex<MuxQueue>,
    read_waker: AtomicWaker,
    write_waker: AtomicWaker,
}

#[derive(Default)]
struct MuxQueue {
    chunks: VecDeque<Vec<u8>>,
    offset: usize,
    queued_bytes: usize,
    remote_closed: bool,
    local_closed: bool,
    reset: bool,
    post_close_write_budget: Option<usize>,
}

impl MuxStreamState {
    fn new() -> Self {
        Self {
            buf: Mutex::new(MuxQueue::default()),
            read_waker: AtomicWaker::new(),
            write_waker: AtomicWaker::new(),
        }
    }

    fn enqueue(&self, data: Vec<u8>) -> Result<(), ()> {
        let res = {
            let mut q = lock_unpoisoned(&self.buf);
            if q.local_closed || q.remote_closed || q.reset {
                return Ok(());
            }
            if q.queued_bytes.saturating_add(data.len()) > MUX_MAX_QUEUED_PER_STREAM {
                q.reset = true;
                Err(())
            } else {
                q.queued_bytes += data.len();
                q.chunks.push_back(data);
                Ok(())
            }
        };
        self.read_waker.wake();
        res
    }

    fn mark_remote_closed(&self, reset: bool) {
        {
            let mut q = lock_unpoisoned(&self.buf);
            if reset {
                q.reset = true;
            } else if q.post_close_write_budget.is_none() {
                q.post_close_write_budget = Some(MUX_POST_CLOSE_WRITE_LIMIT);
            }
            q.remote_closed = true;
        }
        self.read_waker.wake();
        self.write_waker.wake();
    }
}

pub(crate) struct MuxStream {
    id: u32,
    state: Arc<MuxStreamState>,
    write_tx: PollSender<MuxOutFrame>,
    close_tx: mpsc::Sender<MuxOutFrame>,
    streams: MuxMap,
    local_write_closed: bool,
}

impl MuxStream {
    fn new(
        id: u32,
        state: Arc<MuxStreamState>,
        write_tx: mpsc::Sender<MuxOutFrame>,
        streams: MuxMap,
    ) -> Self {
        Self {
            id,
            state,
            write_tx: PollSender::new(write_tx.clone()),
            close_tx: write_tx,
            streams,
            local_write_closed: false,
        }
    }

    fn id(&self) -> u32 {
        self.id
    }

    fn poll_drain_queue(&self, buf: &mut ReadBuf<'_>) -> Option<io::Result<()>> {
        let mut q = lock_unpoisoned(&self.state.buf);
        if let Some(front) = q.chunks.front() {
            let avail = &front[q.offset..];
            let take = buf.remaining().min(avail.len());
            buf.put_slice(&avail[..take]);
            let front_len = front.len();
            q.offset += take;
            q.queued_bytes = q.queued_bytes.saturating_sub(take);
            if q.offset >= front_len {
                q.chunks.pop_front();
                q.offset = 0;
            }
            return Some(Ok(()));
        }
        if q.reset {
            return Some(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "mux stream reset",
            )));
        }
        if q.remote_closed || q.local_closed {
            return Some(Ok(()));
        }
        None
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(res) = this.poll_drain_queue(buf) {
            return Poll::Ready(res);
        }
        this.state.read_waker.register(cx.waker());
        if let Some(res) = this.poll_drain_queue(buf) {
            return Poll::Ready(res);
        }
        Poll::Pending
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if lock_unpoisoned(&this.state.buf).reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "mux stream reset",
            )));
        }
        if this.local_write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.state.write_waker.register(cx.waker());
        let budget = {
            let q = lock_unpoisoned(&this.state.buf);
            if q.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "mux stream reset",
                )));
            }
            q.post_close_write_budget
        };
        if budget == Some(0) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "mux stream closed by peer",
            )));
        }
        if std::task::ready!(this.write_tx.poll_reserve(cx)).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            )));
        }
        let max_chunk = buf.len().min(MUX_MAX_DATA_PAYLOAD);
        let chunk_len = budget.map_or(max_chunk, |remaining| max_chunk.min(remaining));
        let chunk = &buf[..chunk_len];
        if this
            .write_tx
            .send_item((MUX_FRAME_DATA, this.id, chunk.to_vec()))
            .is_err()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            )));
        }
        if budget.is_some() {
            let mut q = lock_unpoisoned(&this.state.buf);
            if let Some(remaining) = q.post_close_write_budget.as_mut() {
                *remaining = remaining.saturating_sub(chunk_len);
            }
        }
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.local_write_closed {
            match this.write_tx.poll_reserve(cx) {
                Poll::Ready(Ok(())) => {
                    this.local_write_closed = true;
                    let _ = this
                        .write_tx
                        .send_item((MUX_FRAME_CLOSE, this.id, Vec::new()));
                }
                Poll::Ready(Err(_)) => this.local_write_closed = true,
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        let remote_closed = {
            let mut q = lock_unpoisoned(&self.state.buf);
            q.local_closed = true;
            q.remote_closed
        };
        self.state.read_waker.wake();
        if !self.local_write_closed {
            if !remote_closed {
                let _ = self
                    .close_tx
                    .try_send((MUX_FRAME_RESET, self.id, Vec::new()));
            } else {
                let _ = self
                    .close_tx
                    .try_send((MUX_FRAME_CLOSE, self.id, Vec::new()));
            }
        }
        lock_unpoisoned(&self.streams).remove(&self.id);
    }
}

fn append_mux_frame(buf: &mut Vec<u8>, ft: u8, sid: u32, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MUX_MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mux payload too large",
        ));
    }
    buf.reserve(MUX_HEADER_SIZE + payload.len());
    buf.push(ft);
    buf.extend_from_slice(&sid.to_be_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    if !payload.is_empty() {
        buf.extend_from_slice(payload);
    }
    Ok(())
}

async fn read_mux_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<MuxOutFrame> {
    let mut hdr = [0u8; MUX_HEADER_SIZE];
    r.read_exact(&mut hdr).await?;
    let ft = hdr[0];
    let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    if len > MUX_MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid mux frame length: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload).await?;
    }
    Ok((ft, sid, payload))
}

impl MuxSession {
    pub(crate) fn new_client<S>(stream: S) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn(stream, false, CancellationToken::new(), None, 16).0
    }

    pub(crate) fn new_server_with_lifecycle<S>(
        stream: S,
        force: CancellationToken,
        children: Option<crate::forward::TaskTracker>,
    ) -> (Arc<Self>, MuxAcceptRx)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sess, accept_rx) = Self::spawn(stream, true, force, children, 16);
        (sess, accept_rx.expect("server mux has accept_rx"))
    }

    fn spawn<S>(
        stream: S,
        is_server: bool,
        force: CancellationToken,
        children: Option<crate::forward::TaskTracker>,
        write_cap: usize,
    ) -> (Arc<Self>, Option<MuxAcceptRx>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (write_tx, mut write_rx) = mpsc::channel::<MuxOutFrame>(write_cap);
        let (accept_tx, accept_rx) = if is_server {
            let (tx, rx) = mpsc::channel::<(MuxStream, Vec<u8>)>(256);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let streams: MuxMap = Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());
        let cancel = force.child_token();

        let (closed_w, notify_w, streams_w, cancel_w) = (
            closed.clone(),
            close_notify.clone(),
            streams.clone(),
            cancel.clone(),
        );
        let writer_fut = async move {
            let mut frame_buf = Vec::with_capacity(MUX_HEADER_SIZE + 1024);
            let mut carry: Option<MuxOutFrame> = None;
            loop {
                let first = match carry.take() {
                    Some(f) => f,
                    None => tokio::select! {
                        _ = cancel_w.cancelled() => break,
                        msg = write_rx.recv() => match msg { Some(m) => m, None => break },
                    },
                };
                frame_buf.clear();
                if append_mux_frame(&mut frame_buf, first.0, first.1, &first.2).is_err() {
                    break;
                }
                while frame_buf.len() < MUX_COALESCE_MAX_BYTES {
                    let next = match write_rx.try_recv() {
                        Ok(f) => f,
                        Err(_) => break,
                    };
                    if frame_buf.len() + MUX_HEADER_SIZE + next.2.len() > MUX_COALESCE_MAX_BYTES {
                        carry = Some(next);
                        break;
                    }
                    if append_mux_frame(&mut frame_buf, next.0, next.1, &next.2).is_err() {
                        break;
                    }
                }
                if writer.write_all(&frame_buf).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            close_all_streams(&streams_w, &closed_w, &notify_w);
        };
        let writer_handle = match &children {
            Some(tracker) => tokio::spawn(tracker.track_future(writer_fut)),
            None => tokio::spawn(writer_fut),
        };

        let (streams_r, write_tx_r, closed_r, notify_r, cancel_r) = (
            streams.clone(),
            write_tx.clone(),
            closed.clone(),
            close_notify.clone(),
            cancel.clone(),
        );
        let reader_fut = async move {
            let mut recent_resets = [0u32; 8];
            let mut recent_reset_pos = 0usize;
            loop {
                let (ft, sid, payload) = tokio::select! {
                    _ = cancel_r.cancelled() => break,
                    res = read_mux_frame(&mut reader) => match res { Ok(f) => f, Err(_) => break },
                };
                match ft {
                    MUX_FRAME_PING => {
                        if sid != 0 || !payload.is_empty() {
                            break;
                        }
                        let _ = write_tx_r.try_send((MUX_FRAME_PONG, 0, Vec::new()));
                    }
                    MUX_FRAME_PONG => {
                        if sid != 0 || !payload.is_empty() {
                            break;
                        }
                    }
                    MUX_FRAME_OPEN => {
                        let Some(atx) = &accept_tx else {
                            send_reset_and_close(&write_tx_r, sid, b"unexpected open");
                            continue;
                        };
                        if sid == 0 {
                            send_reset_and_close(&write_tx_r, sid, b"invalid stream id");
                            continue;
                        }
                        let state = Arc::new(MuxStreamState::new());
                        let inserted = match lock_unpoisoned(&streams_r).entry(sid) {
                            Entry::Vacant(e) => {
                                e.insert(state.clone());
                                true
                            }
                            Entry::Occupied(_) => false,
                        };
                        if !inserted {
                            send_reset_and_close(&write_tx_r, sid, b"stream already exists");
                            continue;
                        }
                        let stream =
                            MuxStream::new(sid, state, write_tx_r.clone(), streams_r.clone());
                        if atx.try_send((stream, payload)).is_err() {
                            lock_unpoisoned(&streams_r).remove(&sid);
                            send_reset_and_close(&write_tx_r, sid, b"accept full");
                        }
                    }
                    MUX_FRAME_DATA => {
                        if sid == 0 || payload.is_empty() {
                            continue;
                        }
                        let Some(st) = lock_unpoisoned(&streams_r).get(&sid).cloned() else {
                            if !recent_resets.contains(&sid) {
                                recent_resets[recent_reset_pos] = sid;
                                recent_reset_pos = (recent_reset_pos + 1) % recent_resets.len();
                                let _ = write_tx_r.try_send((MUX_FRAME_RESET, sid, Vec::new()));
                            }
                            continue;
                        };
                        if st.enqueue(payload).is_err() {
                            lock_unpoisoned(&streams_r).remove(&sid);
                            send_reset_and_close(&write_tx_r, sid, b"mux receive queue full");
                        }
                    }
                    MUX_FRAME_CLOSE => {
                        if let Some(st) = lock_unpoisoned(&streams_r).get(&sid).cloned() {
                            st.mark_remote_closed(false);
                        }
                    }
                    MUX_FRAME_RESET => {
                        if let Some(st) = lock_unpoisoned(&streams_r).remove(&sid) {
                            st.mark_remote_closed(true);
                        }
                    }
                    _ => break,
                }
            }
            close_all_streams(&streams_r, &closed_r, &notify_r);
        };
        let reader_handle = match &children {
            Some(tracker) => tokio::spawn(tracker.track_future(reader_fut)),
            None => tokio::spawn(reader_fut),
        };

        let sess = Arc::new(Self {
            write_tx,
            streams,
            next_id: AtomicU32::new(1),
            closed,
            close_notify,
            cancel,
            reader_abort: reader_handle.abort_handle(),
            writer_abort: writer_handle.abort_handle(),
        });
        (sess, accept_rx)
    }

    fn reset_stream(&self, stream_id: u32, reason: &[u8]) {
        lock_unpoisoned(&self.streams).remove(&stream_id);
        send_reset_and_close(&self.write_tx, stream_id, reason);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) async fn open_stream(&self, target: &Target) -> io::Result<MuxStream> {
        if self.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            ));
        }
        let open_payload = encode_address(target)?;
        let mut id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            id = self.next_id.fetch_add(1, Ordering::Relaxed);
        }
        let state = Arc::new(MuxStreamState::new());
        lock_unpoisoned(&self.streams).insert(id, state.clone());
        if self
            .write_tx
            .send((MUX_FRAME_OPEN, id, open_payload))
            .await
            .is_err()
        {
            lock_unpoisoned(&self.streams).remove(&id);
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "mux open failed"));
        }
        Ok(MuxStream::new(
            id,
            state,
            self.write_tx.clone(),
            self.streams.clone(),
        ))
    }

    #[allow(dead_code)]
    pub(crate) async fn wait_closed(&self) {
        while !self.is_closed() {
            self.close_notify.notified().await;
        }
    }
}

/// 服务端 Mux 分发循环：accept 子流 → 解码目标 → `ctx.connect` + `forward::relay` + `count_user`。
pub(crate) async fn serve_mux<S>(
    stream: S,
    ctx: Arc<Context>,
    inbound_tag: String,
    user: Option<String>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sess, mut accept_rx) =
        MuxSession::new_server_with_lifecycle(stream, force.clone(), Some(ctx.children.clone()));
    let mut sub_tasks = JoinSet::new();

    loop {
        tokio::select! {
            _ = force.cancelled() => {
                sub_tasks.abort_all();
                break;
            }
            _ = stop.cancelled() => break,
            Some(_) = sub_tasks.join_next(), if !sub_tasks.is_empty() => {}
            maybe = accept_rx.recv() => {
                let Some((sub_stream, open_payload)) = maybe else { break };
                let Ok(target) = decode_address(&open_payload) else {
                    sess.reset_stream(sub_stream.id(), b"bad target");
                    continue;
                };
                if !ctx.stats.admit_user(&inbound_tag, user.as_deref()) {
                    sess.reset_stream(sub_stream.id(), b"user limit exceeded");
                    continue;
                }
                let ctx_child = ctx.clone();
                let tag = inbound_tag.clone();
                let user = user.clone();
                sub_tasks.spawn(ctx.children.track_future(async move {
                    let _ = ctx_child
                        .run_for_user(&tag, user.as_deref(), async {
                            let upstream = ctx_child.connect(&tag, &target).await?;
                            let counted =
                                ctx_child.stats.count_user(&tag, user.as_deref(), sub_stream);
                            crate::forward::relay_sized(
                                counted,
                                upstream,
                                ctx_child.stats.clone(),
                                32 * 1024,
                                MUX_MAX_DATA_PAYLOAD,
                            )
                            .await
                        })
                        .await;
                }));
            }
        }
    }

    if !force.is_cancelled() && !sub_tasks.is_empty() {
        tokio::select! {
            _ = force.cancelled() => sub_tasks.abort_all(),
            _ = async {
                while sub_tasks.join_next().await.is_some() {}
            } => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Host;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::AtomicUsize;

    struct CountingWriter<W> {
        inner: W,
        writes: Arc<AtomicUsize>,
    }

    impl<W: AsyncRead + Unpin> AsyncRead for CountingWriter<W> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl<W: AsyncWrite + Unpin> AsyncWrite for CountingWriter<W> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn mux_stream_backpressure_uses_poll_sender_and_coalesces_writes() {
        let (c_io, s_io) = tokio::io::duplex(256 * 1024);
        let client_writes = Arc::new(AtomicUsize::new(0));
        let counted_c = CountingWriter {
            inner: c_io,
            writes: client_writes.clone(),
        };
        let (cli, _) = MuxSession::spawn(counted_c, false, CancellationToken::new(), None, 2);
        let (_srv, accept_rx) = MuxSession::spawn(s_io, true, CancellationToken::new(), None, 16);
        let mut accept_rx = accept_rx.expect("server mux has accept_rx");

        let target = Target {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port: 8080,
        };
        let mut s_cli = cli.open_stream(&target).await.unwrap();
        let (mut s_srv, _) = accept_rx.recv().await.unwrap();

        let frames = 20usize;
        let payload = vec![0x5a; 1024];
        let payload_w = payload.clone();
        let writer = tokio::spawn(async move {
            for _ in 0..frames {
                s_cli.write_all(&payload_w).await.unwrap();
            }
            s_cli.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        s_srv.read_to_end(&mut received).await.unwrap();
        writer.await.unwrap();

        assert_eq!(received.len(), frames * payload.len());
        assert!(received.iter().all(|&b| b == 0x5a));
        let w = client_writes.load(Ordering::Relaxed);
        assert!(
            w <= frames + 2,
            "expected coalesced single-buffer writes, got {w}"
        );
    }

    #[tokio::test]
    async fn mux_reset_wakes_blocked_writer_with_connection_reset() {
        let (tx, _rx) = mpsc::channel::<MuxOutFrame>(1);
        tx.try_send((MUX_FRAME_PING, 0, Vec::new())).unwrap();
        let streams: MuxMap = Arc::new(Mutex::new(HashMap::new()));
        let state = Arc::new(MuxStreamState::new());
        lock_unpoisoned(&streams).insert(1, state.clone());
        let mut stream = MuxStream::new(1, state.clone(), tx, streams);
        let writer = tokio::spawn(async move { stream.write_all(&[7u8; 100]).await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        state.mark_remote_closed(true);
        let err = writer.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    #[tokio::test]
    async fn mux_peer_close_bounds_unanswered_writes() {
        let (tx, mut rx) = mpsc::channel::<MuxOutFrame>(16);
        let streams: MuxMap = Arc::new(Mutex::new(HashMap::new()));
        let state = Arc::new(MuxStreamState::new());
        lock_unpoisoned(&streams).insert(3, state.clone());
        let mut stream = MuxStream::new(3, state.clone(), tx, streams);
        state.mark_remote_closed(false);
        lock_unpoisoned(&state.buf).post_close_write_budget = Some(8);
        let drainer = tokio::spawn(async move {
            let mut received = 0usize;
            while let Some((ft, sid, payload)) = rx.recv().await {
                assert_eq!(ft, MUX_FRAME_DATA);
                assert_eq!(sid, 3);
                received += payload.len();
                if received >= 8 {
                    break;
                }
            }
            received
        });
        let err = stream.write_all(&[1u8; 32]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(drainer.await.unwrap(), 8);
    }

    #[tokio::test]
    async fn mux_drop_with_remote_open_sends_reset() {
        let (tx, mut rx) = mpsc::channel::<MuxOutFrame>(4);
        let streams: MuxMap = Arc::new(Mutex::new(HashMap::new()));
        let state = Arc::new(MuxStreamState::new());
        lock_unpoisoned(&streams).insert(9, state.clone());
        let stream = MuxStream::new(9, state, tx, streams);
        drop(stream);
        let (ft, sid, payload) = rx.recv().await.unwrap();
        assert_eq!(ft, MUX_FRAME_RESET);
        assert_eq!(sid, 9);
        assert!(payload.is_empty());
    }
}
