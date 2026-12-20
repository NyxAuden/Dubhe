//! Sudoku SOCKS5 地址编解码、UoT UDP 帧与 Multiplex 多路复用会话。

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{Notify, mpsc},
};

use crate::{
    forward::Context,
    session::{Host, Target},
    udp::RoutedUdp,
};

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const MAX_SOCKS5_ADDR_LEN: usize = 1 + 1 + 255 + 2;

const UOT_HEADER_SIZE: usize = 4;
const UOT_MAX_SESSIONS: usize = 256;
const UOT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

pub(crate) const MUX_FRAME_OPEN: u8 = 0x01;
pub(crate) const MUX_FRAME_DATA: u8 = 0x02;
pub(crate) const MUX_FRAME_CLOSE: u8 = 0x03;
pub(crate) const MUX_FRAME_RESET: u8 = 0x04;
pub(crate) const MUX_FRAME_PING: u8 = 0x05;
pub(crate) const MUX_FRAME_PONG: u8 = 0x06;
const MUX_HEADER_SIZE: usize = 9;
const MUX_MAX_FRAME_SIZE: usize = 256 * 1024;
const MUX_MAX_DATA_PAYLOAD: usize = 128 * 1024;
const MUX_MAX_QUEUED_PER_STREAM: usize = 4 * 1024 * 1024;

/// 将 `Target` 编码为 SOCKS5 地址字节（IPv4-mapped IPv6 自动规范化为 IPv4）。
pub(crate) fn encode_address(target: &Target) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    match &target.host {
        Host::Ip(ip) => match ip.to_canonical() {
            IpAddr::V4(v4) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&v6.octets());
            }
        },
        Host::Domain(domain) => {
            if let Ok(ip) = domain.parse::<IpAddr>() {
                match ip.to_canonical() {
                    IpAddr::V4(v4) => {
                        out.push(ATYP_IPV4);
                        out.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        out.push(ATYP_IPV6);
                        out.extend_from_slice(&v6.octets());
                    }
                }
            } else {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "domain length invalid",
                    ));
                }
                out.push(ATYP_DOMAIN);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
            }
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(out)
}

/// 从字节流前缀解析 SOCKS5 地址为 `Target`（忽略后续多余字节）。
pub(crate) fn decode_address(buf: &[u8]) -> io::Result<Target> {
    if buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty address",
        ));
    }
    match buf[0] {
        ATYP_IPV4 => {
            if buf.len() < 7 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short ipv4 address",
                ));
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Target {
                host: Host::Ip(IpAddr::V4(ip)),
                port,
            })
        }
        ATYP_IPV6 => {
            if buf.len() < 19 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short ipv6 address",
                ));
            }
            let octets: [u8; 16] = buf[1..17]
                .try_into()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad ipv6"))?;
            let ip = IpAddr::V6(Ipv6Addr::from(octets)).to_canonical();
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Target {
                host: Host::Ip(ip),
                port,
            })
        }
        ATYP_DOMAIN => {
            if buf.len() < 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short domain length",
                ));
            }
            let len = buf[1] as usize;
            if buf.len() < 2 + len + 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short domain address",
                ));
            }
            let host_str = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 domain"))?;
            let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
            let host = match host_str.parse::<IpAddr>() {
                Ok(ip) => Host::Ip(ip.to_canonical()),
                Err(_) => Host::Domain(host_str.to_owned()),
            };
            Ok(Target { host, port })
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid address type: {other}"),
        )),
    }
}

/// 编码 UoT 数据报：`[addr_len: u16 BE][payload_len: u16 BE][addr][payload]`。
pub(crate) fn encode_uot_datagram(target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "uot payload too large",
        ));
    }
    let addr = encode_address(target)?;
    let mut out = Vec::with_capacity(UOT_HEADER_SIZE + addr.len() + payload.len());
    out.extend_from_slice(&(addr.len() as u16).to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&addr);
    out.extend_from_slice(payload);
    Ok(out)
}

async fn discard_bytes<R: AsyncRead + Unpin>(r: &mut R, mut remaining: usize) -> io::Result<()> {
    let mut scratch = [0u8; 512];
    while remaining > 0 {
        let take = remaining.min(scratch.len());
        r.read_exact(&mut scratch[..take]).await?;
        remaining -= take;
    }
    Ok(())
}

/// 读取一帧 UoT 数据报；若地址为非字面量域名则丢弃并返回 `Ok(None)`（对齐 `uot.go`）。
pub(crate) async fn read_uot_datagram<R: AsyncRead + Unpin>(
    r: &mut R,
    max_payload: usize,
) -> io::Result<Option<(Target, Vec<u8>)>> {
    let mut hdr = [0u8; UOT_HEADER_SIZE];
    r.read_exact(&mut hdr).await?;
    let addr_len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
    let payload_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if addr_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "uot zero address length",
        ));
    }
    let read_addr_len = addr_len.min(MAX_SOCKS5_ADDR_LEN);
    let mut addr_buf = vec![0u8; read_addr_len];
    r.read_exact(&mut addr_buf).await?;
    if addr_len > read_addr_len {
        discard_bytes(r, addr_len - read_addr_len).await?;
    }
    let target = decode_address(&addr_buf)?;
    if payload_len > max_payload {
        discard_bytes(r, payload_len).await?;
        return Ok(None);
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        r.read_exact(&mut payload).await?;
    }
    // 对齐上游 uot.go：不解析域名，仅接受 IP 字面量。
    let ip_target = match target.host {
        Host::Ip(ip) => Target {
            host: Host::Ip(ip.to_canonical()),
            port: target.port,
        },
        Host::Domain(_) => return Ok(None),
    };
    Ok(Some((ip_target, payload)))
}

struct UotEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_used: Arc<std::sync::Mutex<Instant>>,
    task: tokio::task::JoinHandle<()>,
}

/// 服务端 UoT UDP 会话服务（有界 256 会话表、120s 空闲清理、经 `RoutedUdp::new_child` 走路由 UDP）。
pub(crate) async fn serve_uot<S>(
    stream: S,
    ctx: Arc<Context>,
    inbound_tag: String,
    user: Option<String>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _udp_slot = ctx
        .udp_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "UDP 关联上限"))?;
    let _udp_gauge = ctx.stats.enter(crate::telemetry::Gauge::Udp);

    let (mut reader, mut writer) = tokio::io::split(stream);
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Target, Vec<u8>)>(ctx.limits.udp_queue_packets);

    let write_task = tokio::spawn(async move {
        while let Some((target, payload)) = reply_rx.recv().await {
            let Ok(frame) = encode_uot_datagram(&target, &payload) else {
                continue;
            };
            if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    let mut sessions: HashMap<Target, UotEntry> = HashMap::new();
    let max_payload = ctx.limits.max_udp_payload.min(u16::MAX as usize);
    let mut prune_tick = tokio::time::interval(Duration::from_secs(30));

    loop {
        tokio::select! {
            _ = prune_tick.tick() => {
                let now = Instant::now();
                sessions.retain(|_, entry| {
                    let idle = now.duration_since(
                        *entry.last_used.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                    );
                    if entry.task.is_finished() || idle >= UOT_IDLE_TIMEOUT {
                        entry.task.abort();
                        false
                    } else {
                        true
                    }
                });
            }
            res = read_uot_datagram(&mut reader, max_payload) => {
                match res {
                    Ok(Some((target, payload))) => {
                        let _ = &user;
                        if let Some(entry) = sessions.get(&target)
                            && !entry.task.is_finished()
                        {
                            *entry.last_used.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
                            let _ = entry.tx.try_send(payload);
                            continue;
                        }
                        if sessions.len() >= UOT_MAX_SESSIONS {
                            let now = Instant::now();
                            sessions.retain(|_, entry| {
                                let idle = now.duration_since(
                                    *entry.last_used.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                                );
                                if entry.task.is_finished() || idle >= UOT_IDLE_TIMEOUT {
                                    entry.task.abort();
                                    false
                                } else {
                                    true
                                }
                            });
                            if sessions.len() >= UOT_MAX_SESSIONS {
                                continue;
                            }
                        }
                        let mut routed = match RoutedUdp::new_child(
                            ctx.clone(),
                            inbound_tag.clone(),
                            target.clone(),
                        )
                        .await
                        {
                            Ok(r) => r,
                            Err(_) => continue,
                        };
                        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(ctx.limits.udp_queue_packets.max(32));
                        let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
                        let last_used_task = last_used.clone();
                        let reply_tx = reply_tx.clone();
                        let target_clone = target.clone();
                        let _ = tx.try_send(payload);
                        let task = tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    pkt = rx.recv() => {
                                        let Some(data) = pkt else { break };
                                        if routed.send(&data).await.is_err() {
                                            break;
                                        }
                                        *last_used_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
                                    }
                                    rep = routed.recv() => {
                                        let Ok(dgram) = rep else { break };
                                        *last_used_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
                                        if reply_tx.send((target_clone.clone(), dgram.payload.to_vec())).await.is_err() {
                                            break;
                                        }
                                    }
                                    _ = tokio::time::sleep(UOT_IDLE_TIMEOUT) => {
                                        if last_used_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner).elapsed() >= UOT_IDLE_TIMEOUT {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                        sessions.insert(target, UotEntry { tx, last_used, task });
                    }
                    Ok(None) => continue,
                    Err(_) => break,
                }
            }
        }
    }

    for (_, entry) in sessions {
        entry.task.abort();
    }
    drop(reply_tx);
    write_task.abort();
    Ok(())
}

// -----------------------------------------------------------------------------
// Multiplex (9B frame header: [type:1B][streamID:u32 BE][len:u32 BE])
// -----------------------------------------------------------------------------

pub(crate) struct MuxSession {
    write_tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
    streams: Arc<std::sync::Mutex<HashMap<u32, Arc<MuxStreamState>>>>,
    next_id: AtomicU32,
    closed: Arc<AtomicBool>,
    close_notify: Arc<Notify>,
}

struct MuxStreamState {
    buf: std::sync::Mutex<MuxQueue>,
    notify: Notify,
}

#[derive(Default)]
struct MuxQueue {
    chunks: std::collections::VecDeque<Vec<u8>>,
    offset: usize,
    queued_bytes: usize,
    remote_closed: bool,
    local_closed: bool,
    reset: bool,
}

impl MuxStreamState {
    fn new() -> Self {
        Self {
            buf: std::sync::Mutex::new(MuxQueue::default()),
            notify: Notify::new(),
        }
    }

    fn enqueue(&self, data: Vec<u8>) -> Result<(), ()> {
        let mut q = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if q.local_closed || q.remote_closed || q.reset {
            return Ok(());
        }
        if q.queued_bytes.saturating_add(data.len()) > MUX_MAX_QUEUED_PER_STREAM {
            q.reset = true;
            self.notify.notify_waiters();
            return Err(());
        }
        q.queued_bytes += data.len();
        q.chunks.push_back(data);
        self.notify.notify_waiters();
        Ok(())
    }

    fn mark_remote_closed(&self, reset: bool) {
        let mut q = self
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if reset {
            q.reset = true;
        }
        q.remote_closed = true;
        self.notify.notify_waiters();
    }
}

pub(crate) struct MuxStream {
    id: u32,
    state: Arc<MuxStreamState>,
    write_tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
    streams: Arc<std::sync::Mutex<HashMap<u32, Arc<MuxStreamState>>>>,
    write_buf: Vec<u8>,
    write_pos: usize,
    local_write_closed: bool,
    notify_fut: Option<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
}

impl MuxStream {
    fn new(
        id: u32,
        state: Arc<MuxStreamState>,
        write_tx: mpsc::Sender<(u8, u32, Vec<u8>)>,
        streams: Arc<std::sync::Mutex<HashMap<u32, Arc<MuxStreamState>>>>,
    ) -> Self {
        Self {
            id,
            state,
            write_tx,
            streams,
            write_buf: Vec::new(),
            write_pos: 0,
            local_write_closed: false,
            notify_fut: None,
        }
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
        loop {
            {
                let mut q = this
                    .state
                    .buf
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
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
                    this.notify_fut = None;
                    return Poll::Ready(Ok(()));
                }
                if q.reset {
                    this.notify_fut = None;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "mux stream reset",
                    )));
                }
                if q.remote_closed || q.local_closed {
                    this.notify_fut = None;
                    return Poll::Ready(Ok(()));
                }
            }
            if this.notify_fut.is_none() {
                let st = this.state.clone();
                this.notify_fut = Some(Box::pin(async move {
                    st.notify.notified().await;
                }));
            }
            let fut = this.notify_fut.as_mut().expect("notify_fut set");
            match fut.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    this.notify_fut = None;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.local_write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux stream closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let chunk = &buf[..buf.len().min(MUX_MAX_DATA_PAYLOAD)];
        match this
            .write_tx
            .try_send((MUX_FRAME_DATA, this.id, chunk.to_vec()))
        {
            Ok(()) => Poll::Ready(Ok(chunk.len())),
            Err(mpsc::error::TrySendError::Full(_)) => {
                // 队列满时异步退避重试：用 waker 唤醒
                let _ = (&mut this.write_buf, &mut this.write_pos);
                _cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.local_write_closed {
            this.local_write_closed = true;
            let _ = this
                .write_tx
                .try_send((MUX_FRAME_CLOSE, this.id, Vec::new()));
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        let mut q = self
            .state
            .buf
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.local_closed = true;
        drop(q);
        if !this_already_closed(self.local_write_closed) {
            let _ = self
                .write_tx
                .try_send((MUX_FRAME_CLOSE, self.id, Vec::new()));
        }
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
    }
}

fn this_already_closed(closed: bool) -> bool {
    closed
}

async fn write_mux_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    frame_type: u8,
    stream_id: u32,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MUX_MAX_FRAME_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mux payload too large",
        ));
    }
    let mut hdr = [0u8; MUX_HEADER_SIZE];
    hdr[0] = frame_type;
    hdr[1..5].copy_from_slice(&stream_id.to_be_bytes());
    hdr[5..9].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    w.write_all(&hdr).await?;
    if !payload.is_empty() {
        w.write_all(payload).await?;
    }
    w.flush().await
}

async fn read_mux_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; MUX_HEADER_SIZE];
    r.read_exact(&mut hdr).await?;
    let frame_type = hdr[0];
    let stream_id = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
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
    Ok((frame_type, stream_id, payload))
}

type MuxAcceptRx = mpsc::Receiver<(MuxStream, Vec<u8>)>;

impl MuxSession {
    pub(crate) fn new_client<S>(stream: S) -> Arc<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sess, _) = Self::spawn(stream, false);
        sess
    }

    pub(crate) fn new_server<S>(stream: S) -> (Arc<Self>, MuxAcceptRx)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (sess, accept_rx) = Self::spawn(stream, true);
        (sess, accept_rx.expect("server mux has accept_rx"))
    }

    fn spawn<S>(stream: S, is_server: bool) -> (Arc<Self>, Option<MuxAcceptRx>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (write_tx, mut write_rx) = mpsc::channel::<(u8, u32, Vec<u8>)>(512);
        let (accept_tx, accept_rx) = if is_server {
            let (tx, rx) = mpsc::channel::<(MuxStream, Vec<u8>)>(256);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let streams: Arc<std::sync::Mutex<HashMap<u32, Arc<MuxStreamState>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));
        let close_notify = Arc::new(Notify::new());

        let closed_w = closed.clone();
        let notify_w = close_notify.clone();
        let streams_w = streams.clone();
        tokio::spawn(async move {
            while let Some((ft, sid, payload)) = write_rx.recv().await {
                if write_mux_frame(&mut writer, ft, sid, &payload)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            closed_w.store(true, Ordering::Release);
            let all: Vec<_> = streams_w
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .drain()
                .map(|(_, s)| s)
                .collect();
            for st in all {
                st.mark_remote_closed(true);
            }
            notify_w.notify_waiters();
        });

        let streams_r = streams.clone();
        let write_tx_r = write_tx.clone();
        let closed_r = closed.clone();
        let notify_r = close_notify.clone();
        tokio::spawn(async move {
            loop {
                let Ok((ft, sid, payload)) = read_mux_frame(&mut reader).await else {
                    break;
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
                            let _ = write_tx_r.try_send((
                                MUX_FRAME_RESET,
                                sid,
                                b"unexpected open".to_vec(),
                            ));
                            let _ = write_tx_r.try_send((MUX_FRAME_CLOSE, sid, Vec::new()));
                            continue;
                        };
                        if sid == 0 {
                            let _ = write_tx_r.try_send((
                                MUX_FRAME_RESET,
                                sid,
                                b"invalid stream id".to_vec(),
                            ));
                            let _ = write_tx_r.try_send((MUX_FRAME_CLOSE, sid, Vec::new()));
                            continue;
                        }
                        let state = Arc::new(MuxStreamState::new());
                        let inserted = {
                            let mut map = streams_r
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let std::collections::hash_map::Entry::Vacant(e) = map.entry(sid) {
                                e.insert(state.clone());
                                true
                            } else {
                                false
                            }
                        };
                        if !inserted {
                            let _ = write_tx_r.try_send((
                                MUX_FRAME_RESET,
                                sid,
                                b"stream already exists".to_vec(),
                            ));
                            let _ = write_tx_r.try_send((MUX_FRAME_CLOSE, sid, Vec::new()));
                            continue;
                        }
                        let stream =
                            MuxStream::new(sid, state, write_tx_r.clone(), streams_r.clone());
                        if atx.try_send((stream, payload)).is_err() {
                            streams_r
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(&sid);
                            let _ = write_tx_r.try_send((
                                MUX_FRAME_RESET,
                                sid,
                                b"accept full".to_vec(),
                            ));
                            let _ = write_tx_r.try_send((MUX_FRAME_CLOSE, sid, Vec::new()));
                        }
                    }
                    MUX_FRAME_DATA => {
                        if sid == 0 || payload.is_empty() {
                            continue;
                        }
                        let st = streams_r
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(&sid)
                            .cloned();
                        let Some(st) = st else { continue };
                        if st.enqueue(payload).is_err() {
                            streams_r
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(&sid);
                            let _ = write_tx_r.try_send((
                                MUX_FRAME_RESET,
                                sid,
                                b"mux receive queue full".to_vec(),
                            ));
                            let _ = write_tx_r.try_send((MUX_FRAME_CLOSE, sid, Vec::new()));
                        }
                    }
                    MUX_FRAME_CLOSE => {
                        let st = streams_r
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get(&sid)
                            .cloned();
                        if let Some(st) = st {
                            st.mark_remote_closed(false);
                        }
                    }
                    MUX_FRAME_RESET => {
                        let st = streams_r
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&sid);
                        if let Some(st) = st {
                            st.mark_remote_closed(true);
                        }
                    }
                    _ => break,
                }
            }
            closed_r.store(true, Ordering::Release);
            let all: Vec<_> = streams_r
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .drain()
                .map(|(_, s)| s)
                .collect();
            for st in all {
                st.mark_remote_closed(true);
            }
            notify_r.notify_waiters();
        });

        let sess = Arc::new(Self {
            write_tx,
            streams,
            next_id: AtomicU32::new(1),
            closed,
            close_notify,
        });
        (sess, accept_rx)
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
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, state.clone());
        if self
            .write_tx
            .send((MUX_FRAME_OPEN, id, open_payload))
            .await
            .is_err()
        {
            self.streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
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
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (_sess, mut accept_rx) = MuxSession::new_server(stream);
    while let Some((sub_stream, open_payload)) = accept_rx.recv().await {
        let Ok(target) = decode_address(&open_payload) else {
            continue;
        };
        let ctx = ctx.clone();
        let tag = inbound_tag.clone();
        let user = user.clone();
        tokio::spawn(async move {
            let result = ctx
                .run_for_user(&tag, user.as_deref(), async {
                    let upstream = ctx.connect(&tag, &target).await?;
                    let counted = ctx.stats.count_user(&tag, user.as_deref(), sub_stream);
                    crate::forward::relay(counted, upstream, ctx.stats.clone()).await
                })
                .await;
            let _ = result;
        });
    }
    Ok(())
}
