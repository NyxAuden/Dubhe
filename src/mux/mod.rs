//! Xray Mux.Cool 服务端多路复用。
//!
//! 该模块只处理「已认证的 VLESS/VMess 字节流」之上的 Mux 帧，不负责发出
//! VLESS/VMess 应答。帧格式按 Xray `common/mux` 的线协议独立实现：
//!
//! ```text
//! 2 字节 metaLen
//! metaLen 字节元数据：
//!   2 字节 session id
//!   1 字节 status（1 New / 2 Keep / 3 End / 4 KeepAlive）
//!   1 字节 option（0x01 Data / 0x02 Error）
//!   New 时追加：1 字节 network、2 字节端口、类型化地址
//!   Keep+Data 且 network 为 UDP 时同样追加 UDP 目标
//!   可选 8 字节 GlobalID（仅 New+UDP+Data）
//! 若 option 含 Data：2 字节数据长度 + 数据
//! ```
//!
//! 数据长度不在 metaLen 内；这一点与 Xray 的 `writeMetaWithFrame` 一致。
//! 所有长度和数量都有界，畸形帧直接以错误结束整条 Mux 连接。

use std::{
    collections::HashMap,
    io,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::{AbortHandle, JoinSet},
    time::{Instant, sleep_until, timeout},
};

pub(crate) use dubhe_mux::{
    Chunk, Frame, OPTION_ERROR, Status, encode_data, encode_end, encode_new, is_mux_target,
    read_frame,
};

mod global;
mod tcp;
mod udp;

pub(crate) use global::release_instance;

use global::{acquire_global, next_token};
use tcp::tcp_session;
use udp::UdpAssociation;

use crate::{
    forward::{Context, Lease},
    session::{Network, Target},
    telemetry::{Gauge, Guard},
};

/// 单条 Mux 连接的并发会话上限。
const MAX_SESSIONS: usize = 256;
/// 每会话上行队列容量，同时用于读/写/事件通道。
const QUEUE_PACKETS: usize = 64;
/// 单条 Mux 连接的读写队列字节预算。
const QUEUE_BYTES: usize = 256 * 1024;
/// 无会话且无数据时的整条连接空闲上限。
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// 清理阶段等待写任务结束的时间。
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// 在已认证的 VLESS/VMess 流上运行 Mux 服务端。
///
/// `allow_udp` 来自入站 `xudp` 开关：命令 3 的 TCP 会话始终允许，但 Mux 内的
/// UDP New/GlobalID 仅在为 `true` 时准入。
pub(crate) async fn serve<S>(
    stream: S,
    ctx: Arc<Context>,
    inbound: String,
    allow_udp: bool,
    user: Option<&str>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_scoped(stream, ctx, inbound, allow_udp, None, user).await
}

/// 与 [`serve`] 相同，并按上层 RPC 生命周期持有租约。
pub(crate) async fn serve_scoped<S>(
    stream: S,
    ctx: Arc<Context>,
    inbound: String,
    allow_udp: bool,
    lease: Option<Lease>,
    user: Option<&str>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_scoped_boxed(Box::new(stream), ctx, inbound, allow_udp, lease, user).await
}

async fn serve_scoped_boxed(
    stream: Box<dyn crate::tls::Io>,
    ctx: Arc<Context>,
    inbound: String,
    allow_udp: bool,
    lease: Option<Lease>,
    user: Option<&str>,
) -> io::Result<()> {
    let _lease = lease;
    // Mux 的子流在上层握手时已完成认证，这里只需把用户身份带给每条子流，
    // 否则客户开 mux 后该用户的流量完全不计入 `/stats/users`。
    let user_counter = user.map(|name| ctx.stats.user_counter(&inbound, name));
    let (read, write) = tokio::io::split(stream);
    let inbound_budget = Arc::new(Semaphore::new(QUEUE_BYTES));
    let out_budget = Arc::new(Semaphore::new(QUEUE_BYTES));
    let (frames_tx, mut frames_rx) = mpsc::channel::<ReadItem>(QUEUE_PACKETS);
    let (events_tx, mut events_rx) = mpsc::channel::<Event>(QUEUE_PACKETS);
    let (out_tx, out_rx) = mpsc::channel::<OutFrame>(QUEUE_PACKETS);

    let mut reader_task = AbortTask(ctx.children.spawn(read_loop(
        read,
        frames_tx,
        inbound_budget.clone(),
    )));
    let mut writer_task = AbortTask(ctx.children.spawn(write_loop(write, out_rx, ctx.clone())));
    let shutdown = ctx.shutdown.clone();
    let user_token = user.map(|name| ctx.user_sessions.token(&inbound, name));
    let mut mux = Mux {
        ctx,
        inbound,
        allow_udp,
        sessions: HashMap::new(),
        tasks: JoinSet::new(),
        events: events_tx,
        out: out_tx,
        inbound_budget,
        out_budget,
        user_counter,
        user_id: user.map(str::to_owned),
    };

    let mut last_activity = Instant::now();
    let mut writer_done = false;

    let result = loop {
        if user_token
            .as_ref()
            .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
        {
            break Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "用户凭据已被移除或变更",
            ));
        }
        if shutdown.is_cancelled() && mux.sessions.is_empty() {
            break Ok(());
        }
        tokio::select! {
            biased;
            _ = async {
                match &user_token {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending().await,
                }
            } => {
                break Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "用户凭据已被移除或变更",
                ));
            }
            _ = shutdown.cancelled(), if mux.sessions.is_empty() => break Ok(()),
            _ = sleep_until(last_activity + IDLE_TIMEOUT) => {
                if mux.sessions.is_empty() {
                    break Ok(());
                }
                // 仍有会话时不关闭连接，只推迟下一次检查。
                last_activity = Instant::now();
            }
            joined = &mut writer_task.0 => {
                writer_done = true;
                break match joined {
                    Ok(result) => result,
                    Err(error) => Err(io::Error::other(error)),
                };
            }
            item = frames_rx.recv() => {
                match item {
                    Some(ReadItem::Frame(frame)) => {
                        last_activity = Instant::now();
                        if let Err(error) = mux.handle_frame(frame).await {
                            break Err(error);
                        }
                    }
                    Some(ReadItem::Error(error)) => break Err(error),
                    // 帧边界的干净 EOF。
                    None => break Ok(()),
                }
            }
            item = events_rx.recv() => {
                if let Some(event) = item {
                    last_activity = Instant::now();
                    if let Err(error) = mux.handle_event(event).await {
                        break Err(error);
                    }
                }
            }
        }
    };

    // 先关闭会话与任务，再释放写通道，最后等待 writer 退出。
    for (_, session) in mux.sessions.drain() {
        session.close().await;
    }
    mux.tasks.abort_all();
    while mux.tasks.join_next().await.is_some() {}
    reader_task.0.abort();
    let _ = (&mut reader_task.0).await;
    drop(mux);
    if !writer_done {
        match timeout(SHUTDOWN_TIMEOUT, &mut writer_task.0).await {
            Ok(_) => {}
            Err(_) => {
                writer_task.0.abort();
                let _ = (&mut writer_task.0).await;
            }
        }
    }
    result
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// 写入通道中的帧，持有出站字节预算直到真正写完。
struct OutFrame {
    bytes: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

/// 会话任务回报给主循环的事件。
enum Event {
    TcpData {
        id: u16,
        generation: u64,
        payload: Vec<u8>,
        _budget: OwnedSemaphorePermit,
    },
    TcpEnd {
        id: u16,
        generation: u64,
        error: bool,
    },
    UdpReply {
        key: u64,
        owner: u64,
        target: Target,
        payload: Vec<u8>,
        _budget: OwnedSemaphorePermit,
    },
    /// GlobalID 被新连接接管时，通知旧连接关闭旧会话。
    ForceEnd { key: u64, owner: u64 },
}

enum Session {
    Tcp {
        generation: u64,
        uplink: mpsc::Sender<Chunk>,
        task: AbortHandle,
        _gauge: Guard,
    },
    Udp {
        generation: u64,
        association: UdpAssociation,
        initial: Target,
        _gauge: Guard,
    },
}

impl Session {
    fn generation(&self) -> u64 {
        match self {
            Session::Tcp { generation, .. } | Session::Udp { generation, .. } => *generation,
        }
    }

    async fn close(self) {
        match self {
            Session::Tcp { task, .. } => task.abort(),
            Session::Udp {
                association,
                generation,
                ..
            } => association.detach(generation).await,
        }
    }
}

enum SessionKind {
    Tcp(mpsc::Sender<Chunk>),
    Udp(UdpAssociation, Target),
}

struct Mux {
    ctx: Arc<Context>,
    inbound: String,
    /// 入站 `xudp` 开关；只门控 Mux 内的 UDP 会话。
    allow_udp: bool,
    sessions: HashMap<u16, Session>,
    tasks: JoinSet<()>,
    events: mpsc::Sender<Event>,
    out: mpsc::Sender<OutFrame>,
    inbound_budget: Arc<Semaphore>,
    out_budget: Arc<Semaphore>,
    /// 上层握手已认证的用户；用于给每条子流归因业务字节。
    user_counter: Option<Arc<crate::telemetry::UserCounters>>,
    /// 已认证用户名；GlobalID 续接必须按账户隔离。
    user_id: Option<String>,
}

impl Mux {
    async fn enqueue(&self, bytes: Vec<u8>) -> io::Result<()> {
        let permit = self
            .out_budget
            .clone()
            .acquire_many_owned(bytes.len().max(1) as u32)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Mux 写预算关闭"))?;
        self.out
            .send(OutFrame {
                bytes,
                _budget: permit,
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Mux 写端关闭"))
    }

    fn discard(&self, payload: Option<Chunk>) {
        if payload.is_some() {
            self.ctx.stats.drop_packet();
        }
    }

    fn reap_tasks(&mut self) {
        // 会话任务完成后由 JoinSet 保留句柄；每帧/事件回收一次，避免长期连接堆积。
        while self.tasks.try_join_next().is_some() {}
    }

    async fn remove_session(&mut self, id: u16) -> Option<()> {
        // 关闭需要所有权，调用方只关心“是否确实移除了该会话”。
        let session = self.sessions.remove(&id)?;
        session.close().await;
        Some(())
    }

    async fn remove_if_generation(&mut self, id: u16, generation: u64) -> Option<()> {
        if self
            .sessions
            .get(&id)
            .is_none_or(|session| session.generation() != generation)
        {
            return None;
        }
        self.remove_session(id).await
    }

    async fn close_and_end(&mut self, id: u16, error: bool) -> io::Result<()> {
        self.remove_session(id).await;
        self.enqueue(encode_end(id, error)).await
    }

    fn find_udp(&self, key: u64, owner: u64) -> Option<u16> {
        self.sessions
            .iter()
            .find_map(|(&id, session)| match session {
                Session::Udp {
                    generation,
                    association,
                    ..
                } if *generation == owner && association.key() == key => Some(id),
                _ => None,
            })
    }

    async fn handle_frame(&mut self, frame: Frame) -> io::Result<()> {
        self.reap_tasks();
        let Frame {
            id,
            status,
            option,
            network,
            target,
            global_id,
            payload,
        } = frame;

        match status {
            Status::KeepAlive => {
                // 心跳携带的负载按规范丢弃。
                self.discard(payload);
            }
            Status::End => {
                self.remove_session(id).await;
                self.discard(payload);
            }
            Status::Keep => {
                if option & OPTION_ERROR != 0 {
                    // 对端声明出错：关闭会话，负载已随帧边界消费。
                    self.remove_session(id).await;
                    self.discard(payload);
                    return Ok(());
                }
                let Some(payload) = payload else {
                    return Ok(());
                };
                let kind = match self.sessions.get(&id) {
                    Some(Session::Tcp { uplink, .. }) => Some(SessionKind::Tcp(uplink.clone())),
                    Some(Session::Udp {
                        association,
                        initial,
                        ..
                    }) => Some(SessionKind::Udp(association.clone(), initial.clone())),
                    None => None,
                };
                match kind {
                    Some(SessionKind::Tcp(uplink)) => {
                        let deadline = Duration::from_millis(self.ctx.limits.dial_timeout_ms);
                        let sent = timeout(deadline, uplink.send(payload)).await;
                        if !sent.is_ok_and(|result| result.is_ok()) {
                            self.ctx.stats.drop_packet();
                            self.close_and_end(id, true).await?;
                        }
                    }
                    Some(SessionKind::Udp(association, initial)) => {
                        let target = target.unwrap_or(initial);
                        let deadline = Duration::from_millis(self.ctx.limits.dial_timeout_ms);
                        let sent =
                            timeout(deadline, association.send(target, &payload.payload)).await;
                        if !sent.is_ok_and(|result| result.is_ok()) {
                            self.ctx.stats.drop_packet();
                            self.close_and_end(id, true).await?;
                        }
                    }
                    None => {
                        // 未知会话：回 End 并丢弃负载，不中断整条连接。
                        self.ctx.stats.drop_packet();
                        self.enqueue(encode_end(id, false)).await?;
                    }
                }
            }
            Status::New => {
                // 同 id 重新 New 时先关闭旧会话，避免旧任务泄漏。
                self.remove_session(id).await;
                let Some(target) = target else {
                    return Err(invalid("Mux New 缺少目标"));
                };
                let network = network.ok_or_else(|| invalid("Mux New 缺少网络"))?;
                if self.sessions.len() >= MAX_SESSIONS {
                    self.ctx.stats.reject();
                    self.discard(payload);
                    self.enqueue(encode_end(id, true)).await?;
                    return Ok(());
                }
                // 每条**新子流**都要准入：承载在认证时已通过一次，但到期或
                // 配额用尽的账户不能再开新子流。
                if !self
                    .ctx
                    .stats
                    .admit_user(&self.inbound, self.user_id.as_deref())
                {
                    self.ctx.stats.reject();
                    self.discard(payload);
                    self.enqueue(encode_end(id, true)).await?;
                    return Ok(());
                }
                let generation = next_token();
                match network {
                    Network::Tcp => self.create_tcp(id, generation, target, payload).await?,
                    Network::Udp => {
                        self.create_udp(id, generation, target, global_id, payload)
                            .await?
                    }
                }
            }
        }
        Ok(())
    }

    async fn create_tcp(
        &mut self,
        id: u16,
        generation: u64,
        target: Target,
        payload: Option<Chunk>,
    ) -> io::Result<()> {
        let (uplink, incoming) = mpsc::channel::<Chunk>(QUEUE_PACKETS);
        let events = self.events.clone();
        let ctx = self.ctx.clone();
        let inbound = self.inbound.clone();
        let budget = self.inbound_budget.clone();
        let user = self.user_counter.clone();
        let user_id = self.user_id.clone();
        let tracker = ctx.children.clone();
        let task = self.tasks.spawn(tracker.track_future(async move {
            let fut = tcp_session(
                id, generation, target, incoming, events, ctx, inbound, budget, user,
            );
            if let Some(name) = user_id {
                crate::forward::with_connection_user(name, fut).await;
            } else {
                fut.await;
            }
        }));
        let gauge = self.ctx.stats.enter(Gauge::Tcp);
        self.sessions.insert(
            id,
            Session::Tcp {
                generation,
                uplink: uplink.clone(),
                task,
                _gauge: gauge,
            },
        );
        if let Some(chunk) = payload {
            let deadline = Duration::from_millis(self.ctx.limits.dial_timeout_ms);
            let sent = timeout(deadline, uplink.send(chunk)).await;
            if !sent.is_ok_and(|result| result.is_ok()) {
                self.ctx.stats.drop_packet();
                self.close_and_end(id, true).await?;
            }
        }
        Ok(())
    }

    async fn create_udp(
        &mut self,
        id: u16,
        generation: u64,
        target: Target,
        global_id: Option<[u8; 8]>,
        payload: Option<Chunk>,
    ) -> io::Result<()> {
        // 命令 3 本身表示 Mux；UDP 会话仍由入站 xudp 开关门控。
        // 被拒绝的只是一个会话，不能拖垮整条 Mux 连接。
        if !self.allow_udp {
            self.ctx.stats.reject();
            self.discard(payload);
            self.enqueue(encode_end(id, true)).await?;
            return Ok(());
        }
        // `udp_selected` 本身不会因 reverse 报错；这里一并拒绝，
        // 让会话在建立阶段就以 End 失败关闭，而不是等到发送才失败。
        let allowed = match self.ctx.udp_selected(&self.inbound, &target).await {
            Ok(selected) => selected.udp_proxied().is_ok(),
            Err(_) => false,
        };
        if !allowed {
            self.discard(payload);
            self.enqueue(encode_end(id, true)).await?;
            return Ok(());
        }
        let slot = match self.ctx.udp_slots.clone().try_acquire_owned() {
            Ok(slot) => slot,
            Err(_) => {
                self.ctx.stats.reject();
                self.discard(payload);
                self.enqueue(encode_end(id, true)).await?;
                return Ok(());
            }
        };
        // 没有可验证账户身份时不做跨连接续接：客户端标识不能当凭据用。
        let association = match (
            global_id.filter(|value| *value != [0u8; 8]),
            self.user_id.as_deref(),
        ) {
            (Some(global_id), Some(user)) => match acquire_global(
                global_id,
                self.ctx.clone(),
                &self.inbound,
                user,
                next_token(),
                generation,
            ) {
                Some(association) => association,
                None => {
                    self.ctx.stats.reject();
                    self.discard(payload);
                    self.enqueue(encode_end(id, true)).await?;
                    return Ok(());
                }
            },
            _ => UdpAssociation::new(self.ctx.clone(), self.inbound.clone(), next_token()),
        };
        association.set_sink(self.events.clone(), generation, self.inbound_budget.clone());
        // 槽交给关联持有：GlobalID 关联进入宽限期后仍握有 socket，
        // 必须继续计入活动上限，否则宽限期等于一次免费的配额逃逸。
        association.hold_slot(slot);
        let gauge = self.ctx.stats.enter(Gauge::Udp);
        self.sessions.insert(
            id,
            Session::Udp {
                generation,
                association: association.clone(),
                initial: target.clone(),
                _gauge: gauge,
            },
        );
        if let Some(chunk) = payload {
            let deadline = Duration::from_millis(self.ctx.limits.dial_timeout_ms);
            let sent = timeout(deadline, association.send(target, &chunk.payload)).await;
            if !sent.is_ok_and(|result| result.is_ok()) {
                self.ctx.stats.drop_packet();
                self.close_and_end(id, true).await?;
            }
        }
        Ok(())
    }

    async fn handle_event(&mut self, event: Event) -> io::Result<()> {
        self.reap_tasks();
        match event {
            Event::TcpData {
                id,
                generation,
                payload,
                _budget,
            } => {
                let current = self.sessions.get(&id).is_some_and(|session| {
                    session.generation() == generation && matches!(session, Session::Tcp { .. })
                });
                if !current {
                    self.ctx.stats.drop_packet();
                    return Ok(());
                }
                let bytes = encode_data(id, None, &payload)?;
                self.ctx
                    .stats
                    .downlink
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                // 全局计数已在这里，补一份按用户的归因（此前 mux 只计上行
                // 的用户字节，下行完全不计）。
                if let Some(counter) = &self.user_counter {
                    counter.add(false, payload.len());
                }
                self.enqueue(bytes).await?;
            }
            Event::TcpEnd {
                id,
                generation,
                error,
            } => {
                if self.remove_if_generation(id, generation).await.is_some() {
                    self.enqueue(encode_end(id, error)).await?;
                }
            }
            Event::UdpReply {
                key,
                owner,
                target,
                payload,
                _budget,
            } => {
                if let Some(id) = self.find_udp(key, owner) {
                    let bytes = encode_data(id, Some(&target), &payload)?;
                    self.ctx
                        .stats
                        .downlink
                        .fetch_add(payload.len() as u64, Ordering::Relaxed);
                    if let Some(counter) = &self.user_counter {
                        counter.add(false, payload.len());
                    }
                    self.enqueue(bytes).await?;
                } else {
                    self.ctx.stats.drop_packet();
                }
            }
            Event::ForceEnd { key, owner } => {
                if let Some(id) = self.find_udp(key, owner)
                    && self.remove_if_generation(id, owner).await.is_some()
                {
                    self.enqueue(encode_end(id, true)).await?;
                }
            }
        }
        Ok(())
    }
}

/// 读任务向主循环交付的项；错误通过通道送达，避免把截断误判为正常 EOF。
enum ReadItem {
    Frame(Frame),
    Error(io::Error),
}

/// 持有 JoinHandle，退出作用域时中止任务。
///
/// 运行层强制停机可能直接丢弃 `serve_scoped` 的 future；若只持有裸
/// `JoinHandle`，读写任务会脱管并继续占用套接字。正常清理路径仍显式
/// abort/await，此处是取消路径的兜底。
struct AbortTask<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortTask<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn read_loop<R: AsyncRead + Unpin>(
    mut read: R,
    frames: mpsc::Sender<ReadItem>,
    budget: Arc<Semaphore>,
) -> io::Result<()> {
    loop {
        match read_frame(&mut read, &budget).await {
            Ok(Some(frame)) => {
                if frames.send(ReadItem::Frame(frame)).await.is_err() {
                    return Ok(());
                }
            }
            Ok(None) => return Ok(()),
            Err(error) => {
                // 错误同时经通道送达主循环；通道需要独立所有权，故重建一份等价错误。
                let relayed = io::Error::new(error.kind(), error.to_string());
                let _ = frames.send(ReadItem::Error(relayed)).await;
                return Err(error);
            }
        }
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut write: W,
    mut frames: mpsc::Receiver<OutFrame>,
    ctx: Arc<Context>,
) -> io::Result<()> {
    let deadline = Duration::from_millis(ctx.limits.dial_timeout_ms);
    while let Some(frame) = frames.recv().await {
        timeout(deadline, async {
            write.write_all(&frame.bytes).await?;
            write.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mux 写入超时"))??;
    }
    let _ = write.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod global_tests;
