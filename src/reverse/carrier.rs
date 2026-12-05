use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::Duration,
};

use tokio::sync::{Notify, mpsc};
use tokio_util::sync::CancellationToken;

use super::MAX_SESSIONS;
use crate::{
    forward::Context,
    mux::{self, Status},
    session::{Host, Network, Target},
};

/// Bridge 侧控制会话的固定目标。
const CONTROL_DOMAIN: &str = "reverse";
/// 控制心跳间隔；Bridge 的 worker 空闲期限为 60 秒。
const HEARTBEAT: Duration = Duration::from_secs(5);

/// UDP 回包通道：数据报附带实际来源目标。
pub(super) type UdpReplySender = mpsc::Sender<(Target, Vec<u8>)>;
pub(super) type UdpReplyReceiver = mpsc::Receiver<(Target, Vec<u8>)>;

/// 一条本地 TCP 会话的投递端与终止原因。
#[derive(Clone)]
pub(super) struct Session {
    pub(super) sender: mpsc::Sender<Vec<u8>>,
    /// 因背压/载体错误被终止：读端必须返回错误，不能把截断当成正常 EOF。
    pub(super) failed: Arc<AtomicBool>,
}

pub(super) struct ClientInner {
    pub(super) writer: mpsc::Sender<Vec<u8>>,
    pub(super) sessions: StdMutex<HashMap<u16, Session>>,
    /// Mux UDP 会话：回包携带实际来源目标。
    pub(super) udp_sessions: StdMutex<HashMap<u16, UdpReplySender>>,
    pub(super) next: AtomicU16,
    /// 单帧投递到本地会话的等待上限；超时即显式结束该会话。
    pub(super) queue_timeout_ms: u64,
    /// 本实例停机信号：Bridge 仍在线时也要结束载体任务。
    pub(super) shutdown: CancellationToken,
    pub(super) closed: StdMutex<bool>,
    /// 隧道关闭时唤醒心跳任务，避免停机等待下一次 5 秒心跳。
    pub(super) closed_notify: Notify,
}

impl ClientInner {
    pub(super) fn close(&self) {
        *self
            .closed
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = true;
        // 载体断开属于异常结束：先标记原因，再丢弃发送端，让本地读端
        // 先排空已交付数据、然后收到错误而不是正常 EOF。
        {
            let sessions = self
                .sessions
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            for session in sessions.values() {
                session.failed.store(true, Ordering::Release);
            }
        }
        self.sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
        self.udp_sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
        // 同时唤醒心跳与隧道写入任务；任务在循环顶部再次检查 closed，
        // 避免通知早于等待时丢失。
        self.closed_notify.notify_waiters();
    }

    pub(super) fn is_closed(&self) -> bool {
        *self
            .closed
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn allocate(
        &self,
        target: &Target,
    ) -> io::Result<(u16, mpsc::Receiver<Vec<u8>>, Arc<AtomicBool>)> {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if *self
            .closed
            .lock()
            .unwrap_or_else(|error| error.into_inner())
        {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "反向隧道已关闭",
            ));
        }
        if sessions.len() >= MAX_SESSIONS {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "反向隧道会话已满",
            ));
        }
        let udp = self
            .udp_sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut id = self.next.fetch_add(1, Ordering::Relaxed);
        while id == 0 || sessions.contains_key(&id) || udp.contains_key(&id) {
            id = self.next.fetch_add(1, Ordering::Relaxed);
        }
        drop(udp);
        let (tx, rx) = mpsc::channel(8);
        let failed = Arc::new(AtomicBool::new(false));
        sessions.insert(
            id,
            Session {
                sender: tx,
                failed: failed.clone(),
            },
        );
        let frame = mux::encode_new(id, Network::Tcp, target, &[])?;
        if self.writer.try_send(frame).is_err() {
            sessions.remove(&id);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "反向隧道写队列已满",
            ));
        }
        Ok((id, rx, failed))
    }

    pub(super) fn session_count(&self) -> usize {
        self.sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len()
            + self
                .udp_sessions
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .len()
    }

    pub(super) fn allocate_udp(&self, target: &Target) -> io::Result<(u16, UdpReplyReceiver)> {
        if self.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "反向隧道已关闭",
            ));
        }
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut udp = self
            .udp_sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if sessions.len() + udp.len() >= MAX_SESSIONS {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "反向隧道会话已满",
            ));
        }
        let mut id = self.next.fetch_add(1, Ordering::Relaxed);
        while id == 0 || sessions.contains_key(&id) || udp.contains_key(&id) {
            id = self.next.fetch_add(1, Ordering::Relaxed);
        }
        let (tx, rx) = mpsc::channel(8);
        udp.insert(id, tx);
        let frame = mux::encode_new(id, Network::Udp, target, &[])?;
        if self.writer.try_send(frame).is_err() {
            udp.remove(&id);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "反向隧道写队列已满",
            ));
        }
        Ok((id, rx))
    }

    pub(super) fn remove_udp(&self, id: u16) {
        self.udp_sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&id);
    }

    pub(super) fn remove_session(&self, id: u16) {
        self.sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&id);
    }

    /// 标记异常终止并移除会话；读端排空已交付字节后返回错误。
    fn fail_session(&self, id: u16) {
        let mut sessions = self
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(session) = sessions.remove(&id) {
            session.failed.store(true, Ordering::Release);
        }
    }
}

/// 处理 Bridge 下行帧；返回 `false` 表示隧道应终止。
pub(super) async fn handle_frame(frame: mux::Frame, client: &Arc<ClientInner>) -> bool {
    match frame.status {
        Status::Keep if matches!(frame.network, Some(Network::Udp)) => {
            let (Some(target), Some(chunk)) = (frame.target, frame.payload) else {
                return true;
            };
            let sender = client
                .udp_sessions
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .get(&frame.id)
                .cloned();
            match sender {
                Some(sender) => {
                    if sender.try_send((target, chunk.payload)).is_err() {
                        client.remove_udp(frame.id);
                        let _ = client.writer.try_send(mux::encode_end(frame.id, true));
                    }
                }
                None => {
                    let _ = client.writer.try_send(mux::encode_end(frame.id, true));
                }
            }
            true
        }
        Status::Keep => {
            let Some(chunk) = frame.payload else {
                return true;
            };
            let sender = client
                .sessions
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .get(&frame.id)
                .cloned();
            match sender {
                Some(session) => {
                    // 背压时必须**显式结束会话**：丢弃单个分片后连接继续，
                    // 对端只看到数据少了一段，属于静默损坏。
                    let deadline = Duration::from_millis(client.queue_timeout_ms);
                    let sent =
                        tokio::time::timeout(deadline, session.sender.send(chunk.payload)).await;
                    if !sent.is_ok_and(|result| result.is_ok()) {
                        client.fail_session(frame.id);
                        // 结束帧也要有界等待：写队列也满时，显式断开载体，
                        // 让 Portal 立刻看到隧道结束，而不是留住半条会话。
                        let end = mux::encode_end(frame.id, true);
                        if tokio::time::timeout(deadline, client.writer.send(end))
                            .await
                            .is_err()
                        {
                            client.close();
                        }
                    }
                }
                None => {
                    let _ = client.writer.try_send(mux::encode_end(frame.id, true));
                }
            }
            true
        }
        Status::End => {
            client.remove_session(frame.id);
            client.remove_udp(frame.id);
            true
        }
        Status::KeepAlive => true,
        // 客户端方向不应收到 New；丢弃其负载并继续。
        Status::New => true,
    }
}

pub(super) fn spawn_heartbeat(client: Arc<ClientInner>, ctx: &Arc<Context>) {
    let tracker = ctx.children.clone();
    ctx.children.spawn(tracker.track_future(async move {
        heartbeat_loop(client).await;
    }));
}

async fn heartbeat_loop(client: Arc<ClientInner>) {
    let id = client.next.fetch_add(1, Ordering::Relaxed);
    let control = Target {
        host: Host::Domain(CONTROL_DOMAIN.to_owned()),
        port: 0,
    };
    if let Ok(frame) = mux::encode_new(id, Network::Udp, &control, &[]) {
        let _ = tokio::select! {
            biased;
            _ = client.shutdown.cancelled() => return,
            sent = client.writer.send(frame) => sent,
        };
    }
    let mut interval = tokio::time::interval(HEARTBEAT);
    interval.tick().await;
    loop {
        if client.is_closed() {
            return;
        }
        tokio::select! {
            biased;
            _ = client.shutdown.cancelled() => return,
            _ = client.closed_notify.notified() => return,
            _ = interval.tick() => {}
        }
        if client.is_closed() {
            return;
        }
        let Ok(frame) = mux::encode_data(id, None, &control_message()) else {
            return;
        };
        let sent = tokio::select! {
            biased;
            _ = client.shutdown.cancelled() => return,
            sent = client.writer.send(frame) => sent,
        };
        if sent.is_err() {
            return;
        }
    }
}

/// 手写 protobuf：`Control { state = ACTIVE(0), random = bytes }`。
fn control_message() -> Vec<u8> {
    let mut random = vec![0u8; 64];
    let _ = aws_lc_rs::rand::fill(&mut random);
    let mut message = Vec::with_capacity(3 + random.len());
    // 字段 99，wire type 2。
    message.extend_from_slice(&[0x9a, 0x06]);
    message.push(random.len() as u8);
    message.extend_from_slice(&random);
    message
}
