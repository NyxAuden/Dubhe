//! 反向 Mux portal（Xray `app/reverse` 的 portal 侧）。
//!
//! 入站 VLESS 命令 4（`v1.rvs.cool`）不拨号目标，而是把该连接注册为一条
//! 反向隧道；隧道上运行 Mux 客户端，普通流量经 `reverse` 出站打开会话，
//! 由远端 Bridge（Mux 服务端）拨号。本模块只实现 portal 侧所需的最小
//! 子集：TCP 会话、End/Keep 处理、Control 心跳与有界资源。

use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex as StdMutex, Weak, atomic::AtomicU16},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{Notify, Semaphore, mpsc},
};
use tokio_util::sync::CancellationToken;

mod carrier;
mod stream;

pub(crate) use stream::{UdpReceiver, UdpSender};

use carrier::{ClientInner, handle_frame, spawn_heartbeat};
use stream::SessionStream;

use crate::{
    config::Config,
    forward::{Context, Upstream},
    mux,
    route::ProxyOutbound,
    session::Target,
};

/// 单条反向隧道允许的并发 Mux 会话数。
const MAX_SESSIONS: usize = 256;
/// 单 portal 允许的并发反向隧道数。
const MAX_CARRIERS: usize = 64;

/// 所有 `reverse` 出站对应的 portal；按出站 tag 索引。
#[derive(Default)]
pub(crate) struct Registry {
    portals: HashMap<String, Arc<Portal>>,
}

struct Portal {
    clients: StdMutex<Vec<Weak<ClientInner>>>,
    route_fallback: bool,
}

impl Registry {
    pub(crate) fn new(config: &Config) -> anyhow::Result<Self> {
        let mut portals = HashMap::new();
        for outbound in &config.outbounds {
            let crate::config::OutboundSpec::Reverse(reverse) = &outbound.spec else {
                continue;
            };
            portals.insert(
                outbound.tag.clone(),
                Arc::new(Portal {
                    clients: StdMutex::new(Vec::new()),
                    route_fallback: reverse.route_fallback,
                }),
            );
        }
        Ok(Self { portals })
    }

    pub(crate) fn allows_route_fallback(&self, tag: &str) -> bool {
        self.portals
            .get(tag)
            .is_some_and(|portal| portal.route_fallback)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.portals.is_empty()
    }

    /// 把一条已认证的入站连接注册为反向隧道。
    pub(crate) fn attach<S>(&self, tag: &str, stream: S, ctx: &Arc<Context>) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let Some(portal) = self.portals.get(tag) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "反向 portal 不存在",
            ));
        };
        let (mut read, mut write) = tokio::io::split(stream);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
        let inner = Arc::new(ClientInner {
            writer: tx,
            sessions: StdMutex::new(HashMap::new()),
            udp_sessions: StdMutex::new(HashMap::new()),
            next: AtomicU16::new(1),
            queue_timeout_ms: ctx.limits.dial_timeout_ms,
            shutdown: ctx.shutdown.clone(),
            closed: StdMutex::new(false),
            closed_notify: Notify::new(),
        });
        {
            // 检查与占位必须在派生读写任务前在同一把锁里完成，避免超限时泄漏后台任务。
            let mut clients = portal
                .clients
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            clients.retain(|client| client.upgrade().is_some_and(|client| !client.is_closed()));
            if clients.len() >= MAX_CARRIERS {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "反向隧道数量已满",
                ));
            }
            clients.push(Arc::downgrade(&inner));
        }

        let writer_inner = inner.clone();
        let tracker = ctx.children.clone();
        ctx.children.spawn(tracker.track_future(async move {
            loop {
                if writer_inner.is_closed() {
                    break;
                }
                let frame = tokio::select! {
                    biased;
                    _ = writer_inner.shutdown.cancelled() => break,
                    _ = writer_inner.closed_notify.notified() => break,
                    frame = rx.recv() => frame,
                };
                let Some(frame) = frame else { break };
                // 对端不读时 write_all 会一直等窗口；停机必须能打断它。
                let written = tokio::select! {
                    biased;
                    _ = writer_inner.shutdown.cancelled() => break,
                    result = write.write_all(&frame) => result,
                };
                if written.is_err() {
                    break;
                }
            }
            // 正常关闭给有界的优雅 flush；强停要能打断**已经开始**的 flush，
            // 只在进入前检查一次会让已开始的刷新一直等到超时。
            let grace = Duration::from_millis(writer_inner.queue_timeout_ms);
            tokio::select! {
                biased;
                _ = writer_inner.shutdown.cancelled() => {}
                _ = tokio::time::timeout(grace, write.shutdown()) => {}
            }
            writer_inner.close();
        }));

        let budget = Arc::new(Semaphore::new(256 * 1024));
        let reader_inner = inner.clone();
        ctx.children.spawn(tracker.track_future(async move {
            loop {
                let frame = tokio::select! {
                    biased;
                    _ = reader_inner.shutdown.cancelled() => break,
                    frame = mux::read_frame(&mut read, &budget) => frame,
                };
                let Ok(Some(frame)) = frame else { break };
                let handled = tokio::select! {
                    biased;
                    _ = reader_inner.shutdown.cancelled() => false,
                    handled = handle_frame(frame, &reader_inner) => handled,
                };
                if !handled {
                    break;
                }
            }
            reader_inner.close();
        }));

        spawn_heartbeat(inner.clone(), ctx);
        Ok(())
    }

    /// 通过指定 portal 的最新可用隧道打开一条 Mux 会话。
    pub(crate) async fn open(&self, tag: &str, target: &Target) -> io::Result<Upstream> {
        let Some(portal) = self.portals.get(tag) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "反向 portal 不存在",
            ));
        };
        let client = {
            let clients = portal
                .clients
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            clients
                .iter()
                .rev()
                .filter_map(Weak::upgrade)
                .find(|client| !client.is_closed() && client.session_count() < MAX_SESSIONS)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "没有可用的反向隧道"))?
        };
        let (id, incoming, failed) = client.allocate(target)?;
        let queue_timeout_ms = client.queue_timeout_ms;
        Ok(Upstream::from_parts(
            Box::new(SessionStream {
                id,
                client,
                incoming,
                outgoing: None,
                buffer: Vec::new(),
                offset: 0,
                shutdown: false,
                failed,
                queue_timeout_ms,
                shutdown_since: None,
            }),
            // 反向隧道没有真实本地地址；SOCKS5 应答使用通配地址。
            Some(std::net::SocketAddr::from(([0, 0, 0, 0], 0))),
            None,
        ))
    }
}

impl Registry {
    /// 通过指定 portal 的最新可用隧道打开一条 Mux UDP 会话。
    pub(crate) fn open_udp(
        &self,
        tag: &str,
        target: &Target,
    ) -> io::Result<(UdpSender, UdpReceiver)> {
        let Some(portal) = self.portals.get(tag) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "反向 portal 不存在",
            ));
        };
        let client = {
            let clients = portal
                .clients
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            clients
                .iter()
                .rev()
                .filter_map(Weak::upgrade)
                .find(|client| !client.is_closed() && client.session_count() < MAX_SESSIONS)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "没有可用的反向隧道"))?
        };
        let (id, incoming) = client.allocate_udp(target)?;
        Ok((UdpSender { id, client }, UdpReceiver { incoming }))
    }
}

/// Bridge 后台循环：主动拨入 Portal，完成 VLESS 命令 4 后在隧道上运行
/// Mux 服务端；连接结束后按配置间隔重连。
pub(crate) async fn bridge_loop(
    ctx: Arc<Context>,
    tag: String,
    proxy: Arc<ProxyOutbound>,
    reconnect: Duration,
    stop: CancellationToken,
    force: CancellationToken,
) {
    loop {
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = force.cancelled() => return,
            result = bridge_once(ctx.clone(), tag.clone(), proxy.clone()) => result,
        };
        if let Err(error) = result {
            tracing::debug!(event = "reverse_bridge_disconnected", bridge = %tag, kind = ?error.kind());
        }
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = force.cancelled() => return,
            _ = tokio::time::sleep(reconnect) => {}
        }
    }
}

async fn bridge_once(ctx: Arc<Context>, tag: String, proxy: Arc<ProxyOutbound>) -> io::Result<()> {
    let stream = ctx.dial_proxy_transport(&proxy, false).await?;
    let stream = crate::outbound::vless_reverse_connect(stream, &proxy).await?;
    // Portal 可通过同一隧道建立 Mux UDP 会话；Bridge 侧按本地路由拨出。
    mux::serve(stream, ctx, tag, true, None).await
}

#[cfg(test)]
mod tests;
