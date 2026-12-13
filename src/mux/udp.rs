use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex as StdMutex, atomic::Ordering},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::{AbortHandle, JoinSet},
    time::{Instant, timeout},
};

use super::{
    Event,
    global::{GlobalKey, release_global},
    invalid,
};
use crate::{forward::Context, route::ProxyOutbound, session::Target};

/// 单个 UDP 关联；内部按目标维护 connected UDP socket。
///
/// 不直接复用 `crate::udp::Association`：该类型是 `udp` 模块私有实现，未暴露
/// 可在不修改既有文件的前提下复用的 API。
#[derive(Clone)]
pub(super) struct UdpAssociation {
    pub(super) inner: Arc<UdpInner>,
}

impl UdpAssociation {
    pub(super) fn new(ctx: Arc<Context>, inbound: String, key: u64) -> Self {
        Self {
            inner: Arc::new(UdpInner::new(ctx, inbound, key, None)),
        }
    }

    pub(super) fn key(&self) -> u64 {
        self.inner.key
    }

    pub(super) fn set_sink(&self, sender: mpsc::Sender<Event>, owner: u64, budget: Arc<Semaphore>) {
        self.inner.set_sink(sender, owner, budget);
    }

    /// 让关联本身持有活动槽，直到它被真正回收（含 GlobalID 宽限期）。
    pub(super) fn hold_slot(&self, slot: OwnedSemaphorePermit) {
        self.inner.hold_slot(slot);
    }

    pub(super) async fn detach(&self, owner: u64) {
        self.inner.detach(owner).await;
    }

    pub(super) async fn send(&self, target: Target, payload: &[u8]) -> io::Result<()> {
        self.inner.send(target, payload).await
    }
}

pub(super) struct UdpInner {
    ctx: Arc<Context>,
    inbound: String,
    key: u64,
    /// 由 GlobalID 建立的关联才进入宽限期登记表；键含实例、入口与账户。
    global_key: Option<GlobalKey>,
    mappings: tokio::sync::Mutex<HashMap<Target, UdpMapping>>,
    /// 单上游 SOCKS5 UDP 中继；与直连映射互斥使用。
    relay: tokio::sync::Mutex<Option<MuxRelay>>,
    tasks: StdMutex<JoinSet<()>>,
    sink: StdMutex<Option<Sink>>,
    /// 活动槽由关联本身持有，而不是由 Mux 会话持有。
    ///
    /// GlobalID 关联结束后仍会在登记表里保留 60 秒，这段时间它的映射与
    /// 上游中继仍握着 socket。若活动槽随会话释放，宽限期内的关联就不再
    /// 计入 `max_udp_associations`，等于绕过该上限。因此槽随 `UdpInner`
    /// 存活，直到关联真正被回收。
    slot: StdMutex<Option<OwnedSemaphorePermit>>,
    route_cache: StdMutex<HashMap<Target, (crate::route::Selected, Instant)>>,
    last_expire: StdMutex<Instant>,
}

struct MuxRelay {
    proxy: Arc<ProxyOutbound>,
    socket: Arc<UdpSocket>,
    // 仅用于保活；丢弃连接即通知上游释放 UDP 关联。
    _control: crate::forward::RelayControl,
    task: AbortHandle,
    last_used: Arc<StdMutex<Instant>>,
}

struct Sink {
    sender: mpsc::Sender<Event>,
    owner: u64,
    budget: Arc<Semaphore>,
}

struct UdpMapping {
    peer: SocketAddr,
    socket: Arc<UdpSocket>,
    task: AbortHandle,
    last_used: Arc<StdMutex<Instant>>,
}

impl UdpInner {
    pub(super) fn new(
        ctx: Arc<Context>,
        inbound: String,
        key: u64,
        global_key: Option<GlobalKey>,
    ) -> Self {
        Self {
            ctx,
            inbound,
            key,
            global_key,
            mappings: tokio::sync::Mutex::new(HashMap::new()),
            relay: tokio::sync::Mutex::new(None),
            tasks: StdMutex::new(JoinSet::new()),
            sink: StdMutex::new(None),
            slot: StdMutex::new(None),
            route_cache: StdMutex::new(HashMap::new()),
            last_expire: StdMutex::new(Instant::now()),
        }
    }

    /// 把活动槽转交给关联本身，使宽限期内仍占用配额。
    fn hold_slot(&self, slot: OwnedSemaphorePermit) {
        *self.slot.lock().unwrap_or_else(|error| error.into_inner()) = Some(slot);
    }

    /// 主动归还活动槽。代清理（停机/重载）时调用：此时关联可能仍被调用方
    /// 的 `Arc` 持有，不主动释放就会把配额留在未归还状态。
    pub(super) fn release_slot(&self) {
        let _ = self
            .slot
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
    }

    fn set_sink(&self, sender: mpsc::Sender<Event>, owner: u64, budget: Arc<Semaphore>) {
        let previous = self
            .sink
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .replace(Sink {
                sender,
                owner,
                budget,
            });
        if let Some(previous) = previous
            && previous.owner != owner
        {
            // 旧连接若仍存活，让它尽快发出 End；失败只表示对方已退出。
            let _ = previous.sender.try_send(Event::ForceEnd {
                key: self.key,
                owner: previous.owner,
            });
        }
    }

    pub(super) async fn detach(&self, owner: u64) {
        let detached = {
            let mut sink = self.sink.lock().unwrap_or_else(|error| error.into_inner());
            if sink.as_ref().is_some_and(|sink| sink.owner == owner) {
                *sink = None;
                true
            } else {
                false
            }
        };
        if !detached {
            return;
        }
        // GlobalID 关联按 Xray 语义保留映射与套接字进入宽限期，供同一
        // GlobalID 的新会话续接；非 GlobalID 关联没有登记表持有，随
        // `Session` 释放时由 `UdpInner::drop` 中止任务并关闭套接字。
        if let Some(global_key) = &self.global_key {
            release_global(global_key.clone(), owner, self.ctx.shutdown.clone());
        }
    }

    fn current_sink(&self) -> Option<(mpsc::Sender<Event>, u64, Arc<Semaphore>)> {
        self.sink
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .map(|sink| (sink.sender.clone(), sink.owner, sink.budget.clone()))
    }

    async fn send(self: &Arc<Self>, target: Target, payload: &[u8]) -> io::Result<()> {
        // QUIC Initial SNI 只参与出站选择，实际发送目标保持不变。
        let route = self.ctx.udp_route_target(&self.inbound, &target, payload);
        let now = Instant::now();
        let selected = if route == target
            && let Some((cached, cached_at)) = self
                .route_cache
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .get(&target)
                .filter(|(_, at)| now.duration_since(*at) < Duration::from_secs(1))
                .cloned()
        {
            let _ = cached_at;
            cached
        } else {
            let selected = self
                .ctx
                .udp_selected_routed(&self.inbound, &route, &target)
                .await?;
            if route == target {
                let mut cache = self
                    .route_cache
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if cache.len() >= self.ctx.limits.max_udp_targets.max(64) {
                    cache.retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(1));
                }
                if cache.len() < self.ctx.limits.max_udp_targets.max(64) {
                    cache.insert(target.clone(), (selected.clone(), now));
                }
            }
            selected
        };
        // `reverse` 出站的 proxy 为空，但它是独立上游；只判断 `.proxy`
        // 会把它当直连，把反向目标当普通目标发出去。
        selected.udp_proxied()?;
        // 传 `Arc`：此前每包深拷贝一份出站配置。
        let proxy = selected.proxy.clone();
        if payload.len() > self.ctx.limits.max_udp_payload {
            return Err(invalid("Mux UDP 载荷过长"));
        }
        let deadline = Duration::from_millis(self.ctx.limits.dial_timeout_ms);
        if let Some(proxy) = proxy {
            return self.send_proxy(proxy, target, payload, deadline).await;
        }
        let mut mappings = self.mappings.lock().await;
        {
            let mut last = self
                .last_expire
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let ttl = Duration::from_millis(self.ctx.limits.udp_idle_timeout_ms);
            if now.duration_since(*last) >= (ttl / 2).min(Duration::from_millis(500)) {
                *last = now;
                self.expire(&mut mappings);
            }
        }
        if mappings
            .get(&target)
            .is_some_and(|mapping| !selected.allows_cached_peer(mapping.peer))
            && let Some(mapping) = mappings.remove(&target)
        {
            mapping.task.abort();
        }

        let need_create = !mappings.contains_key(&target);
        if need_create && mappings.len() >= self.ctx.limits.max_udp_targets {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "Mux UDP 目标上限",
            ));
        }

        let socket = if need_create {
            // 释放 mappings 锁后再执行 DNS 解析与 socket 建连，避免慢 DNS 阻塞同会话其他 UDP 目标。
            drop(mappings);
            let address = self.ctx.direct_udp_address(&selected, &target).await?;
            let socket = Arc::new(UdpSocket::bind(wildcard(address.ip())).await?);
            socket.connect(address).await?;

            let mut mappings = self.mappings.lock().await;
            if let Some(existing) = mappings.get(&target) {
                existing.socket.clone()
            } else {
                if mappings.len() >= self.ctx.limits.max_udp_targets {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Mux UDP 目标上限",
                    ));
                }
                let read_socket = socket.clone();
                let weak = Arc::downgrade(self);
                let last_used = Arc::new(StdMutex::new(Instant::now()));
                let read_last_used = last_used.clone();
                let ctx = self.ctx.clone();
                let max_payload = ctx.limits.max_udp_payload;
                let key = self.key;
                let tracker = ctx.children.clone();
                let buf_cap = max_payload.clamp(2048, 65_536);
                let task = {
                    let mut tasks = self.tasks.lock().unwrap_or_else(|error| error.into_inner());
                    tasks.spawn(tracker.track_future(async move {
                        let mut buffer = vec![0u8; buf_cap];
                        loop {
                            let count = match read_socket.recv(&mut buffer).await {
                                Ok(count) => count,
                                Err(_) => break,
                            };
                            if count > max_payload {
                                ctx.stats.drop_packet();
                                continue;
                            }
                            // 只临时持有 association，避免读任务反过来延长关联生命周期。
                            let sink = match weak.upgrade() {
                                Some(inner) => inner.current_sink(),
                                None => break,
                            };
                            let Some((sender, owner, budget)) = sink else {
                                continue;
                            };
                            let permit = match budget
                                .clone()
                                .acquire_many_owned(count.max(1) as u32)
                                .await
                            {
                                Ok(permit) => permit,
                                Err(_) => break,
                            };
                            let payload = buffer[..count].to_vec();
                            *read_last_used
                                .lock()
                                .unwrap_or_else(|error| error.into_inner()) = Instant::now();
                            if sender
                                .send(Event::UdpReply {
                                    key,
                                    owner,
                                    target: Target::from(address),
                                    payload,
                                    _budget: permit,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }))
                };
                mappings.insert(
                    target.clone(),
                    UdpMapping {
                        peer: address,
                        socket: socket.clone(),
                        task,
                        last_used,
                    },
                );
                socket
            }
        } else {
            let existing = mappings
                .get(&target)
                .ok_or_else(|| io::Error::other("Mux UDP 映射缺失"))?;
            let sock = existing.socket.clone();
            *existing
                .last_used
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = now;
            drop(mappings);
            sock
        };

        let count = timeout(deadline, socket.send(payload))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mux UDP 发送超时"))??;
        if count != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Mux UDP 不完整发送",
            ));
        }
        self.ctx
            .stats
            .uplink
            .fetch_add(count as u64, Ordering::Relaxed);
        Ok(())
    }

    /// 经 SOCKS5 上游转发；同一关联只允许一个上游。
    async fn send_proxy(
        self: &Arc<Self>,
        proxy: Arc<ProxyOutbound>,
        target: Target,
        payload: &[u8],
        deadline: Duration,
    ) -> io::Result<()> {
        let mut relay = self.relay.lock().await;
        let ttl = Duration::from_millis(self.ctx.limits.udp_idle_timeout_ms);
        let stale = relay.as_ref().is_some_and(|relay| {
            relay.task.is_finished()
                || relay
                    .last_used
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .elapsed()
                    >= ttl
        });
        if stale && let Some(previous) = relay.take() {
            previous.task.abort();
        }
        if let Some(existing) = relay.as_ref() {
            if !Arc::ptr_eq(&existing.proxy, &proxy) && *existing.proxy != *proxy {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "同一 Mux UDP 关联只能使用同一个上游代理",
                ));
            }
        } else {
            let connection = crate::forward::dial_udp_relay(&self.ctx, &proxy).await?;
            let socket = connection.socket;
            let read_socket = socket.clone();
            let weak = Arc::downgrade(self);
            let last_used = Arc::new(StdMutex::new(Instant::now()));
            let read_last_used = last_used.clone();
            let ctx = self.ctx.clone();
            let max_payload = ctx.limits.max_udp_payload;
            let key = self.key;
            let tracker = ctx.children.clone();
            let task = {
                let mut tasks = self.tasks.lock().unwrap_or_else(|error| error.into_inner());
                tasks.spawn(tracker.track_future(async move {
                    let mut buffer = vec![0u8; 65_536];
                    loop {
                        let count = match read_socket.recv(&mut buffer).await {
                            Ok(count) => count,
                            Err(_) => break,
                        };
                        let Some((reply_target, payload)) =
                            crate::outbound::socks5_udp_parse(&buffer[..count])
                        else {
                            // 分片与畸形报文直接丢弃。
                            ctx.stats.drop_packet();
                            continue;
                        };
                        if payload.len() > max_payload {
                            ctx.stats.drop_packet();
                            continue;
                        }
                        let sink = match weak.upgrade() {
                            Some(inner) => inner.current_sink(),
                            None => break,
                        };
                        let Some((sender, owner, budget)) = sink else {
                            continue;
                        };
                        let permit = match budget
                            .clone()
                            .acquire_many_owned(payload.len().max(1) as u32)
                            .await
                        {
                            Ok(permit) => permit,
                            Err(_) => break,
                        };
                        let payload = payload.to_vec();
                        *read_last_used
                            .lock()
                            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
                        if sender
                            .send(Event::UdpReply {
                                key,
                                owner,
                                target: reply_target,
                                payload,
                                _budget: permit,
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }))
            };
            *relay = Some(MuxRelay {
                proxy,
                socket,
                _control: connection.control,
                task,
                last_used,
            });
        }
        let active = relay
            .as_ref()
            .ok_or_else(|| io::Error::other("Mux UDP 中继缺失"))?;
        let datagram = crate::outbound::socks5_udp_encode(&target, payload)?;
        let count = timeout(deadline, active.socket.send(&datagram))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mux UDP 发送超时"))??;
        if count != datagram.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Mux UDP 不完整发送",
            ));
        }
        *active
            .last_used
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
        self.ctx
            .stats
            .uplink
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn expire(&self, mappings: &mut HashMap<Target, UdpMapping>) {
        let ttl = Duration::from_millis(self.ctx.limits.udp_idle_timeout_ms);
        mappings.retain(|_, mapping| {
            let expired = mapping.task.is_finished()
                || mapping
                    .last_used
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .elapsed()
                    >= ttl;
            if expired {
                mapping.task.abort();
            }
            !expired
        });
        let mut tasks = self.tasks.lock().unwrap_or_else(|error| error.into_inner());
        while tasks.try_join_next().is_some() {}
    }
}

impl Drop for UdpInner {
    fn drop(&mut self) {
        let mut tasks = self.tasks.lock().unwrap_or_else(|error| error.into_inner());
        tasks.abort_all();
    }
}

fn wildcard(ip: IpAddr) -> SocketAddr {
    SocketAddr::new(
        if ip.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        },
        0,
    )
}
