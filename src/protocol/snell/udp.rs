//! Snell UDP-over-stream 会话管理与编解码。

use super::*;

// ---------------------------------------------------------------------------
// UDP over stream
// ---------------------------------------------------------------------------

struct UdpReply {
    address: SocketAddr,
    payload: bytes::Bytes,
    /// 与关联共享的队列字节额度；drop 时归还。
    _budget: tokio::sync::OwnedSemaphorePermit,
}

/// 单目标的出站方式。
///
/// 直连沿用原有「每目标一个 connected socket + 读任务」；代理出站每目标一个
/// `RoutedUdp`，回程通过 `UdpReply` 汇入同一条记录流。
enum Mapping {
    Direct {
        peer: SocketAddr,
        socket: Arc<UdpSocket>,
        task: AbortHandle,
        last_used: Arc<Mutex<Instant>>,
    },
    Proxied {
        outgoing: mpsc::Sender<crate::udp::QueuedUplink>,
        last_used: Arc<Mutex<Instant>>,
        task: AbortHandle,
    },
}

impl Mapping {
    fn last_used(&self) -> &Arc<Mutex<Instant>> {
        match self {
            Self::Direct { last_used, .. } | Self::Proxied { last_used, .. } => last_used,
        }
    }

    fn task(&self) -> &AbortHandle {
        match self {
            Self::Direct { task, .. } | Self::Proxied { task, .. } => task,
        }
    }

    fn is_proxied(&self) -> bool {
        matches!(self, Self::Proxied { .. })
    }
}

struct UdpAssociation {
    mappings: HashMap<Target, Mapping>,
    route_cache: HashMap<Target, (crate::route::Selected, Instant)>,
    last_expire: Instant,
    tasks: JoinSet<()>,
}

impl UdpAssociation {
    fn new() -> Self {
        Self {
            mappings: HashMap::new(),
            route_cache: HashMap::new(),
            last_expire: Instant::now(),
            tasks: JoinSet::new(),
        }
    }

    fn expire(&mut self, ctx: &forward::Context) {
        let now = Instant::now();
        let ttl = Duration::from_millis(ctx.limits.udp_idle_timeout_ms);
        if now.duration_since(self.last_expire) < (ttl / 2).min(Duration::from_millis(500)) {
            return;
        }
        self.last_expire = now;
        self.route_cache
            .retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(1));
        self.mappings.retain(|_, mapping| {
            let expired = mapping.task().is_finished()
                || mapping
                    .last_used()
                    .lock()
                    .map(|last| now.checked_duration_since(*last).unwrap_or_default() >= ttl)
                    .unwrap_or(true);
            if expired {
                mapping.task().abort();
                false
            } else {
                true
            }
        });
        while self.tasks.try_join_next().is_some() {}
    }

    async fn send(
        &mut self,
        target: Target,
        payload: &[u8],
        ctx: &Arc<forward::Context>,
        inbound: &str,
        replies: &mpsc::Sender<UdpReply>,
    ) -> io::Result<()> {
        // 短周期路由缓存（1 秒），避免高包率 UDP 逐包重跑全表选路。
        let now = Instant::now();
        let selected = if let Some((cached, cached_at)) = self.route_cache.get(&target)
            && now.duration_since(*cached_at) < Duration::from_secs(1)
        {
            cached.clone()
        } else {
            let selected = ctx.udp_selected(inbound, &target).await?;
            if self.route_cache.len() >= ctx.limits.max_udp_targets.max(64) {
                self.route_cache
                    .retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(1));
            }
            if self.route_cache.len() < ctx.limits.max_udp_targets.max(64) {
                self.route_cache
                    .insert(target.clone(), (selected.clone(), now));
            }
            selected
        };
        let proxied = selected.udp_proxied()?;
        if payload.len() > ctx.limits.max_udp_payload {
            return Err(invalid("Snell UDP 载荷超过上限"));
        }
        self.expire(ctx);

        // 路由变化可能改变同一目标的出站方式；旧映射不再适用。
        if self
            .mappings
            .get(&target)
            .is_some_and(|mapping| {
                mapping.is_proxied() != proxied
                    || matches!(mapping, Mapping::Direct { peer, .. } if !selected.allows_cached_peer(*peer))
            })
            && let Some(mapping) = self.mappings.remove(&target)
        {
            mapping.task().abort();
        }

        if proxied {
            if !self.mappings.contains_key(&target) {
                if self.mappings.len() >= ctx.limits.max_udp_targets {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "Snell UDP 目标数量超过上限",
                    ));
                }
                // 回程报头只能表达 IP（`encode_udp_response_address` 接受
                // `SocketAddr`），所以与直连分支一样先把域名解析一次。
                let addresses = ctx.dns.resolve(&target).await?;
                let address = *addresses.first().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "Snell UDP 无可用地址")
                })?;
                let outlet =
                    crate::udp::RoutedUdp::new(ctx.clone(), inbound.to_owned(), target.clone())
                        .await?;
                let (outgoing, rx) = mpsc::channel::<crate::udp::QueuedUplink>(64);
                let last_used = Arc::new(Mutex::new(Instant::now()));
                let reader_ctx = ctx.clone();
                let reader_replies = replies.clone();
                let reader_last = last_used.clone();
                let tracker = ctx.children.clone();
                let task = self.tasks.spawn(tracker.track_future(async move {
                    let mut outlet = outlet;
                    let mut rx = rx;
                    loop {
                        tokio::select! {
                            biased;
                            packet = rx.recv() => {
                                let Some(packet) = packet else { break };
                                if outlet.send(&packet.payload).await.is_err() {
                                    break;
                                }
                            }
                            datagram = outlet.recv() => {
                                let Ok(datagram) = datagram else { break };
                                let payload = datagram.payload;
                                let Some(budget) = reader_ctx
                                    .udp_bytes
                                    .clone()
                                    .try_acquire_many_owned(payload.len().max(1) as u32)
                                    .ok()
                                else {
                                    reader_ctx.stats.drop_packet();
                                    continue;
                                };
                                let reply = UdpReply {
                                    address,
                                    payload,
                                    _budget: budget,
                                };
                                match reader_replies.try_send(reply) {
                                    Ok(()) => {
                                        if let Ok(mut last) = reader_last.lock() {
                                            *last = Instant::now();
                                        }
                                    }
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        reader_ctx.stats.drop_packet();
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                                }
                            }
                        }
                    }
                }));
                self.mappings.insert(
                    target.clone(),
                    Mapping::Proxied {
                        outgoing,
                        last_used,
                        task,
                    },
                );
            }
            let Some(Mapping::Proxied { outgoing, .. }) = self.mappings.get(&target) else {
                return Err(io::Error::other("Snell UDP 映射类型不一致"));
            };
            let Some(queued) = crate::udp::QueuedUplink::reserve(ctx, payload.to_vec()) else {
                return Err(io::ErrorKind::WouldBlock.into());
            };
            outgoing
                .send(queued)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Snell UDP 代理映射失效"))?;
            return Ok(());
        }

        if !self.mappings.contains_key(&target) {
            if self.mappings.len() >= ctx.limits.max_udp_targets {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Snell UDP 目标数量超过上限",
                ));
            }
            let address = ctx.direct_udp_address(&selected, &target).await?;
            let bind = if address.is_ipv4() {
                SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
            } else {
                SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
            };
            let socket = Arc::new(UdpSocket::bind(bind).await?);
            crate::util::prepare_udp_buffers(&socket)?;
            socket.connect(address).await?;

            let read_socket = socket.clone();
            let tx = replies.clone();
            let task_ctx = ctx.clone();
            let tracker = ctx.children.clone();
            let last_used = Arc::new(Mutex::new(Instant::now()));
            let last_received = last_used.clone();
            let task = self.tasks.spawn(tracker.track_future(async move {
                let mut slab =
                    crate::udp::UdpRecvSlab::new(task_ctx.limits.max_udp_payload.saturating_add(1));
                loop {
                    let count = match slab.recv(&read_socket).await {
                        Ok(count) => count,
                        Err(_) => break,
                    };
                    if count > task_ctx.limits.max_udp_payload {
                        slab.discard();
                        task_ctx.stats.drop_packet();
                        continue;
                    }
                    let Some(budget) = task_ctx
                        .udp_bytes
                        .clone()
                        .try_acquire_many_owned(count.max(1) as u32)
                        .ok()
                    else {
                        slab.discard();
                        task_ctx.stats.drop_packet();
                        continue;
                    };
                    let reply = UdpReply {
                        address,
                        payload: slab.take_bytes(),
                        _budget: budget,
                    };
                    match tx.try_send(reply) {
                        Ok(()) => {
                            if let Ok(mut last) = last_received.lock() {
                                *last = Instant::now();
                            }
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            task_ctx.stats.drop_packet();
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
            }));

            self.mappings.insert(
                target.clone(),
                Mapping::Direct {
                    peer: address,
                    socket,
                    task,
                    last_used,
                },
            );
        }

        let mapping = self
            .mappings
            .get(&target)
            .ok_or_else(|| io::Error::other("Snell UDP 映射缺失"))?;
        let Mapping::Direct { socket, .. } = mapping else {
            return Err(io::Error::other("Snell UDP 映射类型不一致"));
        };
        let sent = socket.send(payload).await?;
        if sent != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Snell UDP 发送不完整",
            ));
        }
        if let Ok(mut last) = mapping.last_used().lock() {
            *last = Instant::now();
        }
        ctx.stats.uplink.fetch_add(sent as u64, Ordering::Relaxed);
        Ok(())
    }

    async fn close(&mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
        self.mappings.clear();
    }
}

pub(super) async fn serve_udp<R, W>(
    reader: &mut Reader<R>,
    writer: &mut Writer<W>,
    ctx: &Arc<forward::Context>,
    tag: &str,
    traffic: Option<Arc<crate::telemetry::UserCounters>>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let _slot = ctx
        .udp_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "Snell UDP 关联上限"))?;
    let _gauge = ctx.stats.enter(Gauge::Udp);

    let (replies, mut incoming) = mpsc::channel(ctx.limits.udp_queue_packets.max(1));
    let mut association = UdpAssociation::new();
    let idle = Duration::from_millis(ctx.limits.udp_idle_timeout_ms);
    let mut deadline = Instant::now() + idle;

    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            record = reader.read_record() => {
                match record {
                    Ok(Some(payload)) => {
                        let (target, data) = decode_udp_request(&payload)?;
                        if data.len() > ctx.limits.max_udp_payload {
                            ctx.stats.drop_packet();
                            continue;
                        }
                        match association.send(target, &data, ctx, tag, &replies).await {
                            Ok(()) => deadline = Instant::now() + idle,
                            Err(_) => {
                                // 路由拒绝、目标上限、解析失败等只丢弃该数据报，
                                // 不静默改变隧道语义；协议错误已在上方返回。
                                ctx.stats.drop_packet();
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(error) => return Err(error),
                }
            }
            reply = incoming.recv() => {
                let Some(reply) = reply else { break; };
                let mut frame = Vec::with_capacity(19 + reply.payload.len());
                encode_udp_response_address(reply.address, &mut frame);
                if frame.len() + reply.payload.len() > writer.max_payload() {
                    ctx.stats.drop_packet();
                    continue;
                }
                frame.extend_from_slice(&reply.payload);
                writer.write_packet(&frame).await?;
                ctx.stats
                    .downlink
                    .fetch_add(reply.payload.len() as u64, Ordering::Relaxed);
                if let Some(traffic) = &traffic {
                    traffic.add(false, reply.payload.len());
                }
                deadline = Instant::now() + idle;
            }
        }
    }

    association.close().await;
    Ok(())
}

/// 客户端 UDP 记录：[0x01][目标地址][载荷]。
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode_udp_request(bytes: &[u8]) {
    let _ = decode_udp_request(bytes);
}

pub(super) fn decode_udp_request(bytes: &[u8]) -> io::Result<(Target, Vec<u8>)> {
    let mut cursor = Cursor::new(bytes);
    if cursor.u8()? != UDP_COMMAND_FORWARD {
        return Err(invalid("不支持的 Snell UDP 命令"));
    }
    let target = read_udp_request_address(&mut cursor)?;
    Ok((target, cursor.remaining().to_vec()))
}

/// UDP 目标地址：
/// * 首字节 0x00：随后是地址族 0x04/0x06、IP 字节、端口。
/// * 首字节非 0：视为域名长度，随后是域名字符串、端口。
fn read_udp_request_address(cursor: &mut Cursor<'_>) -> io::Result<Target> {
    let first = cursor.u8()?;
    if first != 0x00 {
        let host = parse_host(cursor.bytes(usize::from(first))?)?;
        let port = cursor.u16_be()?;
        return Ok(Target { host, port });
    }

    let family = cursor.u8()?;
    let host = match family {
        ADDRESS_TYPE_IPV4 => {
            let octets: [u8; 4] = cursor
                .bytes(4)?
                .try_into()
                .map_err(|_| invalid("Snell IPv4 地址被截断"))?;
            Host::Ip(Ipv4Addr::from(octets).into())
        }
        ADDRESS_TYPE_IPV6 => {
            let octets: [u8; 16] = cursor
                .bytes(16)?
                .try_into()
                .map_err(|_| invalid("Snell IPv6 地址被截断"))?;
            Host::Ip(Ipv6Addr::from(octets).into())
        }
        // 上游 v5 对未知地址族会“吞掉两字节并继续”，这里改为 fail-closed。
        _ => return Err(invalid("不支持的 Snell UDP 地址族")),
    };
    let port = cursor.u16_be()?;
    Ok(Target { host, port })
}

/// 服务端 UDP 应答地址只使用字面 IP（客户端不接受域名来源）。
pub(super) fn encode_udp_response_address(address: SocketAddr, out: &mut Vec<u8>) {
    match address {
        SocketAddr::V4(v4) => {
            out.push(ADDRESS_TYPE_IPV4);
            out.extend_from_slice(&v4.ip().octets());
        }
        SocketAddr::V6(v6) => {
            out.push(ADDRESS_TYPE_IPV6);
            out.extend_from_slice(&v6.ip().octets());
        }
    }
    out.extend_from_slice(&address.port().to_be_bytes());
}
