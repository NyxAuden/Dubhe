//! TUIC v5 UDP 数据报/单向流会话、分片重组与回程投递。

use super::*;

/// 数据报接收循环。认证前的数据报直接丢弃；认证后的非法数据报关闭连接。
pub(super) async fn datagram_loop(
    shared: Arc<SessionShared>,
    mut auth: watch::Receiver<AuthState>,
    fatal: mpsc::Sender<()>,
) {
    // 与上游一致：认证完成前不消费数据报，让它们在 QUIC 接收缓冲中排队；
    // 缓冲由 transport.datagram_receive_buffer_size 严格限制。
    tokio::select! {
        biased;
        _ = shared.cancel.cancelled() => return,
        authenticated = wait_auth(&mut auth) => {
            if authenticated.is_none() {
                return;
            }
        }
    }
    loop {
        tokio::select! {
            biased;
            _ = shared.cancel.cancelled() => return,
            received = shared.connection.read_datagram() => {
                let Ok(datagram) = received else { return; };
                let command = match wire::decode_command_header(&datagram) {
                    Ok(command) => command,
                    Err(_) => {
                        let _ = fatal.try_send(());
                        return;
                    }
                };
                match command {
                    wire::Command::Heartbeat => {}
                    wire::Command::Packet => {
                        let body = match wire::decode_udp_body(&datagram[2..]) {
                            Ok(body) => body,
                            Err(_) => {
                                let _ = fatal.try_send(());
                                return;
                            }
                        };
                        if body.payload.len() > shared.options.max_udp_payload {
                            shared.ctx.stats.drop_packet();
                            continue;
                        }
                        let Some(budget) = reserve_budget(&shared.ctx, body.payload.len()) else {
                            shared.ctx.stats.drop_packet();
                            continue;
                        };
                        let packet = UdpPacket {
                            session_id: body.session_id,
                            packet_id: body.packet_id,
                            fragment_total: body.fragment_total,
                            fragment_id: body.fragment_id,
                            destination: body.destination,
                            payload: body.payload.to_vec(),
                            _budget: Some(budget),
                        };
                        shared.route_udp(packet, Carrier::Datagram).await;
                    }
                    _ => {
                        let _ = fatal.try_send(());
                        return;
                    }
                }
            }
        }
    }
}

/// 定期清理空闲或已结束的 UDP 会话。
pub(super) async fn udp_sweeper(shared: Arc<SessionShared>) {
    let timeout_ms = duration_ms(shared.options.udp_idle_timeout);
    let period = shared
        .options
        .udp_idle_timeout
        .checked_div(2)
        .unwrap_or(Duration::from_secs(1))
        .max(Duration::from_millis(200));
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shared.cancel.cancelled() => return,
            _ = ticker.tick() => {
                let now = now_ms();
                let stale = {
                    let mut guard = shared.udp.lock().await;
                    let ids: Vec<u16> = guard
                        .iter()
                        .filter(|(_, session)| {
                            session.task.as_ref().is_none_or(JoinHandle::is_finished)
                                || now.saturating_sub(session.last_used.load(Ordering::Relaxed))
                                    >= timeout_ms
                        })
                        .map(|(id, _)| *id)
                        .collect();
                    ids.into_iter()
                        .filter_map(|id| guard.remove(&id))
                        .collect::<Vec<_>>()
                };
                for mut session in stale {
                    session.cancel.cancel();
                    if let Some(task) = session.task.take() {
                        task.abort();
                    }
                }
            }
        }
    }
}

/// 单个 UDP 会话：解析目标、维护一个 IPv4/IPv6 无连接套接字，并把回包送回 QUIC。
pub(super) async fn udp_session_loop(
    mut receiver: mpsc::Receiver<UdpPacket>,
    info: Arc<UdpSessionInfo>,
) {
    let _gauge = info.shared.stats.enter(Gauge::Udp);
    let mut defrag = Defrag::new();
    let mut sockets: [Option<Arc<UdpSocket>>; 2] = [None, None];
    let mut readers: Vec<JoinHandle<()>> = Vec::new();
    let mut targets: HashMap<Target, UdpTarget> = HashMap::new();
    let mut route_cache: HashMap<Target, (crate::route::Selected, Instant)> = HashMap::new();

    loop {
        tokio::select! {
            biased;
            _ = info.cancel.cancelled() => break,
            packet = receiver.recv() => {
                let Some(packet) = packet else { break; };
                info.touch();
                defrag.expire();
                let Some(mut packet) = defrag.feed(packet) else {
                    continue;
                };
                if packet.payload.len() > info.max_udp_payload {
                    info.shared.stats.drop_packet();
                    continue;
                }
                if packet._budget.is_none() {
                    match reserve_budget(&info.shared, packet.payload.len()) {
                        Some(budget) => packet._budget = Some(budget),
                        None => {
                            info.shared.stats.drop_packet();
                            continue;
                        }
                    }
                }
                let target = match address_to_target(&packet.destination) {
                    Ok(target) => target,
                    Err(_) => {
                        info.shared.stats.drop_packet();
                        continue;
                    }
                };
                // 短周期路由缓存（1 秒），避免高包率 UDP 逐包重跑全表选路。
                let now = Instant::now();
                let selected = if let Some((cached, cached_at)) = route_cache.get(&target)
                    && now.duration_since(*cached_at) < Duration::from_secs(1)
                {
                    cached.clone()
                } else {
                    let Ok(selected) = info.shared.udp_selected(&info.tag, &target).await else {
                        continue;
                    };
                    if route_cache.len() >= info.max_udp_targets.max(64) {
                        route_cache
                            .retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(1));
                    }
                    if route_cache.len() < info.max_udp_targets.max(64) {
                        route_cache.insert(target.clone(), (selected.clone(), now));
                    }
                    selected
                };
                let Ok(proxied) = selected.udp_proxied() else {
                    continue;
                };
                // 路由变化可能改变同一目标的出站方式；旧映射不再适用。
                if targets
                    .get(&target)
                    .is_some_and(|entry| {
                        entry.is_proxied() != proxied
                            || matches!(entry, UdpTarget::Direct(peer) if !selected.allows_cached_peer(*peer))
                    })
                {
                    targets.remove(&target);
                }

                if proxied {
                    if !targets.contains_key(&target) {
                        if targets.len() >= info.max_udp_targets {
                            info.shared.stats.drop_packet();
                            continue;
                        }
                        let Ok(outlet) = crate::udp::RoutedUdp::new(
                            info.shared.clone(),
                            info.tag.clone(),
                            target.clone(),
                        )
                        .await
                        else {
                            info.shared.stats.drop_packet();
                            continue;
                        };
                        let (outgoing, rx) = mpsc::channel::<crate::udp::QueuedUplink>(64);
                        let task = spawn_proxied_reply_reader(target.clone(), outlet, rx, info.clone());
                        targets.insert(
                            target.clone(),
                            UdpTarget::Proxied { outgoing, task },
                        );
                    }
                    let Some(UdpTarget::Proxied { outgoing, .. }) = targets.get(&target) else {
                        info.shared.stats.drop_packet();
                        continue;
                    };
                    let Some(queued) =
                        crate::udp::QueuedUplink::reserve(&info.shared, packet.payload.clone())
                    else {
                        info.shared.stats.drop_packet();
                        continue;
                    };
                    match outgoing.send(queued).await {
                        Ok(()) => {
                            info.shared
                                .stats
                                .uplink
                                .fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
                            if let Some(traffic) = &info.traffic {
                                traffic.add(true, packet.payload.len());
                            }
                            info.touch();
                        }
                        Err(_) => info.shared.stats.drop_packet(),
                    }
                    continue;
                }

                let address = if let Some(entry) = targets.get(&target) {
                    match entry {
                        UdpTarget::Direct(address) => *address,
                        // 已验证 `proxied` 为假，不会走到这里。
                        UdpTarget::Proxied { .. } => continue,
                    }
                } else {
                    if targets.len() >= info.max_udp_targets {
                        info.shared.stats.drop_packet();
                        continue;
                    }
                    let resolved = match info.shared.direct_udp_address(&selected, &target).await {
                        Ok(address) => address,
                        Err(_) => {
                            info.shared.stats.drop_packet();
                            continue;
                        }
                    };
                    targets.insert(target.clone(), UdpTarget::Direct(resolved));
                    resolved
                };

                let index = if address.is_ipv6() { 1 } else { 0 };
                if sockets[index].is_none() {
                    let bind = if index == 0 {
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                    } else {
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                    };
                    let Ok(socket) = UdpSocket::bind(bind).await else {
                        info.shared.stats.drop_packet();
                        continue;
                    };
                    let socket = Arc::new(socket);
                    readers.push(spawn_reply_reader(socket.clone(), info.clone()));
                    sockets[index] = Some(socket);
                }
                let Some(socket) = sockets[index].as_ref() else {
                    continue;
                };
                match socket.send_to(&packet.payload, address).await {
                    Ok(sent) => {
                        info.shared
                            .stats
                            .uplink
                            .fetch_add(sent as u64, Ordering::Relaxed);
                        if let Some(traffic) = &info.traffic {
                            traffic.add(true, sent);
                        }
                        info.touch();
                    }
                    Err(_) => info.shared.stats.drop_packet(),
                }
            }
        }
    }

    for reader in &readers {
        reader.abort();
    }
    let _ = timeout(SHUTDOWN_GRACE, async {
        for reader in readers {
            let _ = reader.await;
        }
    })
    .await;
}

pub(super) struct UdpSessionInfo {
    pub(super) shared: Arc<Context>,
    pub(super) tag: String,
    /// 该 UDP 关联所属用户的累计字节；未认证时为 None。
    pub(super) traffic: Option<Arc<crate::telemetry::UserCounters>>,
    pub(super) max_udp_targets: usize,
    pub(super) max_udp_payload: usize,
    pub(super) connection: Connection,
    pub(super) session_id: u16,
    pub(super) carrier: Carrier,
    pub(super) cancel: CancellationToken,
    pub(super) last_used: Arc<AtomicU64>,
    pub(super) packet_id: Arc<AtomicU16>,
}

impl UdpSessionInfo {
    fn touch(&self) {
        self.last_used.store(now_ms(), Ordering::Relaxed);
    }
}

/// 每个套接字一个读取任务：只做 `recv_from` 与回包，不接触 UDP 会话表。
/// 把会话目标转成线格式地址。
///
/// 放在这里而不是 `tuic/wire.rs`：那个文件是纯编解码模块（会被 `tests/tuic.rs`
/// 以 `#[path]` 复用），不应依赖 `session` 类型。
fn wire_address_of(target: &Target) -> wire::WireAddress {
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => wire::WireAddress::Ipv4 {
            octets: ip.octets(),
            port: target.port,
        },
        Host::Ip(IpAddr::V6(ip)) => wire::WireAddress::Ipv6 {
            octets: ip.octets(),
            port: target.port,
        },
        Host::Domain(name) => wire::WireAddress::Domain {
            name: name.clone(),
            port: target.port,
        },
    }
}

/// 单目标的出站方式。
///
/// 直连仍按地址族共享 socket（`sockets[0]`/`sockets[1]`），只记解析后的地址；
/// 代理出站每目标一个 `RoutedUdp`（它构造时固定目标，`recv()` 不带目标）。
enum UdpTarget {
    Direct(SocketAddr),
    Proxied {
        outgoing: mpsc::Sender<crate::udp::QueuedUplink>,
        /// 会话结束时 abort，避免任务挂在 `RoutedUdp::recv` 上。
        task: JoinHandle<()>,
    },
}

impl UdpTarget {
    fn is_proxied(&self) -> bool {
        matches!(self, Self::Proxied { .. })
    }
}

impl Drop for UdpTarget {
    fn drop(&mut self) {
        if let Self::Proxied { task, .. } = self {
            task.abort();
        }
    }
}

/// 代理目标的回程：从 `RoutedUdp` 读，报头用**构造时捕获的目标**。
///
/// 直连分支的回程地址来自 `recv_from` 的真实源地址；代理分支拿不到源地址
/// （SOCKS5 只回 payload），只能用原目标。这是 UDP 中继的固有限制，
/// 与共享 `Association` 的处理一致。
fn spawn_proxied_reply_reader(
    target: Target,
    mut outlet: crate::udp::RoutedUdp,
    mut outgoing: mpsc::Receiver<crate::udp::QueuedUplink>,
    info: Arc<UdpSessionInfo>,
) -> JoinHandle<()> {
    let children = info.shared.children.clone();
    children.spawn(async move {
        let destination = wire_address_of(&target);
        loop {
            tokio::select! {
                biased;
                _ = info.cancel.cancelled() => return,
                packet = outgoing.recv() => {
                    let Some(packet) = packet else { return };
                    if outlet.send(&packet.payload).await.is_err() {
                        return;
                    }
                }
                datagram = outlet.recv() => {
                    let Ok(datagram) = datagram else { return };
                    let payload = datagram.payload;
                    info.touch();
                    if payload.len() > info.max_udp_payload {
                        info.shared.stats.drop_packet();
                        continue;
                    }
                    let Some(_budget) = reserve_budget(&info.shared, payload.len()) else {
                        info.shared.stats.drop_packet();
                        continue;
                    };
                    let packet_id = info.packet_id.fetch_add(1, Ordering::Relaxed);
                    match send_udp_reply(
                        &info.connection,
                        info.carrier,
                        info.session_id,
                        packet_id,
                        &destination,
                        &payload,
                    )
                    .await
                    {
                        Ok(()) => {
                            info.shared
                                .stats
                                .downlink
                                .fetch_add(payload.len() as u64, Ordering::Relaxed);
                            if let Some(traffic) = &info.traffic {
                                traffic.add(false, payload.len());
                            }
                        }
                        Err(_) => info.shared.stats.drop_packet(),
                    }
                }
            }
        }
    })
}

fn spawn_reply_reader(socket: Arc<UdpSocket>, info: Arc<UdpSessionInfo>) -> JoinHandle<()> {
    let children = info.shared.children.clone();
    children.spawn(async move {
        let mut slab = crate::udp::UdpRecvSlab::new(info.max_udp_payload.saturating_add(1));
        loop {
            tokio::select! {
                biased;
                _ = info.cancel.cancelled() => return,
                received = slab.recv_from(&socket) => {
                    let Ok((length, source)) = received else { return; };
                    info.touch();
                    if length > info.max_udp_payload {
                        slab.discard();
                        info.shared.stats.drop_packet();
                        continue;
                    }
                    let Some(_budget) = reserve_budget(&info.shared, length) else {
                        slab.discard();
                        info.shared.stats.drop_packet();
                        continue;
                    };
                    let destination = wire::WireAddress::from_socket(source);
                    let packet_id = info.packet_id.fetch_add(1, Ordering::Relaxed);
                    match send_udp_reply(
                        &info.connection,
                        info.carrier,
                        info.session_id,
                        packet_id,
                        &destination,
                        slab.as_slice(),
                    )
                    .await
                    {
                        Ok(()) => {
                            info.shared
                                .stats
                                .downlink
                                .fetch_add(length as u64, Ordering::Relaxed);
                            if let Some(traffic) = &info.traffic {
                                traffic.add(false, length);
                            }
                        }
                        Err(_) => info.shared.stats.drop_packet(),
                    }
                    slab.discard();
                }
            }
        }
    })
}

/// 发送一条 UDP 消息。数据报模式按协商 MTU 分片；单向流模式每条消息一条流。
async fn send_udp_reply(
    connection: &Connection,
    carrier: Carrier,
    session_id: u16,
    packet_id: u16,
    destination: &wire::WireAddress,
    payload: &[u8],
) -> io::Result<()> {
    match carrier {
        Carrier::Stream => {
            let body = wire::encode_udp_body(session_id, packet_id, 1, 0, destination, payload)
                .map_err(wire_error)?;
            let mut frame = Vec::with_capacity(2 + body.len());
            frame.push(wire::VERSION);
            frame.push(wire::COMMAND_PACKET);
            frame.extend_from_slice(&body);
            let mut stream = timeout(STREAM_WRITE_TIMEOUT, connection.open_uni())
                .await
                .map_err(|_| timed_out())?
                .map_err(|_| io::Error::other("TUIC 单向流打开失败"))?;
            timeout(STREAM_WRITE_TIMEOUT, stream.write_all(&frame))
                .await
                .map_err(|_| timed_out())?
                .map_err(|_| io::Error::other("TUIC 单向流写入失败"))?;
            let _ = stream.finish();
            Ok(())
        }
        Carrier::Datagram => {
            let maximum = connection
                .max_datagram_size()
                .ok_or_else(|| io::Error::other("TUIC 对端未协商数据报"))?;
            let header = 2 + wire::UDP_FIXED_LEN + wire::address_len(destination);
            if maximum <= header {
                return Err(io::Error::other("TUIC 数据报容量不足"));
            }
            let chunk = maximum - header;
            let total = if payload.is_empty() {
                1
            } else {
                payload.len().div_ceil(chunk)
            };
            if total > usize::from(wire::MAX_FRAGMENTS) {
                return Err(io::Error::other("TUIC 数据报分片过多"));
            }
            if total == 1 {
                let body = wire::encode_udp_body(session_id, packet_id, 1, 0, destination, payload)
                    .map_err(wire_error)?;
                let mut frame = Vec::with_capacity(2 + body.len());
                frame.push(wire::VERSION);
                frame.push(wire::COMMAND_PACKET);
                frame.extend_from_slice(&body);
                return send_datagram(connection, &frame).await;
            }
            for (index, part) in payload.chunks(chunk).enumerate() {
                let fragment = if index == 0 {
                    destination.clone()
                } else {
                    wire::WireAddress::Empty
                };
                let body = wire::encode_udp_body(
                    session_id,
                    packet_id,
                    total as u8,
                    index as u8,
                    &fragment,
                    part,
                )
                .map_err(wire_error)?;
                let mut frame = Vec::with_capacity(2 + body.len());
                frame.push(wire::VERSION);
                frame.push(wire::COMMAND_PACKET);
                frame.extend_from_slice(&body);
                send_datagram(connection, &frame).await?;
            }
            Ok(())
        }
    }
}

async fn send_datagram(connection: &Connection, frame: &[u8]) -> io::Result<()> {
    timeout(
        STREAM_WRITE_TIMEOUT,
        connection.send_datagram_wait(frame.to_vec().into()),
    )
    .await
    .map_err(|_| timed_out())?
    .map_err(|_| io::Error::other("TUIC 数据报发送失败"))
}

/// 上行 UDP 消息（已通过线格式校验）。
pub(super) struct UdpPacket {
    pub(super) session_id: u16,
    packet_id: u16,
    fragment_total: u8,
    fragment_id: u8,
    destination: wire::WireAddress,
    pub(super) payload: Vec<u8>,
    /// 队列内存预算；None 表示尚未计入（分片重组完成后的消息）。
    _budget: Option<OwnedSemaphorePermit>,
}

impl UdpPacket {
    pub(super) fn with_budget(mut self, budget: OwnedSemaphorePermit) -> Self {
        self._budget = Some(budget);
        self
    }
}

/// 分片重组；只保留有限组数、有限字节，超时即丢弃。
struct Defrag {
    groups: HashMap<u16, FragGroup>,
    bytes: usize,
}

struct FragGroup {
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    received: u8,
    bytes: usize,
    destination: Option<wire::WireAddress>,
    updated: Instant,
}

impl FragGroup {
    fn new(total: u8) -> Self {
        Self {
            total,
            parts: (0..total).map(|_| None).collect(),
            received: 0,
            bytes: 0,
            destination: None,
            updated: Instant::now(),
        }
    }
}

impl Defrag {
    fn new() -> Self {
        Self {
            groups: HashMap::new(),
            bytes: 0,
        }
    }

    fn feed(&mut self, packet: UdpPacket) -> Option<UdpPacket> {
        let UdpPacket {
            session_id,
            packet_id,
            fragment_total,
            fragment_id,
            destination,
            payload,
            _budget,
        } = packet;
        if fragment_total <= 1 {
            if matches!(destination, wire::WireAddress::Empty) {
                return None;
            }
            return Some(UdpPacket {
                session_id,
                packet_id,
                fragment_total,
                fragment_id,
                destination,
                payload,
                _budget,
            });
        }

        if !self.groups.contains_key(&packet_id) {
            if self.groups.len() >= UDP_REASSEMBLY_GROUPS {
                // 组数已满时丢弃整张表，保持严格上界；攻击者无法借此无限占用内存。
                self.groups.clear();
                self.bytes = 0;
                return None;
            }
            self.groups
                .insert(packet_id, FragGroup::new(fragment_total));
        }

        let mut added = 0usize;
        let mut overflow = false;
        {
            let group = self.groups.get_mut(&packet_id)?;
            if group.total != fragment_total {
                self.bytes = self.bytes.saturating_sub(group.bytes);
                *group = FragGroup::new(fragment_total);
            }
            let index = usize::from(fragment_id);
            if index >= group.parts.len() || group.parts[index].is_some() {
                return None;
            }
            if fragment_id == 0 {
                if matches!(destination, wire::WireAddress::Empty) {
                    return None;
                }
                group.destination = Some(destination);
            }
            let length = payload.len();
            if group.bytes.saturating_add(length) > UDP_REASSEMBLY_BYTES
                || self.bytes.saturating_add(length) > UDP_REASSEMBLY_BYTES
            {
                overflow = true;
            } else {
                group.bytes += length;
                group.received += 1;
                group.updated = Instant::now();
                group.parts[index] = Some(payload);
                added = length;
            }
        }
        if overflow {
            if let Some(group) = self.groups.remove(&packet_id) {
                self.bytes = self.bytes.saturating_sub(group.bytes);
            }
            return None;
        }
        self.bytes = self.bytes.saturating_add(added);

        let complete = self
            .groups
            .get(&packet_id)
            .is_some_and(|group| group.received == group.total);
        if !complete {
            return None;
        }
        let group = self.groups.remove(&packet_id)?;
        self.bytes = self.bytes.saturating_sub(group.bytes);
        let destination = group.destination?;
        if group.bytes > wire::MAX_UDP_DATA {
            return None;
        }
        let mut payload = Vec::with_capacity(group.bytes);
        for part in group.parts {
            payload.extend_from_slice(&part?);
        }
        Some(UdpPacket {
            session_id,
            packet_id,
            fragment_total: 1,
            fragment_id: 0,
            destination,
            payload,
            _budget: None,
        })
    }

    fn expire(&mut self) {
        let now = Instant::now();
        self.groups
            .retain(|_, group| now.duration_since(group.updated) < UDP_REASSEMBLY_TIMEOUT);
        self.bytes = self.groups.values().map(|group| group.bytes).sum();
    }
}

/// 从单向流读取一条 UDP 消息；地址与数据长度都先检查上界再分配。
pub(super) async fn read_udp_stream(
    stream: &mut RecvStream,
    max_payload: usize,
) -> io::Result<UdpPacket> {
    let mut fixed_bytes = [0u8; wire::UDP_FIXED_LEN];
    read_exact(stream, &mut fixed_bytes).await?;
    let fixed = wire::decode_udp_fixed(&fixed_bytes).map_err(wire_error)?;
    wire::validate_fragment(fixed.fragment_total, fixed.fragment_id).map_err(wire_error)?;
    let data_len = usize::from(fixed.data_len);
    if data_len > max_payload {
        return Err(protocol("TUIC UDP 载荷超限"));
    }
    let destination = read_address(stream).await?;
    let mut payload = vec![0u8; data_len];
    read_exact(stream, &mut payload).await?;
    Ok(UdpPacket {
        session_id: fixed.session_id,
        packet_id: fixed.packet_id,
        fragment_total: fixed.fragment_total,
        fragment_id: fixed.fragment_id,
        destination,
        payload,
        _budget: None,
    })
}
