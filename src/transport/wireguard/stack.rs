use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::Waker;
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519;
use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::config::WireguardConfig;
use super::routing::{
    drain_peer, flush_device_tx, is_transient_udp_error, random_index, same_family,
    select_peer_lpm, source_allowed_for_peer, to_smoltcp_ip,
};
use super::stream::WireguardStream;
use super::{DATAGRAM, MAX_TUNNEL_QUEUE, TCP_BUFFER, TCP_TIMEOUT_MS};

/// smoltcp 的 IP 报文收发队列。`Medium::Ip` 不涉及链路层地址。
pub(super) struct DeviceState {
    mtu: usize,
    pub(super) rx: VecDeque<Vec<u8>>,
    pub(super) tx: VecDeque<Vec<u8>>,
}

impl DeviceState {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

pub(super) struct RxTokenState(Vec<u8>);

impl RxToken for RxTokenState {
    fn consume<R, F: FnOnce(&[u8]) -> R>(mut self, f: F) -> R {
        let result = f(&self.0);
        self.0.clear();
        result
    }
}

pub(super) struct TxTokenState<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for TxTokenState<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        self.0.push_back(buffer);
        result
    }
}

impl Device for DeviceState {
    type RxToken<'a> = RxTokenState;
    type TxToken<'a> = TxTokenState<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buffer = self.rx.pop_front()?;
        Some((RxTokenState(buffer), TxTokenState(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx.len() >= MAX_TUNNEL_QUEUE {
            return None;
        }
        Some(TxTokenState(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = Some(64);
        capabilities
    }
}

/// 单个 WireGuard 对端会话（独立 Noise_IK 状态机、UDP 端点与 `allowed_ips`）。
pub(super) struct PeerSession {
    pub(super) tunn: Tunn,
    pub(super) endpoint: Option<SocketAddr>,
    pub(super) allowed_ips: Vec<ipnet::IpNet>,
}

/// smoltcp 接口与所有隧道内 socket 及多 peer 会话的共享状态。
pub(super) struct Inner {
    peers: Vec<PeerSession>,
    interface: Interface,
    device: DeviceState,
    pub(super) sockets: SocketSet<'static>,
    pub(super) wakers: Vec<Waker>,
    scratch: Vec<u8>,
    pub(super) closed: bool,
}

/// 一条 WireGuard UDP 隧道（支持单/多 peer LPM 路由）及其用户态 TCP/UDP 栈。
pub(super) struct Stack {
    config: Arc<WireguardConfig>,
    udp_v4: Option<Arc<UdpSocket>>,
    udp_v6: Option<Arc<UdpSocket>>,
    pub(super) inner: Mutex<Inner>,
    pending: Mutex<VecDeque<(SocketAddr, Vec<u8>)>>,
    notify: Notify,
    state_notify: Notify,
    shutdown: CancellationToken,
    next_port: AtomicU16,
}

impl super::super::tunnel_udp::UdpStack for Stack {
    fn with_sockets<R>(&self, action: impl FnOnce(&mut SocketSet<'static>) -> R) -> io::Result<R> {
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        if inner.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WireGuard 隧道已关闭",
            ));
        }
        Ok(action(&mut inner.sockets))
    }
    fn pump_udp(&self) {
        self.pump();
    }
    fn state_notify(&self) -> Option<&Notify> {
        Some(&self.state_notify)
    }
}

impl Stack {
    #[cfg(test)]
    pub(super) async fn start(
        config: Arc<WireguardConfig>,
        peer: Option<SocketAddr>,
        bind: Option<SocketAddr>,
    ) -> io::Result<Arc<Self>> {
        Self::start_peers(config, vec![peer], bind).await
    }

    #[cfg(test)]
    pub(super) async fn start_peers(
        config: Arc<WireguardConfig>,
        peer_endpoints: Vec<Option<SocketAddr>>,
        bind: Option<SocketAddr>,
    ) -> io::Result<Arc<Self>> {
        Self::start_peers_with_lifecycle(
            config,
            peer_endpoints,
            bind,
            CancellationToken::new(),
            None,
        )
        .await
    }

    pub(super) async fn start_peers_with_lifecycle(
        config: Arc<WireguardConfig>,
        peer_endpoints: Vec<Option<SocketAddr>>,
        bind: Option<SocketAddr>,
        shutdown: CancellationToken,
        children: Option<&crate::forward::TaskTracker>,
    ) -> io::Result<Arc<Self>> {
        if config.peers.len() != peer_endpoints.len() || config.peers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "wireguard peer 数量无效",
            ));
        }
        let (udp_v4, udp_v6) = if let Some(addr) = bind {
            let sock = Arc::new(UdpSocket::bind(addr).await?);
            if addr.is_ipv6() {
                (None, Some(sock))
            } else {
                (Some(sock), None)
            }
        } else {
            let need_v4 = peer_endpoints
                .iter()
                .any(|ep| matches!(ep, Some(SocketAddr::V4(_)) | None));
            let need_v6 = peer_endpoints
                .iter()
                .any(|ep| matches!(ep, Some(SocketAddr::V6(_))));
            let v4 = if need_v4 || !need_v6 {
                Some(Arc::new(UdpSocket::bind("0.0.0.0:0").await?))
            } else {
                None
            };
            let v6 = if need_v6 {
                Some(Arc::new(UdpSocket::bind("[::]:0").await?))
            } else {
                None
            };
            (v4, v6)
        };
        let base_index = random_index();
        let mut peers = Vec::with_capacity(config.peers.len());
        for (idx, (peer_cfg, endpoint)) in config.peers.iter().zip(peer_endpoints).enumerate() {
            let tunn = Tunn::new(
                x25519::StaticSecret::from(config.private_key),
                x25519::PublicKey::from(peer_cfg.public_key),
                peer_cfg.preshared_key,
                peer_cfg.keepalive,
                base_index.wrapping_add(idx as u32),
                None,
            );
            peers.push(PeerSession {
                tunn,
                endpoint,
                allowed_ips: peer_cfg.allowed_ips.clone(),
            });
        }
        let mut device = DeviceState::new(config.mtu);
        let mut interface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::now(),
        );
        interface.update_ip_addrs(|addresses| {
            for address in &config.addresses {
                addresses.push(*address).expect("接口地址上限");
            }
        });
        // `Medium::Ip` 不使用网关做链路层解析；默认路由只为让非本地目标
        // 不因缺少路由而被丢弃。
        if let Some(address) = config.addresses.iter().find_map(|address| match address {
            IpCidr::Ipv4(cidr) => Some(cidr.address()),
            IpCidr::Ipv6(_) => None,
        }) {
            let _ = interface.routes_mut().add_default_ipv4_route(address);
        }
        if let Some(address) = config.addresses.iter().find_map(|address| match address {
            IpCidr::Ipv6(cidr) => Some(cidr.address()),
            IpCidr::Ipv4(_) => None,
        }) {
            let _ = interface.routes_mut().add_default_ipv6_route(address);
        }
        let stack = Arc::new(Self {
            config,
            udp_v4,
            udp_v6,
            inner: Mutex::new(Inner {
                peers,
                interface,
                device,
                sockets: SocketSet::new(Vec::new()),
                wakers: Vec::new(),
                scratch: vec![0u8; DATAGRAM],
                closed: false,
            }),
            pending: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            state_notify: Notify::new(),
            shutdown,
            next_port: AtomicU16::new(49_152),
        });
        let weak = Arc::downgrade(&stack);
        let shared = Arc::clone(&stack);
        if let Some(tracker) = children {
            tracker.spawn(async move { shared.drive(weak).await });
        } else {
            tokio::spawn(async move { shared.drive(weak).await });
        }
        Ok(stack)
    }

    pub(super) fn shutdown(&self) {
        self.shutdown.cancel();
        let wakers = {
            let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            inner.closed = true;
            std::mem::take(&mut inner.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
        self.notify.notify_one();
        self.state_notify.notify_waiters();
    }

    pub(super) async fn wait_handshake_for(
        &self,
        remote_ip: IpAddr,
        duration: Duration,
    ) -> io::Result<()> {
        let deadline = Instant::now() + duration;
        loop {
            let notified = self.state_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let initiation = {
                let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
                if inner.closed {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WireGuard 隧道关闭",
                    ));
                }
                let Some(peer_idx) = select_peer_lpm(&inner.peers, remote_ip) else {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "WireGuard 无匹配 allowed_ips 路由",
                    ));
                };
                let Inner { peers, scratch, .. } = &mut *inner;
                let peer = &mut peers[peer_idx];
                if peer.tunn.stats().0.is_some() {
                    return Ok(());
                }
                match (
                    peer.endpoint,
                    peer.tunn.format_handshake_initiation(scratch, false),
                ) {
                    (Some(ep), TunnResult::WriteToNetwork(data)) => Some((ep, data.to_vec())),
                    _ => None,
                }
            };
            if let Some(initiation) = initiation {
                self.pending
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push_back(initiation);
                self.notify.notify_one();
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "WireGuard UDP 握手超时",
                ));
            }
            let wait = (deadline - now).min(Duration::from_millis(200));
            let _ = tokio::time::timeout(wait, notified).await;
        }
    }

    #[cfg(test)]
    pub(super) fn local_udp_addr(&self) -> io::Result<SocketAddr> {
        self.udp_v4
            .as_ref()
            .or(self.udp_v6.as_ref())
            .ok_or_else(|| io::Error::other("WireGuard UDP 套接字缺失"))?
            .local_addr()
    }

    pub(super) fn has_route(&self, address: IpAddr) -> bool {
        let canonical = address.to_canonical();
        self.config
            .peers
            .iter()
            .any(|peer| peer.allowed_ips.iter().any(|net| net.contains(&canonical)))
    }

    pub(super) fn supports(&self, address: IpAddr) -> bool {
        self.config
            .addresses
            .iter()
            .any(|cidr| same_family(address, cidr))
    }

    /// 隧道内本地地址（同地址族的第一条）。
    pub(super) fn local_ip(&self, remote: IpAddr) -> Option<IpAddr> {
        self.config
            .addresses
            .iter()
            .find_map(|cidr| match (remote, cidr) {
                (IpAddr::V4(_), IpCidr::Ipv4(network)) => {
                    Some(IpAddr::V4(network.address().octets().into()))
                }
                (IpAddr::V6(_), IpCidr::Ipv6(network)) => {
                    Some(IpAddr::V6(network.address().octets().into()))
                }
                _ => None,
            })
    }

    pub(super) async fn connect(
        self: &Arc<Self>,
        remote: SocketAddr,
    ) -> io::Result<WireguardStream> {
        struct PendingSocket<'a> {
            stack: &'a Stack,
            handle: Option<SocketHandle>,
        }
        impl Drop for PendingSocket<'_> {
            fn drop(&mut self) {
                if let Some(handle) = self.handle.take() {
                    let mut inner = self
                        .stack
                        .inner
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    if inner.sockets.iter().any(|(existing, _)| existing == handle) {
                        inner.sockets.remove(handle);
                    }
                }
            }
        }

        let local_ip = self.local_ip(remote.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "隧道没有匹配地址族的 address",
            )
        })?;
        let port = self.allocate_port();
        let handle = {
            let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            if inner.closed {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "WireGuard 隧道已关闭",
                ));
            }
            let mut socket = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
                tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
            );
            let timeout = smoltcp::time::Duration::from_millis(TCP_TIMEOUT_MS);
            socket.set_timeout(Some(timeout));
            socket.set_keep_alive(Some(timeout));
            socket
                .connect(
                    inner.interface.context(),
                    smoltcp::wire::IpEndpoint::new(to_smoltcp_ip(remote.ip()), remote.port()),
                    smoltcp::wire::IpListenEndpoint {
                        addr: Some(to_smoltcp_ip(local_ip)),
                        port,
                    },
                )
                .map_err(|error| io::Error::other(format!("wireguard TCP 连接失败: {error:?}")))?;
            inner.sockets.add(socket)
        };
        let mut guard = PendingSocket {
            stack: self,
            handle: Some(handle),
        };
        self.pump();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let notified = self.state_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
                if inner.closed {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WireGuard 隧道已关闭",
                    ));
                }
                let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
                match socket.state() {
                    tcp::State::Established => break,
                    tcp::State::Closed => {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "wireguard 目标拒绝连接",
                        ));
                    }
                    _ => {}
                }
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "wireguard TCP 握手超时",
                ));
            }
            let wait = (deadline - now).min(Duration::from_millis(50));
            let _ = tokio::time::timeout(wait, notified).await;
        }
        let handle = guard.handle.take().expect("socket handle 有效");
        Ok(WireguardStream {
            stack: Arc::clone(self),
            handle,
            closed: false,
        })
    }

    fn allocate_port(&self) -> u16 {
        let mut port = self.next_port.fetch_add(1, Ordering::Relaxed);
        if port < 1024 {
            self.next_port.store(49_152, Ordering::Relaxed);
            port = 49_152;
        }
        port
    }

    /// 推进一次协议栈：处理所有 peer 定时器、按 LPM 选路加密发送、轮询 TCP/UDP。
    pub(super) fn pump(&self) {
        let (sends, wakers) = {
            let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            if inner.closed {
                return;
            }
            let Inner {
                peers,
                interface,
                device,
                sockets,
                wakers,
                scratch,
                ..
            } = &mut *inner;
            let mut sends = Vec::new();
            // 先让各 peer 的 boringtun 处理排队报文。
            for idx in 0..peers.len() {
                drain_peer(peers, idx, device, scratch, &mut sends);
            }
            let now = SmolInstant::now();
            interface.poll(now, device, sockets);
            // 按目的 IP 的最长前缀匹配（LPM）选择对端 peer 加密发送。
            flush_device_tx(peers, device, scratch, &mut sends);
            for idx in 0..peers.len() {
                if let Some(endpoint) = peers[idx].endpoint
                    && let TunnResult::WriteToNetwork(data) = peers[idx].tunn.update_timers(scratch)
                {
                    sends.push((endpoint, data.to_vec()));
                }
                drain_peer(peers, idx, device, scratch, &mut sends);
            }
            // 解密得到的 IP 报文再喂给协议栈，并把新生成的 ACK/响应立刻加密发送。
            interface.poll(now, device, sockets);
            flush_device_tx(peers, device, scratch, &mut sends);
            (sends, std::mem::take(wakers))
        };
        let sent = !sends.is_empty();
        if sent {
            let mut queue = self
                .pending
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let remaining = MAX_TUNNEL_QUEUE.saturating_sub(queue.len());
            queue.extend(sends.into_iter().take(remaining));
        }
        for waker in wakers {
            waker.wake();
        }
        self.state_notify.notify_waiters();
        if sent {
            self.notify.notify_one();
        }
    }

    /// 把隧道收到的 UDP 载荷按对端匹配交给 boringtun，并校验源 IP cryptokey ACL。
    fn receive_datagram(&self, datagram: &[u8], sender: SocketAddr) {
        let (sends, wakers) = {
            let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            if inner.closed {
                return;
            }
            let Inner {
                peers,
                interface,
                device,
                sockets,
                wakers,
                scratch,
                ..
            } = &mut *inner;
            let mut sends = Vec::new();

            // 优先匹配已知端点一致的 peer，再尝试未绑定端点或漫游对端，零堆分配。
            let mut matched = false;
            for pass in 0..3 {
                if matched {
                    break;
                }
                for peer_idx in 0..peers.len() {
                    let eligible = match pass {
                        0 => peers[peer_idx].endpoint == Some(sender),
                        1 => peers[peer_idx].endpoint.is_none(),
                        _ => {
                            peers[peer_idx].endpoint.is_some()
                                && peers[peer_idx].endpoint != Some(sender)
                        }
                    };
                    if !eligible {
                        continue;
                    }
                    let mut result = peers[peer_idx].tunn.decapsulate(None, datagram, scratch);
                    let mut accepted = false;
                    loop {
                        match result {
                            TunnResult::Done => break,
                            TunnResult::Err(error) => {
                                if !accepted {
                                    tracing::debug!(?error, "wireguard peer 拒绝报文");
                                }
                                break;
                            }
                            TunnResult::WriteToNetwork(data) => {
                                accepted = true;
                                sends.push((sender, data.to_vec()));
                                result = peers[peer_idx].tunn.decapsulate(None, &[], scratch);
                            }
                            TunnResult::WriteToTunnelV4(data, _)
                            | TunnResult::WriteToTunnelV6(data, _) => {
                                accepted = true;
                                if source_allowed_for_peer(peers, peer_idx, data)
                                    && device.rx.len() < MAX_TUNNEL_QUEUE
                                {
                                    device.rx.push_back(data.to_vec());
                                }
                                result = peers[peer_idx].tunn.decapsulate(None, &[], scratch);
                            }
                        }
                    }
                    if accepted {
                        if peers[peer_idx].endpoint.is_none() {
                            peers[peer_idx].endpoint = Some(sender);
                        }
                        matched = true;
                        break;
                    }
                }
            }
            let now = SmolInstant::now();
            interface.poll(now, device, sockets);
            flush_device_tx(peers, device, scratch, &mut sends);
            (sends, std::mem::take(wakers))
        };
        let sent = !sends.is_empty();
        if sent {
            let mut queue = self
                .pending
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let remaining = MAX_TUNNEL_QUEUE.saturating_sub(queue.len());
            queue.extend(sends.into_iter().take(remaining));
        }
        for waker in wakers {
            waker.wake();
        }
        self.state_notify.notify_waiters();
        if sent {
            self.notify.notify_one();
        }
    }

    fn next_tick_delay(&self) -> Duration {
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let Inner {
            interface, sockets, ..
        } = &mut *inner;
        let smol_delay = interface
            .poll_delay(SmolInstant::now(), sockets)
            .map(|delay| Duration::from_millis(delay.total_millis().clamp(1, 250)));
        smol_delay.unwrap_or(Duration::from_millis(250))
    }

    /// 驱动循环：持有弱引用，出站被丢弃或停机取消后自动退出。
    async fn drive(self: Arc<Self>, weak: Weak<Self>) {
        let mut buf_v4 = vec![0u8; DATAGRAM];
        let mut buf_v6 = vec![0u8; DATAGRAM];
        loop {
            // 优先清空待发送队列；瞬时 UDP 发送错误只记录并丢包，不杀死整条隧道。
            let pending: Vec<(SocketAddr, Vec<u8>)> = {
                let mut queue = self
                    .pending
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                queue.drain(..).collect()
            };
            for (target_peer, datagram) in pending {
                let socket = match target_peer {
                    SocketAddr::V4(_) => self.udp_v4.as_ref(),
                    SocketAddr::V6(_) => self.udp_v6.as_ref(),
                };
                if let Some(udp) = socket
                    && let Err(error) = udp.send_to(&datagram, target_peer).await
                {
                    tracing::debug!(?error, %target_peer, "wireguard UDP 发送失败");
                }
            }
            if self.shutdown.is_cancelled() || weak.strong_count() <= 1 {
                break;
            }
            let delay = self.next_tick_delay();
            let mut need_pump = false;
            tokio::select! {
                biased;
                _ = self.shutdown.cancelled() => break,
                result = async {
                    match &self.udp_v4 {
                        Some(udp) => udp.recv_from(&mut buf_v4).await,
                        None => std::future::pending().await,
                    }
                } => {
                    match result {
                        Ok((length, sender)) => self.receive_datagram(&buf_v4[..length], sender),
                        Err(error) if is_transient_udp_error(&error) => {
                            tracing::debug!(?error, "wireguard IPv4 UDP 瞬时接收错误");
                        }
                        Err(_) => break,
                    }
                }
                result = async {
                    match &self.udp_v6 {
                        Some(udp) => udp.recv_from(&mut buf_v6).await,
                        None => std::future::pending().await,
                    }
                } => {
                    match result {
                        Ok((length, sender)) => self.receive_datagram(&buf_v6[..length], sender),
                        Err(error) if is_transient_udp_error(&error) => {
                            tracing::debug!(?error, "wireguard IPv6 UDP 瞬时接收错误");
                        }
                        Err(_) => break,
                    }
                }
                _ = self.notify.notified() => {}
                _ = tokio::time::sleep(delay) => {
                    need_pump = true;
                }
            }
            if need_pump {
                self.pump();
            }
            if self.shutdown.is_cancelled() || weak.strong_count() <= 1 {
                break;
            }
        }
        let wakers = {
            let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
            inner.closed = true;
            std::mem::take(&mut inner.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
        self.state_notify.notify_waiters();
    }
}

#[cfg(test)]
impl Stack {
    pub(super) fn listen_tcp(&self, port: u16) -> io::Result<SocketHandle> {
        let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
            tcp::SocketBuffer::new(vec![0u8; TCP_BUFFER]),
        );
        socket
            .listen(port)
            .map_err(|error| io::Error::other(format!("wireguard 监听失败: {error:?}")))?;
        Ok(inner.sockets.add(socket))
    }

    pub(super) async fn accept_tcp(
        self: &Arc<Self>,
        handle: SocketHandle,
    ) -> io::Result<WireguardStream> {
        loop {
            let notified = self.state_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut inner = self.inner.lock().unwrap_or_else(|error| error.into_inner());
                if inner.closed {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WireGuard 隧道已关闭",
                    ));
                }
                let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
                if matches!(
                    socket.state(),
                    tcp::State::Established | tcp::State::CloseWait
                ) {
                    break;
                }
            }
            let _ = tokio::time::timeout(Duration::from_millis(50), notified).await;
        }
        Ok(WireguardStream {
            stack: Arc::clone(self),
            handle,
            closed: false,
        })
    }
}
