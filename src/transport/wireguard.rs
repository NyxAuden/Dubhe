//! WireGuard 出站：boringtun 负责 Noise 握手与数据封装，smoltcp 提供
//! 用户态 IPv4/IPv6 与 TCP 栈。
//!
//! 本模块只作为**出站**：内核 TCP 连接映射为一条经隧道传输的 smoltcp TCP
//! 连接；UDP 使用同一用户态栈中的独立固定目标 socket，保持数据报边界。

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, ensure};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519;
use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::config::WireguardOptions;
use crate::forward::{Context, Upstream};
use crate::session::Target;

/// 单个隧道内 TCP 连接的收发缓冲。
const TCP_BUFFER: usize = 64 * 1024;
/// boringtun 明文/密文缓冲上限：最大 UDP 载荷加封装开销。
const DATAGRAM: usize = 65_535 + 64;
/// 隧道内 TCP socket 的空闲/重传上限。
const TCP_TIMEOUT_MS: u64 = 60_000;
const MAX_TUNNEL_QUEUE: usize = 256;

/// 单个 WireGuard 对端的已校验运行期参数。
#[derive(Clone)]
pub(crate) struct WireguardPeerConfig {
    pub endpoint: Option<Target>,
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub keepalive: Option<u16>,
}

/// WireGuard 出站的已校验运行期配置（支持单 peer 与多 peer LPM 路由）。
#[derive(Clone)]
pub(crate) struct WireguardConfig {
    private_key: [u8; 32],
    peers: Vec<WireguardPeerConfig>,
    addresses: Vec<IpCidr>,
    mtu: usize,
}

impl std::fmt::Debug for WireguardConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireguardConfig")
            .field("peers", &self.peers.len())
            .field("addresses", &self.addresses)
            .field("mtu", &self.mtu)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

impl WireguardConfig {
    /// 解析并校验单 peer 配置（保留兼容旧 `WireguardOptions` 与单元测试）。
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn parse(options: &WireguardOptions) -> Result<Self> {
        let private_key = crate::config::parse_wireguard_key(&options.private_key)
            .ok_or_else(|| anyhow!("wireguard private_key 必须是 32 字节 base64"))?;
        let peer_public_key = crate::config::parse_wireguard_key(&options.peer_public_key)
            .ok_or_else(|| anyhow!("wireguard peer_public_key 必须是 32 字节 base64"))?;
        let preshared_key = match &options.preshared_key {
            Some(key) => Some(
                crate::config::parse_wireguard_key(key)
                    .ok_or_else(|| anyhow!("wireguard preshared_key 必须是 32 字节 base64"))?,
            ),
            None => None,
        };
        let addresses = parse_interface_addresses(&options.address)?;
        let mtu = options.mtu.unwrap_or(1420) as usize;
        ensure!((576..=1500).contains(&mtu), "wireguard mtu 超出范围");
        let keepalive = options.keepalive_secs.filter(|seconds| *seconds != 0);
        Ok(Self {
            private_key,
            peers: vec![WireguardPeerConfig {
                endpoint: None,
                public_key: peer_public_key,
                preshared_key,
                allowed_ips: default_allowed_ips(),
                keepalive,
            }],
            addresses,
            mtu,
        })
    }

    /// 从 Schema v2 `WireguardOutbound` 构建运行期配置（兼容单 peer 与多 peer）。
    pub(crate) fn from_outbound(outbound: &crate::config::WireguardOutbound) -> Result<Self> {
        let private_key = crate::config::parse_wireguard_key(&outbound.private_key)
            .ok_or_else(|| anyhow!("wireguard private_key 必须是 32 字节 base64"))?;
        let addresses = parse_interface_addresses(&outbound.address)?;
        let mtu = outbound.mtu.unwrap_or(1420) as usize;
        ensure!((576..=1500).contains(&mtu), "wireguard mtu 超出范围");

        let peers = if outbound.peers.is_empty() {
            let endpoint_str = outbound
                .endpoint
                .as_deref()
                .ok_or_else(|| anyhow!("wireguard 缺少 endpoint"))?;
            let (host, port) = crate::session::parse_endpoint(endpoint_str)
                .ok_or_else(|| anyhow!("wireguard endpoint 无效"))?;
            let public_key = crate::config::parse_wireguard_key(
                outbound.peer_public_key.as_deref().unwrap_or(""),
            )
            .ok_or_else(|| anyhow!("wireguard peer_public_key 必须是 32 字节 base64"))?;
            let preshared_key = match &outbound.preshared_key {
                Some(key) => Some(
                    crate::config::parse_wireguard_key(key)
                        .ok_or_else(|| anyhow!("wireguard preshared_key 必须是 32 字节 base64"))?,
                ),
                None => None,
            };
            vec![WireguardPeerConfig {
                endpoint: Some(Target { host, port }),
                public_key,
                preshared_key,
                allowed_ips: default_allowed_ips(),
                keepalive: outbound.keepalive_secs.filter(|seconds| *seconds != 0),
            }]
        } else {
            ensure!(outbound.peers.len() <= 64, "wireguard peers 最多 64 个对端");
            let mut list = Vec::with_capacity(outbound.peers.len());
            for peer in &outbound.peers {
                let (host, port) = crate::session::parse_endpoint(&peer.endpoint)
                    .ok_or_else(|| anyhow!("wireguard peer endpoint 无效"))?;
                let public_key = crate::config::parse_wireguard_key(&peer.peer_public_key)
                    .ok_or_else(|| anyhow!("wireguard peer_public_key 必须是 32 字节 base64"))?;
                let preshared_key = match &peer.preshared_key {
                    Some(key) => {
                        Some(crate::config::parse_wireguard_key(key).ok_or_else(|| {
                            anyhow!("wireguard preshared_key 必须是 32 字节 base64")
                        })?)
                    }
                    None => None,
                };
                let mut allowed_ips = Vec::with_capacity(peer.allowed_ips.len());
                for cidr in &peer.allowed_ips {
                    let net: ipnet::IpNet = cidr
                        .parse()
                        .map_err(|_| anyhow!("wireguard allowed_ips {cidr} 不是有效 CIDR"))?;
                    allowed_ips.push(net.trunc());
                }
                ensure!(
                    !allowed_ips.is_empty(),
                    "wireguard peer allowed_ips 不能为空"
                );
                list.push(WireguardPeerConfig {
                    endpoint: Some(Target { host, port }),
                    public_key,
                    preshared_key,
                    allowed_ips,
                    keepalive: peer.keepalive_secs.filter(|seconds| *seconds != 0),
                });
            }
            list
        };
        Ok(Self {
            private_key,
            peers,
            addresses,
            mtu,
        })
    }
}

fn default_allowed_ips() -> Vec<ipnet::IpNet> {
    vec![
        "0.0.0.0/0".parse().expect("IPv4 默认前缀"),
        "::/0".parse().expect("IPv6 默认前缀"),
    ]
}

fn parse_interface_addresses(raw: &[String]) -> Result<Vec<IpCidr>> {
    let mut addresses = Vec::with_capacity(raw.len());
    for value in raw {
        let network: ipnet::IpNet = value
            .parse()
            .map_err(|_| anyhow!("wireguard address {value} 不是有效 CIDR"))?;
        addresses.push(IpCidr::new(
            to_smoltcp_ip(network.addr()),
            network.prefix_len(),
        ));
    }
    ensure!(
        !addresses.is_empty() && addresses.len() <= smoltcp::config::IFACE_MAX_ADDR_COUNT,
        "wireguard address 数量超过当前用户态接口容量"
    );
    Ok(addresses)
}

/// 一个 `wireguard` 出站的共享运行期状态。
pub(crate) struct WireguardOutbound {
    config: Arc<WireguardConfig>,
    stack: tokio::sync::OnceCell<Arc<Stack>>,
}

impl WireguardOutbound {
    pub(crate) fn new(config: WireguardConfig) -> Self {
        Self {
            config: Arc::new(config),
            stack: tokio::sync::OnceCell::new(),
        }
    }

    /// 建立到目标的一条隧道内 TCP 连接。
    pub(crate) async fn connect(&self, context: &Context, target: &Target) -> io::Result<Upstream> {
        let stack = self.stack(context).await?;
        let remote = context.dns.resolve(target).await?;
        let address = remote
            .iter()
            .copied()
            .find(|address| stack.supports(address.ip()) && stack.has_route(address.ip()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "目标地址与隧道地址族或 allowed_ips 路由不匹配",
                )
            })?;
        let stream = stack.connect(address).await?;
        Ok(Upstream::new(Box::new(stream), None))
    }

    pub(crate) async fn open_udp(
        &self,
        context: &Context,
        target: &Target,
    ) -> io::Result<Box<dyn super::tunnel_udp::DatagramSession>> {
        let stack = self.stack(context).await?;
        let remote = context
            .dns
            .resolve(target)
            .await?
            .into_iter()
            .find(|address| stack.supports(address.ip()) && stack.has_route(address.ip()))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "WireGuard UDP 地址族或 allowed_ips 路由不匹配",
                )
            })?;
        stack
            .wait_handshake_for(
                remote.ip(),
                Duration::from_millis(context.limits.dial_timeout_ms),
            )
            .await?;
        let local = stack.local_ip(remote.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "WireGuard UDP 缺少本地地址",
            )
        })?;
        Ok(Box::new(super::tunnel_udp::Session::open(
            stack,
            local,
            remote,
            self.config.mtu,
        )?))
    }

    /// 关闭已建立的 WireGuard 驱动循环，释放外层 UDP 套接字与后台任务。
    pub(crate) fn close(&self) {
        if let Some(stack) = self.stack.get() {
            stack.shutdown();
        }
    }

    /// 首次使用时解析全部 peer 端点并建立 UDP/隧道驱动；失败可从 `OnceCell` 重试。
    async fn stack(&self, context: &Context) -> io::Result<Arc<Stack>> {
        self.stack
            .get_or_try_init(|| async {
                let mut resolved_peers = Vec::with_capacity(self.config.peers.len());
                for peer in &self.config.peers {
                    let target = peer.endpoint.as_ref().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "wireguard peer 缺少 endpoint")
                    })?;
                    let addresses = context.dns.resolve(target).await?;
                    let address = addresses.first().copied().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            "wireguard 对端地址无可用解析结果",
                        )
                    })?;
                    resolved_peers.push(Some(address));
                }
                Stack::start_peers_with_lifecycle(
                    self.config.clone(),
                    resolved_peers,
                    None,
                    context.outbound_stop.child_token(),
                    Some(&context.children),
                )
                .await
            })
            .await
            .cloned()
    }
}

impl std::fmt::Debug for WireguardOutbound {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireguardOutbound")
            .field("config", &self.config)
            .finish()
    }
}

/// smoltcp 的 IP 报文收发队列。`Medium::Ip` 不涉及链路层地址。
struct DeviceState {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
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

struct RxTokenState(Vec<u8>);

impl RxToken for RxTokenState {
    fn consume<R, F: FnOnce(&[u8]) -> R>(mut self, f: F) -> R {
        let result = f(&self.0);
        self.0.clear();
        result
    }
}

struct TxTokenState<'a>(&'a mut VecDeque<Vec<u8>>);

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
struct PeerSession {
    tunn: Tunn,
    endpoint: Option<SocketAddr>,
    allowed_ips: Vec<ipnet::IpNet>,
}

/// smoltcp 接口与所有隧道内 socket 及多 peer 会话的共享状态。
struct Inner {
    peers: Vec<PeerSession>,
    interface: Interface,
    device: DeviceState,
    sockets: SocketSet<'static>,
    wakers: Vec<Waker>,
    scratch: Vec<u8>,
    closed: bool,
}

/// 一条 WireGuard UDP 隧道（支持单/多 peer LPM 路由）及其用户态 TCP/UDP 栈。
struct Stack {
    config: Arc<WireguardConfig>,
    udp_v4: Option<Arc<UdpSocket>>,
    udp_v6: Option<Arc<UdpSocket>>,
    inner: Mutex<Inner>,
    pending: Mutex<VecDeque<(SocketAddr, Vec<u8>)>>,
    notify: Notify,
    state_notify: Notify,
    shutdown: CancellationToken,
    next_port: AtomicU16,
}

impl super::tunnel_udp::UdpStack for Stack {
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
    async fn start(
        config: Arc<WireguardConfig>,
        peer: Option<SocketAddr>,
        bind: Option<SocketAddr>,
    ) -> io::Result<Arc<Self>> {
        Self::start_peers(config, vec![peer], bind).await
    }

    #[cfg(test)]
    async fn start_peers(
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

    async fn start_peers_with_lifecycle(
        config: Arc<WireguardConfig>,
        peer_endpoints: Vec<Option<SocketAddr>>,
        bind: Option<SocketAddr>,
        shutdown: CancellationToken,
        children: Option<&tokio_util::task::TaskTracker>,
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
        for (idx, (peer_cfg, endpoint)) in config
            .peers
            .iter()
            .zip(peer_endpoints.into_iter())
            .enumerate()
        {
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

    fn shutdown(&self) {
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

    async fn wait_handshake_for(&self, remote_ip: IpAddr, duration: Duration) -> io::Result<()> {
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
    fn local_udp_addr(&self) -> io::Result<SocketAddr> {
        self.udp_v4
            .as_ref()
            .or(self.udp_v6.as_ref())
            .ok_or_else(|| io::Error::other("WireGuard UDP 套接字缺失"))?
            .local_addr()
    }

    fn has_route(&self, address: IpAddr) -> bool {
        let canonical = address.to_canonical();
        self.config
            .peers
            .iter()
            .any(|peer| peer.allowed_ips.iter().any(|net| net.contains(&canonical)))
    }

    fn supports(&self, address: IpAddr) -> bool {
        self.config
            .addresses
            .iter()
            .any(|cidr| same_family(address, cidr))
    }

    /// 隧道内本地地址（同地址族的第一条）。
    fn local_ip(&self, remote: IpAddr) -> Option<IpAddr> {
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

    async fn connect(self: &Arc<Self>, remote: SocketAddr) -> io::Result<WireguardStream> {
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
    fn pump(&self) {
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

/// 从 IPv4/IPv6 报文头提取目的 IP。
fn ip_packet_dest(packet: &[u8]) -> Option<IpAddr> {
    let version = packet.first()? >> 4;
    match version {
        4 if packet.len() >= 20 => {
            let octets: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(IpAddr::V4(octets.into()))
        }
        6 if packet.len() >= 40 => {
            let octets: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(octets.into()))
        }
        _ => None,
    }
}

/// 从 IPv4/IPv6 报文头提取源 IP。
fn ip_packet_src(packet: &[u8]) -> Option<IpAddr> {
    let version = packet.first()? >> 4;
    match version {
        4 if packet.len() >= 20 => {
            let octets: [u8; 4] = packet[12..16].try_into().ok()?;
            Some(IpAddr::V4(octets.into()))
        }
        6 if packet.len() >= 40 => {
            let octets: [u8; 16] = packet[8..24].try_into().ok()?;
            Some(IpAddr::V6(octets.into()))
        }
        _ => None,
    }
}

/// 按 `allowed_ips` 最长前缀匹配（LPM）选择目标 IP 归属的 peer 索引。
fn select_peer_lpm(peers: &[PeerSession], ip: IpAddr) -> Option<usize> {
    let ip = ip.to_canonical();
    let mut best: Option<(u8, usize)> = None;
    for (idx, peer) in peers.iter().enumerate() {
        for net in &peer.allowed_ips {
            if net.contains(&ip) {
                let prefix = net.prefix_len();
                if best.is_none_or(|(best_prefix, _)| prefix > best_prefix) {
                    best = Some((prefix, idx));
                }
            }
        }
    }
    best.map(|(_, idx)| idx)
}

/// WireGuard cryptokey routing 入向源地址 ACL：报文的源 IP 的 LPM 归属必须是当前 peer。
fn source_allowed_for_peer(peers: &[PeerSession], peer_idx: usize, packet: &[u8]) -> bool {
    let Some(src) = ip_packet_src(packet).map(|ip| ip.to_canonical()) else {
        return false;
    };
    if src.is_unspecified() || src.is_multicast() {
        return false;
    }
    select_peer_lpm(peers, src) == Some(peer_idx)
}

fn random_index() -> u32 {
    let mut bytes = [0u8; 4];
    if aws_lc_rs::rand::fill(&mut bytes).is_ok() {
        return u32::from_ne_bytes(bytes) | 1;
    }
    (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.subsec_nanos())
        .unwrap_or(1))
        | 1
}

fn is_transient_udp_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::ConnectionReset
    )
}

fn flush_device_tx(
    peers: &mut [PeerSession],
    device: &mut DeviceState,
    scratch: &mut [u8],
    sends: &mut Vec<(SocketAddr, Vec<u8>)>,
) {
    while let Some(packet) = device.tx.pop_front() {
        let Some(dest_ip) = ip_packet_dest(&packet) else {
            continue;
        };
        let Some(peer_idx) = select_peer_lpm(peers, dest_ip) else {
            continue;
        };
        if let Some(endpoint) = peers[peer_idx].endpoint {
            if let TunnResult::WriteToNetwork(data) =
                peers[peer_idx].tunn.encapsulate(&packet, scratch)
            {
                sends.push((endpoint, data.to_vec()));
            }
            drain_peer(peers, peer_idx, device, scratch, sends);
        }
    }
}

fn same_family(address: IpAddr, cidr: &IpCidr) -> bool {
    matches!(
        (address, cidr),
        (IpAddr::V4(_), IpCidr::Ipv4(_)) | (IpAddr::V6(_), IpCidr::Ipv6(_))
    )
}

fn to_smoltcp_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(ip) => IpAddress::Ipv4(Ipv4Address::from(ip.octets())),
        IpAddr::V6(ip) => IpAddress::Ipv6(Ipv6Address::from(ip.octets())),
    }
}

/// 反复调用 `decapsulate` 处理指定 peer 的 boringtun 排队输出，直到完成。
fn drain_peer(
    peers: &mut [PeerSession],
    peer_idx: usize,
    device: &mut DeviceState,
    scratch: &mut [u8],
    sends: &mut Vec<(SocketAddr, Vec<u8>)>,
) {
    let endpoint = peers[peer_idx].endpoint;
    let mut result = peers[peer_idx].tunn.decapsulate(None, &[], scratch);
    loop {
        match result {
            TunnResult::Done | TunnResult::Err(_) => break,
            TunnResult::WriteToNetwork(data) => {
                if let Some(ep) = endpoint {
                    sends.push((ep, data.to_vec()));
                }
                result = peers[peer_idx].tunn.decapsulate(None, &[], scratch);
            }
            TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _) => {
                if source_allowed_for_peer(peers, peer_idx, data)
                    && device.rx.len() < MAX_TUNNEL_QUEUE
                {
                    device.rx.push_back(data.to_vec());
                }
                result = peers[peer_idx].tunn.decapsulate(None, &[], scratch);
            }
        }
    }
}

/// 一条经 WireGuard 隧道承载的 TCP 流。
struct WireguardStream {
    stack: Arc<Stack>,
    handle: SocketHandle,
    closed: bool,
}

impl WireguardStream {
    fn poll_stack(&self, context: &mut TaskContext<'_>, write: bool) -> Poll<io::Result<()>> {
        let mut inner = self.inner();
        let closed = inner.closed;
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        let state = socket.state();
        let ready = if write {
            socket.can_send()
                || matches!(
                    state,
                    tcp::State::Closed
                        | tcp::State::TimeWait
                        | tcp::State::Closing
                        | tcp::State::FinWait1
                        | tcp::State::FinWait2
                        | tcp::State::LastAck
                )
        } else {
            socket.can_recv()
                || matches!(
                    state,
                    tcp::State::Closed
                        | tcp::State::TimeWait
                        | tcp::State::CloseWait
                        | tcp::State::LastAck
                        | tcp::State::Closing
                )
        };
        if ready {
            return Poll::Ready(Ok(()));
        }
        if closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WireGuard 隧道已关闭",
            )));
        }
        let waker = context.waker();
        if !inner
            .wakers
            .iter()
            .any(|existing| existing.will_wake(waker))
        {
            inner.wakers.push(waker.clone());
        }
        // 绝不在注册 waker 后立即调用 pump()，否则 pump 会立刻唤醒自己导致 100% CPU 空转。
        Poll::Pending
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.stack
            .inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

impl AsyncRead for WireguardStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed || buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match this.poll_stack(context, false) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let (received, ended) =
                    {
                        let mut inner = this.inner();
                        let socket = inner.sockets.get_mut::<tcp::Socket>(this.handle);
                        if socket.can_recv() {
                            let length = socket.recv_slice(buffer.initialize_unfilled()).map_err(
                                |error| io::Error::other(format!("wireguard 读取失败: {error:?}")),
                            )?;
                            buffer.advance(length);
                            (length > 0, false)
                        } else {
                            (
                                false,
                                !socket.may_recv()
                                    || matches!(
                                        socket.state(),
                                        tcp::State::Closed | tcp::State::TimeWait
                                    ),
                            )
                        }
                    };
                if received {
                    this.stack.pump();
                }
                if ended {
                    this.closed = true;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for WireguardStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wireguard TCP 已关闭",
            )));
        }
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.poll_stack(context, true) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let length = {
                    let mut inner = this.inner();
                    let closed = inner.closed;
                    let socket = inner.sockets.get_mut::<tcp::Socket>(this.handle);
                    if !socket.may_send() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "wireguard TCP 写方向已关闭",
                        )));
                    }
                    match socket.send_slice(buffer) {
                        Ok(0) => {
                            if closed {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "WireGuard 隧道已关闭",
                                )));
                            }
                            let waker = context.waker();
                            if !inner
                                .wakers
                                .iter()
                                .any(|existing| existing.will_wake(waker))
                            {
                                inner.wakers.push(waker.clone());
                            }
                            return Poll::Pending;
                        }
                        Ok(length) => length,
                        Err(_) => {
                            if closed {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "WireGuard 隧道已关闭",
                                )));
                            }
                            let waker = context.waker();
                            if !inner
                                .wakers
                                .iter()
                                .any(|existing| existing.will_wake(waker))
                            {
                                inner.wakers.push(waker.clone());
                            }
                            return Poll::Pending;
                        }
                    }
                };
                this.stack.pump();
                Poll::Ready(Ok(length))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.stack.pump();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.closed {
            this.closed = true;
            {
                let mut inner = this.inner();
                inner.sockets.get_mut::<tcp::Socket>(this.handle).close();
            }
            this.stack.pump();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for WireguardStream {
    fn drop(&mut self) {
        let mut inner = self.inner();
        // 直接移除会中止连接（RST 语义）；FIN 由显式 `close` 承担。
        inner.sockets.remove(self.handle);
    }
}

#[cfg(test)]
impl Stack {
    fn listen_tcp(&self, port: u16) -> io::Result<SocketHandle> {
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

    async fn accept_tcp(self: &Arc<Self>, handle: SocketHandle) -> io::Result<WireguardStream> {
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

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_lpm_acl(bytes: &[u8]) {
    use std::sync::OnceLock;
    static PEERS: OnceLock<Vec<PeerSession>> = OnceLock::new();
    let peers = PEERS.get_or_init(|| {
        let mk_peer = |secret: u8, cidrs: &[&str]| PeerSession {
            tunn: Tunn::new(
                x25519::StaticSecret::from([1u8; 32]),
                x25519::PublicKey::from([secret; 32]),
                None,
                None,
                u32::from(secret),
                None,
            ),
            endpoint: None,
            allowed_ips: cidrs
                .iter()
                .map(|c| c.parse().expect("固定 CIDR"))
                .collect(),
        };
        vec![
            mk_peer(2, &["0.0.0.0/0", "::/0"]),
            mk_peer(3, &["10.66.1.0/24", "2001:db8:1::/48"]),
            mk_peer(4, &["10.66.1.9/32", "2001:db8:1::9/128"]),
        ]
    });
    if let Some(src) = ip_packet_src(bytes) {
        let _ = select_peer_lpm(peers, src);
    }
    if let Some(dst) = ip_packet_dest(bytes) {
        let _ = select_peer_lpm(peers, dst);
    }
    for idx in 0..peers.len() {
        let _ = source_allowed_for_peer(peers, idx, bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn options(private: &[u8; 32], public: &[u8; 32], address: &str) -> WireguardOptions {
        WireguardOptions {
            private_key: base64::engine::general_purpose::STANDARD.encode(private),
            peer_public_key: base64::engine::general_purpose::STANDARD.encode(public),
            preshared_key: None,
            address: vec![address.to_owned()],
            mtu: Some(1420),
            keepalive_secs: Some(5),
        }
    }

    fn public_of(secret: &[u8; 32]) -> [u8; 32] {
        x25519::PublicKey::from(&x25519::StaticSecret::from(*secret)).to_bytes()
    }

    #[tokio::test]
    async fn udp_owner_drop_exits_driver_and_releases_outer_socket() {
        let config =
            WireguardConfig::parse(&options(&[9; 32], &public_of(&[7; 32]), "10.66.0.1/24"))
                .unwrap();
        let stack = Stack::start(Arc::new(config), Some("127.0.0.1:9".parse().unwrap()), None)
            .await
            .unwrap();
        let address = stack.local_udp_addr().unwrap();
        let weak = Arc::downgrade(&stack);
        let session = super::super::tunnel_udp::Session::open(
            stack.clone(),
            "10.66.0.1".parse().unwrap(),
            "10.66.0.2:53".parse().unwrap(),
            1420,
        )
        .unwrap();
        drop(session);
        drop(stack);
        tokio::time::timeout(Duration::from_secs(2), async {
            while weak.strong_count() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        UdpSocket::bind(address)
            .await
            .expect("最后所有者丢弃后必须释放外层 UDP 端口");
    }

    #[tokio::test]
    async fn wireguard_tcp_round_trip_over_loopback() {
        let peer_secret = [7u8; 32];
        let local_secret = [9u8; 32];
        let peer_public = public_of(&peer_secret);
        let local_public = public_of(&local_secret);
        let server_config =
            WireguardConfig::parse(&options(&peer_secret, &local_public, "10.66.0.2/24")).unwrap();
        let client_config =
            WireguardConfig::parse(&options(&local_secret, &peer_public, "10.66.0.1/24")).unwrap();
        let server = Stack::start(
            Arc::new(server_config),
            None,
            Some("127.0.0.1:0".parse().unwrap()),
        )
        .await
        .unwrap();
        let listener = server.listen_tcp(8080).unwrap();
        let server_task = {
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                let mut stream = server.accept_tcp(listener).await.unwrap();
                let mut buffer = [0u8; 5];
                stream.read_exact(&mut buffer).await.unwrap();
                assert_eq!(&buffer, b"hello");
                stream.write_all(b"world").await.unwrap();
                stream.flush().await.unwrap();
                stream.shutdown().await.unwrap();
            })
        };
        let client = Stack::start(
            Arc::new(client_config),
            Some(server.local_udp_addr().unwrap()),
            None,
        )
        .await
        .unwrap();
        let mut stream = client
            .connect(SocketAddr::new("10.66.0.2".parse().unwrap(), 8080))
            .await
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0u8; 5];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world");
        let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
        drop(stream);
        drop(client);
        drop(server);
    }

    #[tokio::test]
    async fn multi_peer_lpm_routes_to_specific_and_default_peers() {
        let local_secret = [11u8; 32];
        let spec_secret = [22u8; 32];
        let def_secret = [33u8; 32];
        let local_pub = public_of(&local_secret);
        let spec_pub = public_of(&spec_secret);
        let def_pub = public_of(&def_secret);

        // 两个独立 WireGuard 对端：分别负责 10.66.1.0/24（更长前缀）与 0.0.0.0/0（默认路由）。
        let spec_server = Stack::start(
            Arc::new(
                WireguardConfig::parse(&options(&spec_secret, &local_pub, "10.66.1.2/16")).unwrap(),
            ),
            None,
            Some("127.0.0.1:0".parse().unwrap()),
        )
        .await
        .unwrap();
        let def_server = Stack::start(
            Arc::new(
                WireguardConfig::parse(&options(&def_secret, &local_pub, "10.66.2.2/16")).unwrap(),
            ),
            None,
            Some("127.0.0.1:0".parse().unwrap()),
        )
        .await
        .unwrap();

        let spec_listener = spec_server.listen_tcp(8080).unwrap();
        let def_listener = def_server.listen_tcp(8080).unwrap();
        let spec_task = {
            let s = Arc::clone(&spec_server);
            tokio::spawn(async move {
                let mut stream = s.accept_tcp(spec_listener).await.unwrap();
                stream.write_all(b"specific").await.unwrap();
                stream.flush().await.unwrap();
                stream.shutdown().await.unwrap();
            })
        };
        let def_task = {
            let s = Arc::clone(&def_server);
            tokio::spawn(async move {
                let mut stream = s.accept_tcp(def_listener).await.unwrap();
                stream.write_all(b"default!").await.unwrap();
                stream.flush().await.unwrap();
                stream.shutdown().await.unwrap();
            })
        };

        let multi_config = WireguardConfig {
            private_key: local_secret,
            peers: vec![
                WireguardPeerConfig {
                    endpoint: None,
                    public_key: def_pub,
                    preshared_key: None,
                    allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                    keepalive: Some(5),
                },
                WireguardPeerConfig {
                    endpoint: None,
                    public_key: spec_pub,
                    preshared_key: None,
                    allowed_ips: vec!["10.66.1.0/24".parse().unwrap()],
                    keepalive: Some(5),
                },
            ],
            addresses: parse_interface_addresses(&["10.66.0.1/16".into()]).unwrap(),
            mtu: 1420,
        };
        let client = Stack::start_peers(
            Arc::new(multi_config),
            vec![
                Some(def_server.local_udp_addr().unwrap()),
                Some(spec_server.local_udp_addr().unwrap()),
            ],
            None,
        )
        .await
        .unwrap();

        let mut s1 = client
            .connect(SocketAddr::new("10.66.1.2".parse().unwrap(), 8080))
            .await
            .unwrap();
        let mut buf1 = [0u8; 8];
        s1.read_exact(&mut buf1).await.unwrap();
        assert_eq!(
            &buf1, b"specific",
            "更长前缀 10.66.1.0/24 必须命中 spec_server"
        );

        let mut s2 = client
            .connect(SocketAddr::new("10.66.2.2".parse().unwrap(), 8080))
            .await
            .unwrap();
        let mut buf2 = [0u8; 8];
        s2.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"default!", "其余地址必须命中 0.0.0.0/0 默认 peer");

        let _ = tokio::time::timeout(Duration::from_secs(3), spec_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), def_task).await;
        drop((s1, s2, client, spec_server, def_server));
    }

    #[test]
    fn cryptokey_source_acl_rejects_spoofed_peer_prefix() {
        let mk_peer = |secret: u8, cidrs: &[&str]| PeerSession {
            tunn: Tunn::new(
                x25519::StaticSecret::from([1u8; 32]),
                x25519::PublicKey::from(public_of(&[secret; 32])),
                None,
                None,
                u32::from(secret),
                None,
            ),
            endpoint: None,
            allowed_ips: cidrs.iter().map(|c| c.parse().unwrap()).collect(),
        };
        let peers = vec![mk_peer(2, &["0.0.0.0/0"]), mk_peer(3, &["10.66.1.0/24"])];
        // 构造一个源 IP 为 10.66.1.9 的 IPv4 头。
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[12..16].copy_from_slice(&[10, 66, 1, 9]);
        assert!(source_allowed_for_peer(&peers, 1, &pkt));
        assert!(
            !source_allowed_for_peer(&peers, 0, &pkt),
            "0.0.0.0/0 peer 不得冒充更长前缀 peer 的源 IP"
        );
    }
}
