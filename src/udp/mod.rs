use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{OwnedSemaphorePermit, mpsc},
    task::{AbortHandle, JoinSet},
    time::{Instant, timeout},
};

#[cfg(feature = "trojan")]
use crate::protocol::trojan;
#[cfg(feature = "vless")]
use crate::protocol::vless;
#[cfg(feature = "vmess")]
use crate::protocol::vmess as vmess_wire;
use crate::{
    forward::{Context, Lease},
    protocol::socks5,
    route::{ProxyOutbound, Selected},
    session::{Host, Target},
    telemetry::Gauge,
};

#[cfg(feature = "shadowsocks")]
pub(crate) mod shadowsocks;
#[cfg(feature = "vmess")]
pub(crate) mod vmess;
use tokio_util::sync::{CancellationToken, DropGuard};
// 命令 3 现已由完整 Mux 承载；保留 XUDP wire codec 供 `tests/xudp.rs` 与
// 历史资产验证，不再作为运行层入口。
#[cfg(any(feature = "vless", feature = "vmess"))]
#[allow(dead_code)]
mod xudp;
#[cfg(any(feature = "vless", feature = "vmess"))]
pub use xudp::serve as xudp;

pub(crate) fn dual_stack_socket() -> io::Result<UdpSocket> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_only_v6(false)?;
    if socket.only_v6()? {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "需要双栈UDP套接字",
        ));
    }
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0).into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    crate::util::prepare_udp_buffers(&socket)?;
    Ok(socket)
}

#[cfg(any(feature = "shadowsocks", feature = "anytls"))]
fn shadowsocks_uot_target() -> Target {
    static TARGET: std::sync::OnceLock<Target> = std::sync::OnceLock::new();
    TARGET
        .get_or_init(|| Target {
            host: Host::Domain("sp.v2.udp-over-tcp.arpa".to_owned()),
            port: 0,
        })
        .clone()
}

#[cfg(feature = "shadowsocks")]
fn to_shadowsocks_address(target: &Target) -> ::shadowsocks::relay::Address {
    match &target.host {
        Host::Ip(ip) => {
            ::shadowsocks::relay::Address::SocketAddress(SocketAddr::new(*ip, target.port))
        }
        Host::Domain(domain) => {
            ::shadowsocks::relay::Address::DomainNameAddress(domain.clone(), target.port)
        }
    }
}

#[cfg(feature = "shadowsocks")]
fn from_shadowsocks_address(address: ::shadowsocks::relay::Address) -> Target {
    match address {
        ::shadowsocks::relay::Address::SocketAddress(address) => Target::from(address),
        ::shadowsocks::relay::Address::DomainNameAddress(domain, port) => Target {
            host: Host::Domain(domain),
            port,
        },
    }
}

/// 读取任务所需的句柄集合：发送端、UDP 会话标识、原生来源、共享上下文。
type ReaderParams = (
    mpsc::Sender<Packet>,
    Option<(u16, u64)>,
    Option<(SocketAddr, u64)>,
    Arc<Context>,
);

mod entry;
mod relay;
mod routed;
mod slab;

pub use entry::socks;
#[cfg(feature = "trojan")]
pub use entry::trojan;
#[cfg(feature = "trojan")]
pub(crate) use entry::trojan_scoped;
#[cfg(feature = "vless")]
pub use entry::vless;
#[cfg(feature = "vless")]
pub(crate) use entry::vless_scoped;
#[cfg(feature = "trusttunnel")]
pub(crate) use routed::RoutedDatagram;
#[cfg(any(
    feature = "snell",
    feature = "wireguard",
    feature = "hysteria2",
    feature = "tuic",
    feature = "shadowsocks",
    feature = "trusttunnel",
    feature = "sudoku",
    test
))]
pub(crate) use routed::RoutedUdp;
pub(crate) use slab::UdpRecvSlab;

struct Packet {
    target: Target,
    payload: bytes::Bytes,
    _budget: OwnedSemaphorePermit,
    session: Option<(u16, u64)>,
    native: Option<(SocketAddr, u64)>,
}
impl Packet {
    fn with_permit(target: Target, payload: bytes::Bytes, budget: OwnedSemaphorePermit) -> Self {
        Self {
            target,
            payload,
            _budget: budget,
            session: None,
            native: None,
        }
    }

    /// 从切片构造：**先拿字节额度，再复制**。
    ///
    /// 预算不足时绝不做任何堆分配或拷贝。
    fn reserve_slice(ctx: &Context, target: Target, payload: &[u8]) -> Option<Self> {
        let permit = ctx
            .udp_bytes
            .clone()
            .try_acquire_many_owned(u32::try_from(payload.len().max(1)).ok()?)
            .ok()?;
        Some(Self::with_permit(
            target,
            bytes::Bytes::copy_from_slice(payload),
            permit,
        ))
    }

    fn reserve(ctx: &Context, target: Target, payload: impl Into<bytes::Bytes>) -> Option<Self> {
        let payload = payload.into();
        let permit = ctx
            .udp_bytes
            .clone()
            .try_acquire_many_owned(payload.len().max(1) as u32)
            .ok()?;
        Some(Self::with_permit(target, payload, permit))
    }
}
/// 二级队列（SS / Snell / TUIC / Hysteria2 的按目标上行）的排队载荷。
///
/// 这些队列只按包数限长，而单包可达 `limits.max_udp_payload`；不随包持有
/// 字节额度时，一个关联就能囤积「包数 × 最大载荷」的内存，绕过
/// `limits.udp_queue_bytes`。额度在出队并写完上游后才归还。
#[cfg_attr(not(feature = "snell"), allow(dead_code))]
pub(crate) struct QueuedUplink {
    pub payload: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

#[cfg_attr(not(feature = "snell"), allow(dead_code))]
impl QueuedUplink {
    /// 额度不足就丢弃该包，与其它 UDP 路径的失败关闭一致。
    pub(crate) fn reserve(ctx: &Context, payload: Vec<u8>) -> Option<Self> {
        let budget = ctx
            .udp_bytes
            .clone()
            .try_acquire_many_owned(u32::try_from(payload.len().max(1)).ok()?)
            .ok()?;
        Some(Self {
            payload,
            _budget: budget,
        })
    }

    /// 直接接管已预约字节额度的载荷，避免二次扣额与拷贝。
    pub(crate) fn from_reserved(payload: Vec<u8>, budget: OwnedSemaphorePermit) -> Self {
        Self {
            payload,
            _budget: budget,
        }
    }
}

struct Mapping {
    peer: SocketAddr,
    socket: Arc<UdpSocket>,
    task: AbortHandle,
    last_used: Arc<std::sync::Mutex<Instant>>,
}
/// 上游 UDP 中继；具体承载由出站协议决定。
struct Relay {
    proxy: Arc<ProxyOutbound>,
    uplink: Uplink,
    tasks: JoinSet<()>,
    last_used: Arc<std::sync::Mutex<Instant>>,
}

enum Uplink {
    /// SOCKS5 UDP ASSOCIATE；控制连接保活信息随变体持有。
    Socks5 {
        socket: Arc<UdpSocket>,
        _control: Option<crate::forward::RelayControl>,
    },
    #[cfg(feature = "shadowsocks")]
    Shadowsocks {
        socket: Arc<::shadowsocks::relay::udprelay::ProxySocket<::shadowsocks::net::UdpSocket>>,
        /// AEAD-2022 的发送控制状态：服务端按 (client_session_id, packet_id)
        /// 做重放窗口，固定 0 会让第一包之后的每个包都被判重放。
        session: u64,
        packet: u64,
    },
    /// Trojan UDP：单条 TCP 隧道，逐包携带目标。
    #[cfg(feature = "trojan")]
    Trojan(tokio::io::WriteHalf<crate::forward::Upstream>),
    /// VLESS UDP：每个目标一条固定目标隧道。
    #[cfg(feature = "vless")]
    Vless(HashMap<Target, tokio::io::WriteHalf<crate::forward::Upstream>>),
    /// VMess UDP：每个目标一条命令 2 隧道，正文块即数据报边界。
    #[cfg(feature = "vmess")]
    Vmess(
        HashMap<Target, vmess_wire::body::Writer<tokio::io::WriteHalf<crate::forward::Upstream>>>,
    ),
    /// VMess packetaddr：单条命令 2 隧道（发往 `sp.packet-addr.v2fly.arpa:0`），逐包前缀 IP/端口。
    #[cfg(feature = "vmess")]
    VmessPacketAddr(Box<vmess_wire::body::Writer<tokio::io::WriteHalf<crate::forward::Upstream>>>),
    /// VMess XUDP：单条命令 3 Mux.Cool 隧道，使用 `dubhe-mux` 帧承载全锥形 UDP。
    #[cfg(feature = "vmess")]
    VmessXudp {
        writer: Box<tokio::io::WriteHalf<vmess_wire::body::Stream<crate::forward::Upstream>>>,
        started: bool,
    },
    /// Shadowsocks UoT：单条 TCP 隧道承载逐包目标。
    #[cfg(feature = "shadowsocks")]
    ShadowsocksUot(tokio::io::WriteHalf<crate::forward::Upstream>),
    /// AnyTLS 无原生 UDP；同样以协议层 UoT v2 承载。
    #[cfg(feature = "anytls")]
    AnytlsUot(tokio::io::WriteHalf<crate::forward::Upstream>),
    /// Hysteria2 UDP：专用 QUIC 连接上的 DATAGRAM 会话。
    #[cfg(feature = "hysteria2")]
    Hysteria2 {
        sender: crate::transport::hysteria2::UdpSessionSender,
        _keepalive: crate::transport::hysteria2::UdpKeepalive,
    },
    /// IP 隧道/NW3：每目标独立 UDP socket/Flow，回包来源不混用。
    Datagrams(HashMap<Target, TargetDatagram>),
    /// TUIC v5 UDP：专用 QUIC 连接上的 DATAGRAM 会话。
    #[cfg(feature = "tuic")]
    Tuic {
        sender: crate::transport::tuic_client::UdpSender,
        _keepalive: crate::transport::tuic_client::UdpKeepalive,
    },
    /// TrustTunnel `_udp2` 多路复用流。
    #[cfg(feature = "trusttunnel")]
    TrustTunnel(tokio::io::WriteHalf<crate::forward::Upstream>),
    /// Sudoku UoT (`KIPTypeStartUoT = 0x12`) 多路复用流。
    #[cfg(feature = "sudoku")]
    SudokuUot(tokio::io::WriteHalf<Box<dyn crate::forward::AsyncStream>>),
}
struct DatagramRequest {
    payload: Vec<u8>,
    _budget: OwnedSemaphorePermit,
    completion: tokio::sync::oneshot::Sender<io::Result<()>>,
}

struct TargetDatagram {
    sender: mpsc::Sender<DatagramRequest>,
    task: AbortHandle,
    last_used: Arc<std::sync::Mutex<Instant>>,
}

#[cfg(feature = "vmess")]
struct VmessXudpReader {
    read: tokio::io::ReadHalf<vmess_wire::body::Stream<crate::forward::Upstream>>,
    budget: Arc<tokio::sync::Semaphore>,
    last_target: Option<Target>,
}

/// 多目标聚合 UDP 接收端（QUIC / VMess packetaddr / VMess XUDP / TrustTunnel `_udp2`）；共用同一回包投递路径。
#[cfg(any(
    feature = "hysteria2",
    feature = "tuic",
    feature = "vmess",
    feature = "trusttunnel",
    feature = "sudoku"
))]
enum UdpReader {
    #[cfg(feature = "hysteria2")]
    Hysteria2(crate::transport::hysteria2::UdpSessionReceiver),
    #[cfg(feature = "tuic")]
    Tuic(crate::transport::tuic_client::UdpReceiver),
    #[cfg(feature = "vmess")]
    VmessPacketAddr(Box<vmess_wire::body::Reader<tokio::io::ReadHalf<crate::forward::Upstream>>>),
    #[cfg(feature = "vmess")]
    VmessXudp(Box<VmessXudpReader>),
    #[cfg(feature = "trusttunnel")]
    TrustTunnel {
        read: tokio::io::ReadHalf<crate::forward::Upstream>,
        max_payload: usize,
    },
    #[cfg(feature = "sudoku")]
    SudokuUot {
        read: tokio::io::ReadHalf<Box<dyn crate::forward::AsyncStream>>,
        max_payload: usize,
    },
}

#[cfg(any(
    feature = "hysteria2",
    feature = "tuic",
    feature = "vmess",
    feature = "trusttunnel",
    feature = "sudoku"
))]
impl UdpReader {
    async fn recv(&mut self) -> io::Result<(Target, Vec<u8>)> {
        match self {
            #[cfg(feature = "hysteria2")]
            Self::Hysteria2(receiver) => receiver.recv().await,
            #[cfg(feature = "tuic")]
            Self::Tuic(receiver) => receiver.recv().await,
            #[cfg(feature = "trusttunnel")]
            Self::TrustTunnel { read, max_payload } => {
                let Some(packet) = crate::transport::trusttunnel::protocol::read_server_udp_packet(
                    read,
                    *max_payload,
                )
                .await?
                else {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TrustTunnel _udp2 隧道已关闭",
                    ));
                };
                Ok((Target::from(packet.src), packet.payload))
            }
            #[cfg(feature = "sudoku")]
            Self::SudokuUot { read, max_payload } => loop {
                match crate::protocol::sudoku::session::read_uot_datagram(read, *max_payload)
                    .await?
                {
                    Some(pkt) => return Ok(pkt),
                    None => continue,
                }
            },
            #[cfg(feature = "vmess")]
            Self::VmessPacketAddr(reader) => {
                let Some(bytes) = reader.packet().await? else {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "VMess packetaddr 隧道已关闭",
                    ));
                };
                vmess::decode_packetaddr(bytes)
            }
            #[cfg(feature = "vmess")]
            Self::VmessXudp(reader) => {
                let mut empty_frames = 0u32;
                loop {
                    let Some(frame) =
                        dubhe_mux::read_frame(&mut reader.read, &reader.budget).await?
                    else {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VMess XUDP 隧道已关闭",
                        ));
                    };
                    if frame.id != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess XUDP 非法会话 ID",
                        ));
                    }
                    match frame.status {
                        dubhe_mux::Status::End => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "VMess XUDP 会话结束",
                            ));
                        }
                        dubhe_mux::Status::KeepAlive => {
                            empty_frames += 1;
                            if empty_frames > 64 {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "VMess XUDP 连续空控制帧超限",
                                ));
                            }
                        }
                        dubhe_mux::Status::New | dubhe_mux::Status::Keep => {
                            if let Some(target) = frame.target {
                                if target.port == 0 {
                                    return Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "VMess XUDP 目标端口不得为 0",
                                    ));
                                }
                                reader.last_target = Some(target);
                            }
                            if let (Some(chunk), Some(target)) =
                                (frame.payload, reader.last_target.clone())
                            {
                                return Ok((target, chunk.payload));
                            }
                            empty_frames += 1;
                            if empty_frames > 64 {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "VMess XUDP 连续无载荷帧超限",
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

struct Fixed {
    selected: Selected,
    target: Target,
    failed: CancellationToken,
}

struct Association {
    ctx: Arc<Context>,
    inbound: String,
    mappings: HashMap<Target, Mapping>,
    relay: Option<Relay>,
    /// 反向 Mux Portal 的 UDP 隧道；与普通 relay 互斥。
    #[cfg(any(feature = "vless", feature = "vmess"))]
    reverse: Option<(Arc<str>, crate::reverse::UdpSender)>,
    tasks: JoinSet<()>,
    tx: mpsc::Sender<Packet>,
    session: Option<(u16, u64)>,
    native: Option<(SocketAddr, u64)>,
    lease: Option<Lease>,
    fixed: Option<Fixed>,
    /// 已认证用户的累计字节；未认证路径为 None。
    traffic: Option<Arc<crate::telemetry::UserCounters>>,
    /// 单目标短周期路由缓存（1 秒），附带生成时的 `Context` 指针，
    /// 避免高包率 UDP 逐包重跑全表选路，同时在上下文替换或 TTL 到期时立即失效。
    route_cache: HashMap<Target, (Selected, Instant, usize)>,
    /// TrustTunnel `_udp2` 域名解析缓存（TTL 30s，上限 64 条），避免每包 DNS 解析。
    #[cfg(feature = "trusttunnel")]
    tt_dns_cache: HashMap<String, (IpAddr, Instant)>,
    last_expire: Instant,
    /// 流式 UDP 上行存在尚未冲刷的合批写入。
    dirty_uplink: bool,
}
/// AEAD-2022 UDP 的客户端会话标识：非零随机值，服务端按它隔离关联。
#[cfg(feature = "shadowsocks")]
fn random_session_id() -> u64 {
    loop {
        let mut bytes = [0u8; 8];
        aws_lc_rs::rand::fill(&mut bytes).expect("系统随机源不可用");
        let value = u64::from_be_bytes(bytes);
        if value != 0 {
            return value;
        }
    }
}

impl Association {
    fn new(ctx: Arc<Context>, inbound: String) -> (Self, mpsc::Receiver<Packet>) {
        let (tx, rx) = mpsc::channel(ctx.limits.udp_queue_packets);
        (Self::with_replies(ctx, inbound, tx, None, None), rx)
    }
    #[cfg_attr(not(any(feature = "vless", feature = "trojan")), allow(dead_code))]
    fn with_lease(
        ctx: Arc<Context>,
        inbound: String,
        lease: Option<Lease>,
    ) -> (Self, mpsc::Receiver<Packet>) {
        let (tx, rx) = mpsc::channel(ctx.limits.udp_queue_packets);
        (Self::with_replies(ctx, inbound, tx, None, lease), rx)
    }
    fn with_replies(
        ctx: Arc<Context>,
        inbound: String,
        tx: mpsc::Sender<Packet>,
        session: Option<(u16, u64)>,
        lease: Option<Lease>,
    ) -> Self {
        Self {
            ctx,
            inbound,
            mappings: HashMap::new(),
            relay: None,
            #[cfg(any(feature = "vless", feature = "vmess"))]
            reverse: None,
            tasks: JoinSet::new(),
            tx,
            session,
            native: None,
            lease,
            fixed: None,
            traffic: None,
            route_cache: HashMap::new(),
            #[cfg(feature = "trusttunnel")]
            tt_dns_cache: HashMap::new(),
            last_expire: Instant::now(),
            dirty_uplink: false,
        }
    }
    fn failure_guard(&self) -> Option<DropGuard> {
        self.fixed
            .as_ref()
            .map(|fixed| fixed.failed.clone().drop_guard())
    }
    fn expire(&mut self) {
        if self.fixed.is_some() {
            return;
        } // 固定请求只能随HTTP结束，不单独空闲回收后重建。
        let now = Instant::now();
        let ttl = Duration::from_millis(self.ctx.limits.udp_idle_timeout_ms);
        let interval = (ttl / 2).min(Duration::from_millis(500));
        if now.duration_since(self.last_expire) < interval {
            return;
        }
        self.last_expire = now;
        self.route_cache
            .retain(|_, (_, cached_at, _)| now.duration_since(*cached_at) < Duration::from_secs(1));
        self.mappings.retain(|_, mapping| {
            if mapping.task.is_finished()
                || mapping
                    .last_used
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .elapsed()
                    >= ttl
            {
                mapping.task.abort();
                false
            } else {
                true
            }
        });
        if let Some(Relay {
            uplink: Uplink::Datagrams(targets),
            ..
        }) = &mut self.relay
        {
            targets.retain(|_, target| {
                if target.task.is_finished()
                    || target
                        .last_used
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .elapsed()
                        >= ttl
                {
                    target.task.abort();
                    false
                } else {
                    true
                }
            });
        }
        let relay_expired = self.relay.as_ref().is_some_and(|relay| {
            relay
                .last_used
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .elapsed()
                >= ttl
        });
        if relay_expired && let Some(mut relay) = self.relay.take() {
            relay.tasks.abort_all();
        }
        while self.tasks.try_join_next().is_some() {}
    }
    async fn send(&mut self, target: Target, payload: &[u8]) -> io::Result<()> {
        self.send_with_flush(target, payload, true).await
    }

    async fn send_with_flush(
        &mut self,
        target: Target,
        payload: &[u8],
        flush: bool,
    ) -> io::Result<()> {
        if payload.len() > self.ctx.limits.max_udp_payload {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "UDP 载荷过长"));
        }
        // QUIC Initial 的 SNI 只参与选路；UDP 发送目标保持不变，避免同一
        // 关联的后续包在域名与 IP 之间切换。
        let selected = if let Some(fixed) = &self.fixed {
            if fixed.failed.is_cancelled() || target != fixed.target {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "固定UDP请求资源已失效",
                ));
            }
            fixed.selected.clone()
        } else {
            let route = crate::sniff::udp_route_target(&self.ctx, &self.inbound, &target, payload);
            let now = Instant::now();
            let ctx_id = Arc::as_ptr(&self.ctx) as usize;
            if route == target
                && let Some((cached, cached_at, cached_ctx)) = self.route_cache.get(&target)
                && *cached_ctx == ctx_id
                && now.duration_since(*cached_at) < Duration::from_secs(1)
            {
                cached.clone()
            } else {
                // 非固定入口保持首包嗅探/按报文选路，不因预备接口改变。
                let selected = self
                    .ctx
                    .udp_selected_routed(&self.inbound, &route, &target)
                    .await?;
                if route == target
                    && self.route_cache.len() < self.ctx.limits.max_udp_targets.max(64)
                {
                    self.route_cache
                        .insert(target.clone(), (selected.clone(), now, ctx_id));
                }
                selected
            }
        };
        self.expire();
        if let Some(tag) = selected.reverse {
            #[cfg(any(feature = "vless", feature = "vmess"))]
            {
                return self.send_reverse(tag, &target, payload).await;
            }
            #[cfg(not(any(feature = "vless", feature = "vmess")))]
            {
                let _ = tag;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "当前构建未启用 vless/vmess 功能，无法使用 reverse 出站",
                ));
            }
        }
        #[cfg(any(feature = "vless", feature = "vmess"))]
        if self.reverse.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "同一 UDP 关联不能混用反向 Portal 与其它上游",
            ));
        }
        // 直接传递 `Arc`：此前每包都深拷贝一份出站配置，高包率下等于给
        // 每个数据报额外做若干次字符串/结构分配。
        if let Some(proxy) = selected.proxy.clone() {
            return self
                .send_proxy(&selected, proxy, &target, payload, flush)
                .await;
        }
        self.prepare_direct(&selected, &target).await?;
        let mapping = self
            .mappings
            .get_mut(&target)
            .ok_or_else(|| io::Error::other("UDP 直接映射缺失"))?;
        let n = mapping.socket.send(payload).await?;
        if n != payload.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "UDP 不完整发送"));
        }
        *mapping
            .last_used
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
        self.count_uplink(n);
        Ok(())
    }

    #[cfg(test)]
    async fn prepare_selected(&mut self, selected: Selected, target: &Target) -> io::Result<()> {
        if let Some(tag) = selected.reverse {
            #[cfg(any(feature = "vless", feature = "vmess"))]
            {
                return self.prepare_reverse(tag, target).await;
            }
            #[cfg(not(any(feature = "vless", feature = "vmess")))]
            {
                let _ = tag;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "当前构建未启用 vless/vmess 功能",
                ));
            }
        }
        if let Some(proxy) = selected.proxy.clone() {
            return self.prepare_proxy(proxy, target).await;
        }
        self.prepare_direct(&selected, target).await
    }

    async fn prepare_direct(&mut self, selected: &Selected, target: &Target) -> io::Result<()> {
        if self
            .mappings
            .get(target)
            .is_some_and(|mapping| !selected.allows_cached_peer(mapping.peer))
            && let Some(mapping) = self.mappings.remove(target)
        {
            mapping.task.abort();
        }
        if !self.mappings.contains_key(target) {
            self.ensure_target_capacity(target)?;
            let address = self.ctx.direct_udp_address(selected, target).await?;
            let bind = match selected.direct_bind {
                Some(direct_bind) if direct_bind.address.is_ipv4() == address.is_ipv4() => {
                    SocketAddr::new(direct_bind.address, 0)
                }
                _ if address.is_ipv4() => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
                _ => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
            };
            let socket = Arc::new(UdpSocket::bind(bind).await?);
            // 公共关联同样可发送配置允许的最大UDP包；macOS默认发送缓冲
            // 只有9216字节。复用逐socket准备，不修改系统参数或缩小已有缓冲。
            crate::util::prepare_udp_buffers(&socket)?;
            // connected UDP 套接字由内核过滤非目标来源。
            socket.connect(address).await?;
            let read = socket.clone();
            let tx = self.tx.clone();
            let session = self.session;
            let native = self.native;
            let ctx = self.ctx.clone();
            let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
            let last_received = last_used.clone();
            let tracker = ctx.children.clone();
            // mapping reader与RPC/关联共享租约：任务真正结束前不归还上层额度。
            let lease = self.lease.clone();
            let failure = self.failure_guard();
            let task = self.tasks.spawn(tracker.track_future(async move {
                let _lease = lease;
                let _failure = failure;
                let mut slab = UdpRecvSlab::new(ctx.limits.max_udp_payload.saturating_add(1));
                while let Ok(n) = slab.recv(&read).await {
                    if n > ctx.limits.max_udp_payload {
                        slab.discard();
                        ctx.stats.drop_packet();
                        continue;
                    }
                    let Ok(permit) = ctx
                        .udp_bytes
                        .clone()
                        .try_acquire_many_owned(n.max(1) as u32)
                    else {
                        slab.discard();
                        ctx.stats.drop_packet();
                        continue;
                    };
                    let mut packet = Packet::with_permit(address.into(), slab.take_bytes(), permit);
                    packet.session = session;
                    packet.native = native;
                    if tx.try_send(packet).is_err() {
                        ctx.stats.drop_packet();
                    } else {
                        *last_received
                            .lock()
                            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
                    }
                }
            }));
            self.mappings.insert(
                target.clone(),
                Mapping {
                    peer: address,
                    socket,
                    task,
                    last_used,
                },
            );
        }
        Ok(())
    }
    /// 经 SOCKS5 上游转发一个 UDP 载荷。
    ///
    /// 一个关联只允许一个上游：不同代理的出站需要各自的 UDP 中继与控制连接，
    /// 混用会让回程地址无法归属，因此直接失败关闭。
    #[cfg(any(feature = "vless", feature = "vmess"))]
    async fn send_reverse(
        &mut self,
        tag: Arc<str>,
        target: &Target,
        payload: &[u8],
    ) -> io::Result<()> {
        self.prepare_reverse(tag, target).await?;
        let sender = &self.reverse.as_ref().expect("反向会话已建立").1;
        sender.send(target, payload).await?;
        self.count_uplink(payload.len());
        Ok(())
    }

    #[cfg(any(feature = "vless", feature = "vmess"))]
    async fn prepare_reverse(&mut self, tag: Arc<str>, target: &Target) -> io::Result<()> {
        if self.relay.is_some() || !self.mappings.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "同一 UDP 关联不能混用反向 Portal 与其它上游",
            ));
        }
        if let Some((existing, _)) = &self.reverse {
            if existing.as_ref() != tag.as_ref() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "同一 UDP 关联只能使用一个反向 Portal",
                ));
            }
        } else {
            let (sender, mut receiver) = self.ctx.reverse().open_udp(&tag, target)?;
            let (tx, session, native, ctx) = self.reader_params();
            let tracker = ctx.children.clone();
            let lease = self.lease.clone();
            let failure = self.failure_guard();
            self.tasks.spawn(tracker.track_future(async move {
                let _lease = lease;
                let _failure = failure;
                while let Some((target, payload)) = receiver.recv().await {
                    if payload.len() > ctx.limits.max_udp_payload {
                        ctx.stats.drop_packet();
                        continue;
                    }
                    let Some(mut packet) = Packet::reserve(&ctx, target, payload) else {
                        ctx.stats.drop_packet();
                        continue;
                    };
                    packet.session = session;
                    packet.native = native;
                    if tx.try_send(packet).is_err() {
                        ctx.stats.drop_packet();
                    }
                }
            }));
            self.reverse = Some((tag.clone(), sender));
        }
        Ok(())
    }

    /// 本关联已占用的逐目标资源数：直连映射 + 逐目标代理隧道。
    ///
    /// 文档承诺 `max_udp_targets` 是「每关联，直连与代理目标合计」；两条
    /// 路径各数各的会让混合路由突破上限。
    fn target_count(&self) -> usize {
        let tunnels = match self.relay.as_ref().map(|relay| &relay.uplink) {
            #[cfg(feature = "vless")]
            Some(Uplink::Vless(tunnels)) => tunnels.len(),
            #[cfg(feature = "vmess")]
            Some(Uplink::Vmess(tunnels)) => tunnels.len(),
            Some(Uplink::Datagrams(targets)) => targets.len(),
            _ => 0,
        };
        self.mappings.len() + tunnels
    }

    /// 新目标拨号前统一检查容量；已存在的目标复用，不重复占名额。
    fn ensure_target_capacity(&self, target: &Target) -> io::Result<()> {
        if self.mappings.contains_key(target) || self.has_proxy_tunnel(target) {
            return Ok(());
        }
        if self.target_count() >= self.ctx.limits.max_udp_targets {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "UDP 目标上限"));
        }
        Ok(())
    }

    fn has_proxy_tunnel(&self, target: &Target) -> bool {
        match self.relay.as_ref().map(|relay| &relay.uplink) {
            #[cfg(feature = "vless")]
            Some(Uplink::Vless(tunnels)) => tunnels.contains_key(target),
            #[cfg(feature = "vmess")]
            Some(Uplink::Vmess(tunnels)) => tunnels.contains_key(target),
            Some(Uplink::Datagrams(targets)) => targets.contains_key(target),
            _ => false,
        }
    }

    async fn prepare_proxy(
        &mut self,
        proxy: Arc<ProxyOutbound>,
        target: &Target,
    ) -> io::Result<()> {
        timeout(
            Duration::from_millis(self.ctx.limits.dial_timeout_ms),
            async {
                if let Some(relay) = &self.relay {
                    if relay.proxy != proxy {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "同一 UDP 关联只能使用同一个上游代理",
                        ));
                    }
                } else {
                    self.establish_relay(proxy).await?;
                }
                #[cfg(feature = "vless")]
                if matches!(
                    self.relay.as_ref().map(|relay| &relay.uplink),
                    Some(Uplink::Vless(tunnels)) if !tunnels.contains_key(target)
                ) {
                    self.ensure_target_capacity(target)?;
                    self.open_vless_tunnel(target).await?;
                }
                #[cfg(feature = "vmess")]
                if matches!(
                    self.relay.as_ref().map(|relay| &relay.uplink),
                    Some(Uplink::Vmess(tunnels)) if !tunnels.contains_key(target)
                ) {
                    self.ensure_target_capacity(target)?;
                    self.open_vmess_tunnel(target).await?;
                }
                if matches!(self.relay.as_ref().map(|relay| &relay.uplink),
                    Some(Uplink::Datagrams(targets)) if !targets.contains_key(target))
                {
                    self.open_datagram_target(target).await?;
                }
                Ok(())
            },
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP 代理出站准备超时"))?
    }

    /// 记录一次成功的业务上行：全局计数 + 已认证用户的归因。
    ///
    /// 直连、代理、反向三条成功路径必须用同一处记账；只在直连里补用户计数
    /// 会让代理出站的上行在 `/stats/users` 里恒为 0。
    fn count_uplink(&self, bytes: usize) {
        self.ctx
            .stats
            .uplink
            .fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(traffic) = &self.traffic {
            traffic.add(true, bytes);
        }
    }

    async fn send_proxy(
        &mut self,
        selected: &Selected,
        proxy: Arc<ProxyOutbound>,
        target: &Target,
        payload: &[u8],
        flush: bool,
    ) -> io::Result<()> {
        self.prepare_proxy(proxy, target).await?;
        #[cfg(any(feature = "vmess", feature = "trusttunnel"))]
        let dns = self.ctx.dns.clone();
        #[cfg(not(any(feature = "vmess", feature = "trusttunnel")))]
        let _ = selected;
        let relay = self
            .relay
            .as_mut()
            .ok_or_else(|| io::Error::other("UDP 中继未建立"))?;
        #[cfg_attr(
            not(any(
                feature = "trojan",
                feature = "vless",
                feature = "vmess",
                feature = "shadowsocks",
                feature = "anytls",
                feature = "trusttunnel",
                feature = "sudoku",
            )),
            allow(unused_mut)
        )]
        let mut stream_written = false;
        match &mut relay.uplink {
            Uplink::Socks5 { socket, .. } => {
                let datagram = crate::outbound::socks5_udp_encode(target, payload)?;
                let sent = socket.send(&datagram).await?;
                if sent != datagram.len() {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "UDP 不完整发送"));
                }
            }
            #[cfg(feature = "shadowsocks")]
            Uplink::Shadowsocks {
                socket,
                session,
                packet,
            } => {
                let address = to_shadowsocks_address(target);
                *packet = packet.wrapping_add(1);
                // 结构是 non_exhaustive：先 default 再改字段。
                let mut control =
                    ::shadowsocks::relay::udprelay::options::UdpSocketControlData::default();
                control.client_session_id = *session;
                control.packet_id = *packet;
                socket
                    .send_with_ctrl(&address, &control, payload)
                    .await
                    .map_err(|error| {
                        io::Error::other(format!("Shadowsocks UDP 发送失败: {error}"))
                    })?;
            }
            #[cfg(feature = "trojan")]
            Uplink::Trojan(write) => {
                let datagram = crate::protocol::trojan::encode_datagram(target, payload)?;
                write.write_all(&datagram).await?;
                if flush {
                    write.flush().await?;
                } else {
                    stream_written = true;
                }
            }
            #[cfg(feature = "vless")]
            Uplink::Vless(tunnels) => {
                let write = tunnels
                    .get_mut(target)
                    .ok_or_else(|| io::Error::other("VLESS UDP 隧道缺失"))?;
                let length = u16::try_from(payload.len())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "UDP 载荷过长"))?;
                // 合并 2 字节长度前缀与载荷为单次写入，避免拆成两条独立 TLS 记录。
                if payload.len() <= 2046 {
                    let mut frame = [0u8; 2048];
                    frame[..2].copy_from_slice(&length.to_be_bytes());
                    frame[2..2 + payload.len()].copy_from_slice(payload);
                    write.write_all(&frame[..2 + payload.len()]).await?;
                } else {
                    let mut frame = Vec::with_capacity(2 + payload.len());
                    frame.extend_from_slice(&length.to_be_bytes());
                    frame.extend_from_slice(payload);
                    write.write_all(&frame).await?;
                }
                if flush {
                    write.flush().await?;
                } else {
                    stream_written = true;
                }
            }
            #[cfg(feature = "vmess")]
            Uplink::Vmess(tunnels) => {
                let write = tunnels
                    .get_mut(target)
                    .ok_or_else(|| io::Error::other("VMess UDP 隧道缺失"))?;
                write.packet(payload).await?;
                if flush {
                    write.flush().await?;
                } else {
                    stream_written = true;
                }
            }
            #[cfg(feature = "vmess")]
            Uplink::VmessPacketAddr(writer) => {
                let resolved_target = match &target.host {
                    Host::Ip(ip) => {
                        if !selected.allows_direct_ip(*ip) {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "VMess packetaddr 目标 IP 被出口策略拒绝",
                            ));
                        }
                        target.clone()
                    }
                    Host::Domain(_) => {
                        let first = if let Some(addresses) = selected.dial_addresses() {
                            addresses.into_iter().next()
                        } else {
                            dns.resolve(target)
                                .await?
                                .into_iter()
                                .find(|address| selected.allows_direct_ip(address.ip()))
                        }
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::AddrNotAvailable,
                                "VMess packetaddr 目标域名无可用 IP",
                            )
                        })?;
                        Target::from(first)
                    }
                };
                let encoded = vmess::encode_packetaddr(&resolved_target, payload)?;
                writer.packet(&encoded).await?;
                if flush {
                    writer.flush().await?;
                } else {
                    stream_written = true;
                }
            }
            #[cfg(feature = "vmess")]
            Uplink::VmessXudp { writer, started } => {
                let frame = if !*started {
                    let frame =
                        dubhe_mux::encode_new(1, crate::session::Network::Udp, target, payload)?;
                    *started = true;
                    frame
                } else {
                    dubhe_mux::encode_data(1, Some(target), payload)?
                };
                writer.write_all(&frame).await?;
                if flush {
                    writer.flush().await?;
                } else {
                    stream_written = true;
                }
            }
            #[cfg(feature = "shadowsocks")]
            Uplink::ShadowsocksUot(write) => {
                let framing = Framing::Uot {
                    is_connect: false,
                    destination: shadowsocks_uot_target(),
                };
                let frame = framing.encode(target, payload)?;
                write.write_all(&frame).await?;
                if flush {
                    write.flush().await?;
                } else {
                    stream_written = true;
                }
            }
            #[cfg(feature = "anytls")]
            Uplink::AnytlsUot(write) => {
                let framing = Framing::Uot {
                    is_connect: false,
                    destination: shadowsocks_uot_target(),
                };
                let frame = framing.encode(target, payload)?;
                write.write_all(&frame).await?;
                if flush {
                    write.flush().await?;
                } else {
                    stream_written = true;
                }
            }
            #[cfg(feature = "hysteria2")]
            Uplink::Hysteria2 { sender, .. } => sender.send(target, payload).await?,
            #[cfg(feature = "tuic")]
            Uplink::Tuic { sender, .. } => sender.send(target, payload).await?,
            #[cfg(feature = "trusttunnel")]
            Uplink::TrustTunnel(write) => {
                const TT_DNS_CACHE_TTL: Duration = Duration::from_secs(30);
                const TT_DNS_CACHE_MAX: usize = 64;
                let dst_addr = match &target.host {
                    Host::Ip(ip) => {
                        if !selected.allows_direct_ip(*ip) {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "TrustTunnel _udp2 目标 IP 被出口策略拒绝",
                            ));
                        }
                        SocketAddr::new(*ip, target.port)
                    }
                    Host::Domain(domain) => {
                        let now = Instant::now();
                        let cached = self.tt_dns_cache.get(domain).and_then(|(ip, at)| {
                            (now.duration_since(*at) < TT_DNS_CACHE_TTL
                                && selected.allows_direct_ip(*ip))
                            .then_some(*ip)
                        });
                        if let Some(ip) = cached {
                            SocketAddr::new(ip, target.port)
                        } else {
                            let resolved = if let Some(addresses) = selected.dial_addresses() {
                                addresses.into_iter().next()
                            } else {
                                dns.resolve(target)
                                    .await?
                                    .into_iter()
                                    .find(|address| selected.allows_direct_ip(address.ip()))
                            }
                            .ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::AddrNotAvailable,
                                    "TrustTunnel _udp2 目标域名无可用 IP",
                                )
                            })?;
                            if self.tt_dns_cache.len() >= TT_DNS_CACHE_MAX {
                                self.tt_dns_cache.retain(|_, (_, at)| {
                                    now.duration_since(*at) < TT_DNS_CACHE_TTL
                                });
                            }
                            if self.tt_dns_cache.len() >= TT_DNS_CACHE_MAX
                                && let Some(oldest) = self
                                    .tt_dns_cache
                                    .iter()
                                    .min_by_key(|(_, (_, at))| *at)
                                    .map(|(k, _)| k.clone())
                            {
                                self.tt_dns_cache.remove(&oldest);
                            }
                            self.tt_dns_cache
                                .insert(domain.clone(), (resolved.ip(), now));
                            SocketAddr::new(resolved.ip(), target.port)
                        }
                    }
                };
                let src_addr = SocketAddr::new(
                    if dst_addr.is_ipv6() {
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                    } else {
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    },
                    0,
                );
                let frame = crate::transport::trusttunnel::protocol::encode_client_udp_packet(
                    src_addr, dst_addr, b"", payload,
                )?;
                write.write_all(&frame).await?;
                if flush {
                    write.flush().await?;
                } else {
                    stream_written = true;
                }
            }
            #[cfg(feature = "sudoku")]
            Uplink::SudokuUot(write) => {
                let frame = crate::protocol::sudoku::session::encode_uot_datagram(target, payload)?;
                write.write_all(&frame).await?;
                if flush {
                    write.flush().await?;
                } else {
                    stream_written = true;
                }
            }
            Uplink::Datagrams(targets) => {
                let mapping = targets
                    .get(target)
                    .ok_or_else(|| io::Error::other("UDP 目标会话缺失"))?;
                let (completion, result) = tokio::sync::oneshot::channel();
                // worker 拥有的副本也占预算，调用方取消后队列不能留下无额度的载荷。
                let budget = self
                    .ctx
                    .udp_bytes
                    .clone()
                    .try_acquire_many_owned(payload.len().max(1) as u32)
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::WouldBlock, "UDP 发送队列字节预算耗尽")
                    })?;
                mapping
                    .sender
                    .send(DatagramRequest {
                        payload: payload.to_vec(),
                        _budget: budget,
                        completion,
                    })
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "UDP 目标会话已关闭"))?;
                result
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "UDP 发送任务退出"))??;
                *mapping
                    .last_used
                    .lock()
                    .unwrap_or_else(|error| error.into_inner()) = Instant::now();
            }
        }
        *relay
            .last_used
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
        if stream_written {
            self.dirty_uplink = true;
        } else if flush {
            self.dirty_uplink = false;
        }
        self.count_uplink(payload.len());
        Ok(())
    }

    /// 冲刷合批积压的流式代理上行（低包率时无额外等待，高突发时合并为整条 TLS 记录）。
    async fn flush_uplink(&mut self) -> io::Result<()> {
        if !self.dirty_uplink {
            return Ok(());
        }
        self.dirty_uplink = false;
        let Some(relay) = self.relay.as_mut() else {
            return Ok(());
        };
        match &mut relay.uplink {
            #[cfg(feature = "trojan")]
            Uplink::Trojan(write) => write.flush().await?,
            #[cfg(feature = "vless")]
            Uplink::Vless(tunnels) => {
                for write in tunnels.values_mut() {
                    write.flush().await?;
                }
            }
            #[cfg(feature = "vmess")]
            Uplink::Vmess(tunnels) => {
                for write in tunnels.values_mut() {
                    write.flush().await?;
                }
            }
            #[cfg(feature = "vmess")]
            Uplink::VmessPacketAddr(writer) => writer.flush().await?,
            #[cfg(feature = "vmess")]
            Uplink::VmessXudp { writer, .. } => writer.flush().await?,
            #[cfg(feature = "shadowsocks")]
            Uplink::ShadowsocksUot(write) => write.flush().await?,
            #[cfg(feature = "anytls")]
            Uplink::AnytlsUot(write) => write.flush().await?,
            #[cfg(feature = "trusttunnel")]
            Uplink::TrustTunnel(write) => write.flush().await?,
            #[cfg(feature = "sudoku")]
            Uplink::SudokuUot(write) => write.flush().await?,
            _ => {}
        }
        Ok(())
    }

    async fn close(&mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
        // relay 任务（读取/逐目标worker/控制观察）不属于 tasks；关闭必须
        // 等待这些任务真实析构后再归还上层额度与socket。
        if let Some(mut relay) = self.relay.take() {
            relay.tasks.abort_all();
            while relay.tasks.join_next().await.is_some() {}
        }
        self.mappings.clear();
        #[cfg(any(feature = "vless", feature = "vmess"))]
        {
            self.reverse = None;
        }
    }
}

mod uot;
#[allow(unused_imports)]
use uot::{Framing, framed};
#[allow(unused_imports)]
pub(crate) use uot::{UOT_V2_MAGIC, UotVersion, is_uot_domain, uot, uot_version};

pub fn wildcard(ip: IpAddr) -> SocketAddr {
    SocketAddr::new(
        if ip.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        },
        0,
    )
}

#[cfg(test)]
mod tests;
