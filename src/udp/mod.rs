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

/// 可复用的 UDP 接收 slab（基于 `bytes::BytesMut`）：
/// - `recv_buf` 直接写入未初始化的 `spare_capacity_mut`，避免 `vec![0; 65536]` 零填充；
/// - 正常节奏下上一包 `Bytes` 在下一包前已释放，`BytesMut::reserve` 原位回收整块 slab，
///   实现零堆分配 / 零拷贝；
/// - 高突发积压时，同一块 slab 连续切分多包零拷贝 `Bytes` 共享底层引用计数；
/// - 超限/超预算/畸形包调用 `discard()` 原位回卷，零分配复用同一段缓冲。
pub(crate) struct UdpRecvSlab {
    buf: bytes::BytesMut,
    min_spare: usize,
    slab_cap: usize,
}

impl UdpRecvSlab {
    pub(crate) fn new(max_datagram: usize) -> Self {
        let min_spare = max_datagram.clamp(2048, 65536);
        let slab_cap = min_spare
            .saturating_add(16 * 1024)
            .clamp(64 * 1024, 128 * 1024);
        Self {
            buf: bytes::BytesMut::with_capacity(slab_cap),
            min_spare,
            slab_cap,
        }
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn shared(max_datagram: usize) -> Self {
        let min_spare = max_datagram.clamp(2048, 65536);
        let slab_cap = min_spare.saturating_mul(2).clamp(128 * 1024, 128 * 1024);
        Self {
            buf: bytes::BytesMut::with_capacity(slab_cap),
            min_spare,
            slab_cap,
        }
    }

    #[inline]
    pub(crate) fn ensure_spare(&mut self) {
        self.buf.clear();
        if self.buf.capacity() < self.min_spare + 16 {
            self.buf.reserve(self.slab_cap);
        }
        // 将接收起点按 16 字节对齐，利于 AES-NI / NEON / SIMD 就地加解密。
        let misalign = (self.buf.as_ptr() as usize) & 15;
        if misalign != 0 {
            let pad = 16 - misalign;
            if self.buf.capacity() >= pad + self.min_spare {
                use bytes::BufMut;
                self.buf.put_bytes(0, pad);
                let _ = self.buf.split();
            }
        }
    }

    pub(crate) async fn recv(&mut self, socket: &UdpSocket) -> io::Result<usize> {
        self.ensure_spare();
        socket.recv_buf(&mut self.buf).await
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub(crate) fn discard(&mut self) {
        self.buf.clear();
    }

    #[inline]
    pub(crate) fn take_bytes(&mut self) -> bytes::Bytes {
        self.buf.split().freeze()
    }

    #[inline]
    pub(crate) fn take_bytes_after(&mut self, prefix_len: usize) -> bytes::Bytes {
        let mut frame = self.buf.split().freeze();
        frame.split_off(prefix_len)
    }

    #[cfg(feature = "shadowsocks")]
    #[inline]
    pub(crate) fn take_mut(&mut self) -> bytes::BytesMut {
        self.buf.split()
    }

    #[cfg(feature = "shadowsocks")]
    #[inline]
    pub(crate) fn spare_capacity_mut(&mut self) -> &mut [std::mem::MaybeUninit<u8>] {
        self.buf.spare_capacity_mut()
    }

    #[cfg(feature = "shadowsocks")]
    #[inline]
    pub(crate) unsafe fn advance_mut(&mut self, count: usize) {
        use bytes::BufMut;
        unsafe { self.buf.advance_mut(count) };
    }
}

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
}

/// 单目标 UDP 代理适配；复用现有 Association 的路由、字节预算与上游中继。
/// 用于 WireGuard 等并非 VLESS/Trojan 帧的入口，不另建直连旁路。
#[cfg_attr(not(feature = "snell"), allow(dead_code))]
pub(crate) struct RoutedDatagram {
    pub payload: bytes::Bytes,
    _packet: Packet,
}

#[cfg_attr(not(feature = "snell"), allow(dead_code))]
pub(crate) struct RoutedUdp {
    association: Association,
    replies: mpsc::Receiver<Packet>,
    target: Target,
    _slot: OwnedSemaphorePermit,
    _gauge: crate::telemetry::Guard,
}

#[cfg_attr(not(feature = "snell"), allow(dead_code))]
impl RoutedUdp {
    pub(crate) async fn new(
        ctx: Arc<Context>,
        inbound: String,
        target: Target,
    ) -> io::Result<Self> {
        ctx.udp_selected(&inbound, &target).await?;
        let slot = ctx
            .udp_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "UDP 关联上限"))?;
        let gauge = ctx.stats.enter(Gauge::Udp);
        let (association, replies) = Association::new(ctx, inbound);
        Ok(Self {
            association,
            replies,
            target,
            _slot: slot,
            _gauge: gauge,
        })
    }

    /// 固定HTTP请求：原域名先选路，成功应答前解析/准备，不发送探测空包。
    ///
    /// DNS 返回多个地址时按顺序尝试准备，保留各出站已有的地址族选择能力
    /// （例如只有 IPv4 内层地址的 WireGuard 可在 IPv6 候选失败后换用
    /// IPv4）；成功的候选固定为请求目标，后续发送不再解析。
    #[cfg(test)]
    pub(crate) fn prepared(
        ctx: Arc<Context>,
        inbound: String,
        target: Target,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<Self>> + Send>> {
        Box::pin(async move {
            let selected = ctx.udp_selected(&inbound, &target).await?;
            let slot = ctx
                .udp_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "UDP 关联上限"))?;
            let gauge = ctx.stats.enter(Gauge::Udp);
            let addresses = ctx.direct_addresses(&selected, &target).await?;
            if addresses.is_empty() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "UDP目标无可用地址"));
            }
            let deadline = Instant::now() + Duration::from_millis(ctx.limits.dial_timeout_ms);
            let mut last_error = None;
            for address in addresses {
                let target = Target::from(address);
                let mut selected = selected.clone();
                selected.resolved = Some(vec![address]);
                let (mut association, replies) = Association::new(ctx.clone(), inbound.clone());
                association.fixed = Some(Fixed {
                    selected: selected.clone(),
                    target: target.clone(),
                    failed: CancellationToken::new(),
                });
                let prepared = tokio::time::timeout_at(
                    deadline,
                    association.prepare_selected(selected.clone(), &target),
                )
                .await;
                match prepared {
                    Ok(Ok(())) => {
                        return Ok(Self {
                            association,
                            replies,
                            target,
                            _slot: slot,
                            _gauge: gauge,
                        });
                    }
                    Ok(Err(error)) => last_error = Some(error),
                    Err(_) => {
                        last_error =
                            Some(io::Error::new(io::ErrorKind::TimedOut, "UDP资源准备超时"));
                    }
                }
            }
            Err(last_error
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "UDP目标无可用地址")))
        })
    }

    pub(crate) async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > self.association.ctx.limits.max_udp_payload {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP 载荷过长"));
        }
        // 先领额度再复制：预算不足时不再白做一次 `to_vec`。
        let packet = Packet::reserve_slice(&self.association.ctx, self.target.clone(), payload)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "UDP 字节预算耗尽"))?;
        let result = timeout(
            Duration::from_millis(self.association.ctx.limits.dial_timeout_ms),
            self.association.send(packet.target, &packet.payload),
        )
        .await
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "UDP 出站拨号超时")));
        if result.as_ref().is_err_and(|error| {
            !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::InvalidInput
            )
        }) && let Some(fixed) = &self.association.fixed
        {
            fixed.failed.cancel();
        }
        result
    }

    pub(crate) async fn recv(&mut self) -> io::Result<RoutedDatagram> {
        let mut filtered = 0usize;
        loop {
            let mut packet = if let Some(fixed) = &self.association.fixed {
                tokio::select! { biased;
                    _ = fixed.failed.cancelled() => return Err(io::Error::new(io::ErrorKind::BrokenPipe, "固定UDP请求资源已失效")),
                    packet = self.replies.recv() => packet,
                }
            } else { self.replies.recv().await }
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "UDP 关联已关闭"))?;
            // 固定请求只接受已准备目标；SOCKS/UoT 等上游携带的来源地址不能
            // 把其它目标的回程注入该请求。非固定关联保持原有逐目标语义。
            if self
                .association
                .fixed
                .as_ref()
                .is_some_and(|fixed| packet.target != fixed.target)
            {
                self.association.ctx.stats.drop_packet();
                filtered += 1;
                if filtered.is_multiple_of(32) {
                    tokio::task::yield_now().await;
                }
                continue;
            }
            return Ok(RoutedDatagram {
                payload: std::mem::take(&mut packet.payload),
                _packet: packet,
            });
        }
    }

    #[cfg(feature = "wireguard")]
    pub(crate) fn received(&self, count: usize) {
        self.association
            .ctx
            .stats
            .downlink
            .fetch_add(count as u64, Ordering::Relaxed);
    }
}

impl Drop for RoutedUdp {
    fn drop(&mut self) {
        self.association.tasks.abort_all();
        for mapping in self.association.mappings.values() {
            mapping.task.abort();
        }
        if let Some(relay) = &mut self.association.relay {
            relay.tasks.abort_all();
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

/// 多目标聚合 UDP 接收端（QUIC / VMess packetaddr / VMess XUDP）；共用同一回包投递路径。
#[cfg(any(feature = "hysteria2", feature = "tuic", feature = "vmess"))]
enum UdpReader {
    #[cfg(feature = "hysteria2")]
    Hysteria2(crate::transport::hysteria2::UdpSessionReceiver),
    #[cfg(feature = "tuic")]
    Tuic(crate::transport::tuic_client::UdpReceiver),
    #[cfg(feature = "vmess")]
    VmessPacketAddr(Box<vmess_wire::body::Reader<tokio::io::ReadHalf<crate::forward::Upstream>>>),
    #[cfg(feature = "vmess")]
    VmessXudp(Box<VmessXudpReader>),
}

#[cfg(any(feature = "hysteria2", feature = "tuic", feature = "vmess"))]
impl UdpReader {
    async fn recv(&mut self) -> io::Result<(Target, Vec<u8>)> {
        match self {
            #[cfg(feature = "hysteria2")]
            Self::Hysteria2(receiver) => receiver.recv().await,
            #[cfg(feature = "tuic")]
            Self::Tuic(receiver) => receiver.recv().await,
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
        #[cfg(feature = "vmess")]
        let dns = self.ctx.dns.clone();
        #[cfg(not(feature = "vmess"))]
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
            _ => {}
        }
        Ok(())
    }

    fn establish_relay(
        &mut self,
        proxy: Arc<ProxyOutbound>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + '_>> {
        // 多协议拨号状态机只在建立关联时分配，避免嵌入每个 UDP 数据面的 future。
        Box::pin(self.establish_relay_impl(proxy))
    }

    async fn establish_relay_impl(&mut self, proxy: Arc<ProxyOutbound>) -> io::Result<()> {
        let uplink = match proxy.kind {
            crate::config::OutboundKind::Socks5 => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let connection = crate::forward::dial_udp_relay(&self.ctx, &proxy).await?;
                let socket = connection.socket;
                let read = socket.clone();
                let (tx, session, native, ctx) = self.reader_params();
                let mut tasks = JoinSet::new();
                let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
                let last_received = last_used.clone();
                let tracker = ctx.children.clone();
                let lease = self.lease.clone();
                let failure = self.failure_guard();
                tasks.spawn(tracker.track_future(async move {
                    let _lease = lease;
                    let _failure = failure;
                    let mut slab = UdpRecvSlab::new(ctx.limits.max_udp_payload.saturating_add(300));
                    while let Ok(n) = slab.recv(&read).await {
                        let Some((target, header_len, payload_len)) =
                            crate::outbound::socks5_udp_parse(slab.as_slice()).map(
                                |(target, payload)| (target, n - payload.len(), payload.len()),
                            )
                        else {
                            slab.discard();
                            ctx.stats.drop_packet();
                            continue;
                        };
                        if payload_len > ctx.limits.max_udp_payload {
                            slab.discard();
                            ctx.stats.drop_packet();
                            continue;
                        }
                        let Ok(permit) = ctx
                            .udp_bytes
                            .clone()
                            .try_acquire_many_owned(payload_len.max(1) as u32)
                        else {
                            slab.discard();
                            ctx.stats.drop_packet();
                            continue;
                        };
                        let mut packet =
                            Packet::with_permit(target, slab.take_bytes_after(header_len), permit);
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
                let control = if self.fixed.is_some() {
                    let mut control = connection.control;
                    let guard = self.failure_guard();
                    tasks.spawn(tracker.track_future(async move {
                        let _failure = guard;
                        let mut byte = [0];
                        let _ = control.read(&mut byte).await; // EOF/错误都使固定请求结束。
                    }));
                    None
                } else {
                    Some(connection.control)
                };
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Socks5 {
                        socket,
                        _control: control,
                    },
                    tasks,
                    last_used,
                });
                return Ok(());
            }
            #[cfg(feature = "shadowsocks")]
            crate::config::OutboundKind::Shadowsocks => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                if proxy
                    .driver::<crate::outbound::drivers::ShadowsocksDriver>()
                    .is_some_and(|driver| driver.udp_over_tcp)
                {
                    let mut stream = self.ctx.dial_proxy_endpoint(&proxy).await?;
                    stream = crate::outbound::shadowsocks_connect(
                        stream,
                        &proxy,
                        &shadowsocks_uot_target(),
                    )?;
                    // UoT v2 请求：isConnect=false + 占位地址；逐包目标在帧内。
                    stream.write_all(&[0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    stream.flush().await?;
                    let (mut read, write) = tokio::io::split(stream);
                    let (tx, session, native, ctx) = self.reader_params();
                    let mut tasks = JoinSet::new();
                    let tracker = ctx.children.clone();
                    let lease = self.lease.clone();
                    let failure = self.failure_guard();
                    tasks.spawn(tracker.track_future(async move {
                        let _lease = lease;
                        let _failure = failure;
                        let framing = Framing::Uot {
                            is_connect: false,
                            destination: shadowsocks_uot_target(),
                        };
                        loop {
                            let (target, payload) =
                                match framing.read(&mut read, ctx.limits.max_udp_payload).await {
                                    Ok(Some(packet)) => packet,
                                    Ok(None) | Err(_) => break,
                                };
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
                    let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
                    self.relay = Some(Relay {
                        proxy,
                        uplink: Uplink::ShadowsocksUot(write),
                        tasks,
                        last_used,
                    });
                    return Ok(());
                }
                let (context, config) = crate::outbound::shadowsocks_udp_config(&proxy)?;
                let socket = Arc::new(
                    ::shadowsocks::relay::udprelay::ProxySocket::connect(context, &config)
                        .await
                        .map_err(|error| {
                            io::Error::other(format!("Shadowsocks UDP 连接失败: {error}"))
                        })?,
                );
                let client_session = random_session_id();
                let read = socket.clone();
                let (tx, session, native, ctx) = self.reader_params();
                let mut tasks = JoinSet::new();
                let tracker = ctx.children.clone();
                let lease = self.lease.clone();
                let failure = self.failure_guard();
                tasks.spawn(tracker.track_future(async move {
                    let _lease = lease;
                    let _failure = failure;
                    let expected_session = client_session;
                    let mut buffer = vec![0; 65536];
                    loop {
                        let (length, address, _, control) =
                            match read.recv_with_ctrl(&mut buffer).await {
                                Ok(value) => value,
                                Err(_) => break,
                            };
                        // 服务端回包必须属于本关联的客户端会话，避免错投。
                        if control
                            .is_some_and(|control| control.client_session_id != expected_session)
                        {
                            ctx.stats.drop_packet();
                            continue;
                        }
                        if length > ctx.limits.max_udp_payload {
                            ctx.stats.drop_packet();
                            continue;
                        }
                        let target = from_shadowsocks_address(address);
                        let Some(mut packet) =
                            Packet::reserve_slice(&ctx, target, &buffer[..length])
                        else {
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
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Shadowsocks {
                        socket,
                        session: client_session,
                        packet: 0,
                    },
                    tasks,
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "trojan")]
            crate::config::OutboundKind::Trojan => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
                crate::outbound::trojan_udp_connect(&mut stream, &proxy).await?;
                let (mut read, write) = tokio::io::split(stream);
                let (tx, session, native, ctx) = self.reader_params();
                let mut tasks = JoinSet::new();
                let tracker = ctx.children.clone();
                let lease = self.lease.clone();
                let failure = self.failure_guard();
                let max = ctx.limits.max_udp_payload;
                tasks.spawn(tracker.track_future(async move {
                    let _lease = lease;
                    let _failure = failure;
                    loop {
                        let Ok((target, payload)) =
                            crate::protocol::trojan::read_datagram(&mut read, max).await
                        else {
                            break;
                        };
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
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Trojan(write),
                    tasks,
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "anytls")]
            crate::config::OutboundKind::Anytls => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                // 与TCP共用同一出站池/方案；先取空闲会话，池空才经原工厂拨号。
                let mut stream = self
                    .ctx
                    .connect_selected(Some(&proxy), &shadowsocks_uot_target())
                    .await?;
                stream.write_all(&[0, 1, 0, 0, 0, 0, 0, 0]).await?;
                stream.flush().await?;
                let (mut read, write) = tokio::io::split(stream);
                let (tx, session, native, ctx) = self.reader_params();
                let mut tasks = JoinSet::new();
                let tracker = ctx.children.clone();
                let lease = self.lease.clone();
                let failure = self.failure_guard();
                tasks.spawn(tracker.track_future(async move {
                    let _lease = lease;
                    let _failure = failure;
                    let framing = Framing::Uot {
                        is_connect: false,
                        destination: shadowsocks_uot_target(),
                    };
                    loop {
                        let (target, payload) =
                            match framing.read(&mut read, ctx.limits.max_udp_payload).await {
                                Ok(Some(packet)) => packet,
                                Ok(None) | Err(_) => break,
                            };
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
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::AnytlsUot(write),
                    tasks,
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "hysteria2")]
            crate::config::OutboundKind::Hysteria2 => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let prepared = proxy
                    .driver::<crate::outbound::drivers::Hysteria2Driver>()
                    .map(|driver| driver.prepared.clone())
                    .ok_or_else(|| io::Error::other("Hysteria2 出站未初始化"))?;
                let parts = prepared.open_udp(&self.ctx).await?;
                let keepalive = parts.keepalive();
                let crate::transport::hysteria2::UdpParts {
                    sender, receiver, ..
                } = parts;
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Hysteria2 {
                        sender,
                        _keepalive: keepalive,
                    },
                    tasks: self.spawn_udp_reader(UdpReader::Hysteria2(receiver)),
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "tuic")]
            crate::config::OutboundKind::Tuic => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let driver = proxy
                    .driver::<crate::outbound::drivers::TuicDriver>()
                    .ok_or_else(|| io::Error::other("TUIC 出站未初始化"))?;
                let parts = driver.prepared.open_udp(&self.ctx, driver.udp_mode).await?;
                let keepalive = parts.keepalive();
                let crate::transport::tuic_client::UdpParts {
                    sender, receiver, ..
                } = parts;
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Tuic {
                        sender,
                        _keepalive: keepalive,
                    },
                    tasks: self.spawn_udp_reader(UdpReader::Tuic(receiver)),
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            crate::config::OutboundKind::Wireguard
            | crate::config::OutboundKind::Nw3Vector
            | crate::config::OutboundKind::Snell
            | crate::config::OutboundKind::Naive => {
                #[cfg(feature = "naive")]
                if proxy.kind == crate::config::OutboundKind::Naive
                    && !proxy
                        .driver::<crate::outbound::drivers::NaiveDriver>()
                        .is_some_and(|driver| driver.options.udp_over_tcp)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Naive出站UDP未启用UoT",
                    ));
                }
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式 UDP 出站未实现",
                    ));
                }
                Uplink::Datagrams(HashMap::new())
            }
            #[cfg(feature = "vless")]
            crate::config::OutboundKind::Vless => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                Uplink::Vless(HashMap::new())
            }
            #[cfg(feature = "vmess")]
            crate::config::OutboundKind::Vmess => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let vmess = proxy
                    .driver::<crate::outbound::drivers::VmessDriver>()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站未初始化")
                    })?;
                match vmess.packet_encoding {
                    None => Uplink::Vmess(HashMap::new()),
                    Some(crate::config::VmessPacketEncoding::PacketAddr) => {
                        let uuid = vmess.uuid.ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站缺少 uuid")
                        })?;
                        let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
                        let sentinel = Target {
                            host: Host::Domain("sp.packet-addr.v2fly.arpa".into()),
                            port: 0,
                        };
                        let state = vmess_wire::client::handshake(
                            &mut stream,
                            &uuid,
                            &sentinel,
                            vmess.cipher.unwrap_or(3),
                            2,
                        )
                        .await?;
                        let (read, write) = vmess_wire::body::split_client(
                            stream,
                            state.security,
                            state.options,
                            state.key,
                            state.iv,
                        )?;
                        self.relay = Some(Relay {
                            proxy,
                            uplink: Uplink::VmessPacketAddr(Box::new(write)),
                            tasks: self
                                .spawn_udp_reader(UdpReader::VmessPacketAddr(Box::new(read))),
                            last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                        });
                        return Ok(());
                    }
                    Some(crate::config::VmessPacketEncoding::Xudp) => {
                        let uuid = vmess.uuid.ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站缺少 uuid")
                        })?;
                        let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
                        let dummy = Target {
                            host: Host::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                            port: 0,
                        };
                        let state = vmess_wire::client::handshake(
                            &mut stream,
                            &uuid,
                            &dummy,
                            vmess.cipher.unwrap_or(3),
                            3,
                        )
                        .await?;
                        let body = vmess_wire::body::Stream::new_client(
                            stream,
                            state.security,
                            state.options,
                            state.key,
                            state.iv,
                        )?;
                        let (read, writer) = tokio::io::split(body);
                        let budget = self.ctx.udp_bytes.clone();
                        self.relay = Some(Relay {
                            proxy,
                            uplink: Uplink::VmessXudp {
                                writer: Box::new(writer),
                                started: false,
                            },
                            tasks: self.spawn_udp_reader(UdpReader::VmessXudp(Box::new(
                                VmessXudpReader {
                                    read,
                                    budget,
                                    last_target: None,
                                },
                            ))),
                            last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                        });
                        return Ok(());
                    }
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "该上游出站不支持 UDP",
                ));
            }
        };
        self.relay = Some(Relay {
            proxy,
            uplink,
            tasks: JoinSet::new(),
            last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
        });
        Ok(())
    }

    /// 为 IP 隧道/NW3 建立一个固定目标 UDP 会话。任务拥有会话和有界发送队列，
    /// 不共享可串目标的读游标；取消发送后结束该 Flow，不能继续使用部分帧。
    fn open_datagram_target<'a>(
        &'a mut self,
        target: &'a Target,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(self.open_datagram_target_impl(target))
    }

    async fn open_datagram_target_impl(&mut self, target: &Target) -> io::Result<()> {
        let proxy = self
            .relay
            .as_ref()
            .ok_or_else(|| io::Error::other("UDP 中继缺失"))?
            .proxy
            .clone();
        let count = match &self.relay.as_ref().expect("已检查").uplink {
            Uplink::Datagrams(targets) => targets.len(),
            _ => return Err(io::Error::other("不是逐目标 UDP 中继")),
        };
        if count >= self.ctx.limits.max_udp_targets {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "UDP 目标会话上限",
            ));
        }
        let mut session = proxy
            .driver
            .open_datagram_target(&self.ctx, &proxy, target)
            .await?;
        let (sender, mut requests) =
            mpsc::channel::<DatagramRequest>(self.ctx.limits.udp_queue_packets);
        let (tx, session_id, native, ctx) = self.reader_params();
        let origin = target.clone();
        let idle = Duration::from_millis(ctx.limits.udp_idle_timeout_ms);
        let write_timeout = Duration::from_millis(ctx.limits.dial_timeout_ms);
        let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
        let activity = last_used.clone();
        let tracker = ctx.children.clone();
        let lease = self.lease.clone();
        let failure = self.failure_guard();
        let fixed = self.fixed.is_some();
        let relay = self.relay.as_mut().expect("会话建立中中继仍存在");
        while relay.tasks.try_join_next().is_some() {}
        let task = relay.tasks.spawn(tracker.track_future(async move {
            let _lease = lease;
            let _failure = failure;
            let mut deadline = Instant::now() + idle;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline), if !fixed => break,
                    request = requests.recv() => {
                        let Some(mut request) = request else { break };
                        if request.completion.is_closed() { continue; }
                        let result = tokio::select! {
                            biased;
                            _ = request.completion.closed() => break,
                            result = timeout(write_timeout, session.send(&request.payload)) =>
                                result.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "隧道 UDP 发送超时"))),
                        };
                        let fatal = result.as_ref().is_err_and(|error| !matches!(error.kind(),
                            io::ErrorKind::InvalidInput | io::ErrorKind::WouldBlock));
                        if result.is_ok() {
                            deadline = Instant::now() + idle;
                            *activity.lock().unwrap_or_else(|error| error.into_inner()) = Instant::now();
                        }
                        let _ = request.completion.send(result);
                        if fatal { break; }
                    }
                    response = session.recv() => {
                        let payload = match response { Ok(payload) => payload, Err(_) => break };
                        if payload.len() > ctx.limits.max_udp_payload { ctx.stats.drop_packet(); continue; }
                        let Some(mut packet) = Packet::reserve(&ctx, origin.clone(), payload) else {
                            ctx.stats.drop_packet(); continue;
                        };
                        packet.session = session_id;
                        packet.native = native;
                        if tx.try_send(packet).is_err() { ctx.stats.drop_packet(); }
                        deadline = Instant::now() + idle;
                        *activity.lock().unwrap_or_else(|error| error.into_inner()) = Instant::now();
                    }
                }
            }
            let _ = timeout(Duration::from_millis(500), session.close()).await;
        }));
        if let Uplink::Datagrams(targets) = &mut relay.uplink {
            targets.insert(
                target.clone(),
                TargetDatagram {
                    sender,
                    task,
                    last_used,
                },
            );
        }
        Ok(())
    }

    /// 启动多目标聚合 UDP 回包循环；接收端与连接保活随任务存活。
    #[cfg(any(feature = "hysteria2", feature = "tuic", feature = "vmess"))]
    fn spawn_udp_reader(&self, mut receiver: UdpReader) -> JoinSet<()> {
        let (tx, session, native, ctx) = self.reader_params();
        let mut tasks = JoinSet::new();
        let tracker = ctx.children.clone();
        let lease = self.lease.clone();
        let failure = self.failure_guard();
        tasks.spawn(tracker.track_future(async move {
            let _lease = lease;
            let _failure = failure;
            loop {
                let (target, payload) = match receiver.recv().await {
                    Ok(packet) => packet,
                    Err(_) => break,
                };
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
        tasks
    }

    fn reader_params(&self) -> ReaderParams {
        (self.tx.clone(), self.session, self.native, self.ctx.clone())
    }

    /// 为 VLESS UDP 建立某个目标专用的隧道并启动读取任务。
    #[cfg(feature = "vless")]
    async fn open_vless_tunnel(&mut self, target: &Target) -> io::Result<()> {
        let Some(relay) = self.relay.as_ref() else {
            return Err(io::Error::other("UDP 中继未建立"));
        };
        if relay.proxy.via.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "链式出站不支持 UDP",
            ));
        }
        let proxy = relay.proxy.clone();
        let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
        stream = crate::outbound::wrap_vless_encryption(stream, &proxy).await?;
        if let Err(error) = crate::outbound::vless_udp_connect(&mut stream, &proxy, target).await {
            if let Some(encryption) = proxy
                .driver::<crate::outbound::drivers::VlessDriver>()
                .and_then(|d| d.encryption.as_ref())
            {
                encryption.invalidate();
            }
            return Err(error);
        }
        let (mut read, write) = tokio::io::split(stream);
        let expected = target.clone();
        let (tx, session, native, ctx) = self.reader_params();
        let tracker = ctx.children.clone();
        let lease = self.lease.clone();
        let failure = self.failure_guard();
        let relay = self
            .relay
            .as_mut()
            .ok_or_else(|| io::Error::other("UDP 中继未建立"))?;
        relay.tasks.spawn(tracker.track_future(async move {
            let _lease = lease;
            let _failure = failure;
            loop {
                let mut length = [0u8; 2];
                if read.read_exact(&mut length).await.is_err() {
                    break;
                }
                let length = usize::from(u16::from_be_bytes(length));
                if length > ctx.limits.max_udp_payload {
                    ctx.stats.drop_packet();
                    break;
                }
                let mut payload = vec![0u8; length];
                if read.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let Some(mut packet) = Packet::reserve(&ctx, expected.clone(), payload) else {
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
        if let Uplink::Vless(tunnels) = &mut relay.uplink {
            tunnels.insert(target.clone(), write);
        }
        *relay
            .last_used
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
        Ok(())
    }

    /// 为 VMess UDP 建立某个目标专用的命令 2 隧道并启动读取任务。
    #[cfg(feature = "vmess")]
    async fn open_vmess_tunnel(&mut self, target: &Target) -> io::Result<()> {
        let Some(relay) = self.relay.as_ref() else {
            return Err(io::Error::other("UDP 中继未建立"));
        };
        if relay.proxy.via.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "链式出站不支持 UDP",
            ));
        }
        let proxy = relay.proxy.clone();
        let vmess = proxy
            .driver::<crate::outbound::drivers::VmessDriver>()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站未初始化"))?;
        let uuid = vmess
            .uuid
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站缺少 uuid"))?;
        let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
        let state =
            vmess_wire::client::handshake(&mut stream, &uuid, target, vmess.cipher.unwrap_or(3), 2)
                .await?;
        let (mut read, write) = vmess_wire::body::split_client(
            stream,
            state.security,
            state.options,
            state.key,
            state.iv,
        )?;
        let expected = target.clone();
        let (tx, session, native, ctx) = self.reader_params();
        let tracker = ctx.children.clone();
        let lease = self.lease.clone();
        let failure = self.failure_guard();
        let relay = self
            .relay
            .as_mut()
            .ok_or_else(|| io::Error::other("UDP 中继未建立"))?;
        relay.tasks.spawn(tracker.track_future(async move {
            let _lease = lease;
            let _failure = failure;
            loop {
                let payload = match read.packet().await {
                    Ok(Some(payload)) => payload,
                    Ok(None) => break,
                    Err(_) => break,
                };
                if payload.len() > ctx.limits.max_udp_payload {
                    ctx.stats.drop_packet();
                    continue;
                }
                let Some(mut packet) = Packet::reserve(&ctx, expected.clone(), payload) else {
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
        if let Uplink::Vmess(tunnels) = &mut relay.uplink {
            tunnels.insert(target.clone(), write);
        }
        *relay
            .last_used
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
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

pub async fn socks(
    mut control: TcpStream,
    target: Target,
    ctx: Arc<Context>,
    inbound: String,
    user: Option<&str>,
) -> io::Result<()> {
    let traffic = user.map(|user| ctx.stats.user_counter(&inbound, user));
    // 准入在申请关联槽与建 socket 之前：到期账户不应开新 UDP 关联。
    if !ctx.stats.admit_user(&inbound, user) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "账户配额已用尽或已到期",
        ));
    }
    let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let prepared = async {
        let slot = ctx
            .udp_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "UDP 关联上限"))?;
        let peer = control.peer_addr()?;
        match &target.host {
            Host::Ip(ip) if ip.is_unspecified() || *ip == peer.ip() => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "UDP 客户端地址不匹配",
                ));
            }
        }
        let socket = UdpSocket::bind(SocketAddr::new(control.local_addr()?.ip(), 0)).await?;
        // 回程也需容纳配置允许的大包；只调整当前持有的 socket，不改系统参数。
        crate::util::prepare_udp_buffers(&socket)?;
        Ok::<_, io::Error>((slot, peer.ip(), socket))
    }
    .await;
    let (_slot, requested_ip, socket) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            let code = if error.kind() == io::ErrorKind::PermissionDenied {
                2
            } else {
                1
            };
            let _ = timeout(
                deadline,
                socks5::reply(&mut control, code, "0.0.0.0:0".parse().expect("固定地址")),
            )
            .await;
            return Err(error);
        }
    };
    let _gauge = ctx.stats.enter(Gauge::Udp);
    timeout(
        deadline,
        socks5::reply(&mut control, 0, socket.local_addr()?),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP 应答超时"))??;
    let mut expected = (target.port != 0).then_some(SocketAddr::new(requested_ip, target.port));
    let (mut assoc, mut replies) = Association::new(ctx.clone(), inbound);
    assoc.traffic = traffic.clone();
    let idle = Duration::from_millis(ctx.limits.udp_idle_timeout_ms);
    let mut deadline = Instant::now() + idle;
    let mut buffer = vec![0; 65536];
    let mut control_buffer = [0; 1];
    let result = async {
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                _ = control.read(&mut control_buffer) => break,
                received = socket.recv_from(&mut buffer) => {
                    const MAX_UDP_BURST: usize = 16;
                    let dial_timeout = Duration::from_millis(ctx.limits.dial_timeout_ms);
                    let mut first = Some(received?);
                    let mut burst = 0usize;
                    while burst < MAX_UDP_BURST {
                        let (n, source) = match first.take() {
                            Some(item) => item,
                            None => match socket.try_recv_from(&mut buffer) {
                                Ok(item) => item,
                                Err(_) => break,
                            },
                        };
                        burst += 1;
                        if source.ip() != requested_ip || expected.is_some_and(|p| p != source) {
                            ctx.stats.drop_packet();
                            continue;
                        }
                        let (target, payload) = match socks5::decode_datagram(&buffer[..n]) {
                            Ok(packet) => packet,
                            Err(_) => {
                                ctx.stats.drop_packet();
                                continue;
                            }
                        };
                        expected = Some(source);
                        let Some(packet) = Packet::reserve(&ctx, target, payload) else {
                            ctx.stats.drop_packet();
                            continue;
                        };
                        if timeout(dial_timeout, assoc.send_with_flush(packet.target, &packet.payload, false))
                            .await
                            .is_ok_and(|r| r.is_ok())
                        {
                            deadline = Instant::now() + idle;
                        } else {
                            ctx.stats.drop_packet();
                        }
                    }
                    if !timeout(dial_timeout, assoc.flush_uplink())
                        .await
                        .is_ok_and(|r| r.is_ok())
                    {
                        ctx.stats.drop_packet();
                    }
                }
                Some(packet) = replies.recv() => {
                    if let Some(peer) = expected {
                        let encoded = socks5::encode_datagram(&packet.target, &packet.payload)?;
                        timeout(idle, socket.send_to(&encoded, peer)).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP 写入超时"))??;
                        ctx.stats.downlink.fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
                        if let Some(traffic) = &traffic {
                            traffic.add(false, packet.payload.len());
                        }
                        deadline = Instant::now() + idle;
                    }
                }
            }
        }
        Ok(())
    }.await;
    assoc.close().await;
    result
}

#[cfg(feature = "trojan")]
pub async fn trojan<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    ctx: Arc<Context>,
    inbound: String,
    user: Option<&str>,
) -> io::Result<()> {
    trojan_scoped(stream, ctx, inbound, None, user).await
}

/// gRPC等按RPC回收的上层使用；`lease`由reader/mapping共享到任务结束。
#[cfg(feature = "trojan")]
pub(crate) async fn trojan_scoped<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    ctx: Arc<Context>,
    inbound: String,
    lease: Option<Lease>,
    user: Option<&str>,
) -> io::Result<()> {
    framed(stream, ctx, inbound, Framing::Trojan, lease, user).await
}

#[cfg(feature = "vless")]
pub async fn vless<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    target: Target,
    ctx: Arc<Context>,
    inbound: String,
    user: Option<&str>,
) -> io::Result<()> {
    vless_scoped(stream, target, ctx, inbound, None, user).await
}

#[cfg(feature = "vless")]
pub(crate) async fn vless_scoped<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    target: Target,
    ctx: Arc<Context>,
    inbound: String,
    lease: Option<Lease>,
    user: Option<&str>,
) -> io::Result<()> {
    // 固定目标 UDP 也走共享关联，因此与 `Association::send` 使用同一套
    // 选路规则：SOCKS5 上游可用，HTTP 上游仍失败关闭。
    ctx.udp_selected(&inbound, &target).await?;
    framed(stream, ctx, inbound, Framing::Vless(target), lease, user).await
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
