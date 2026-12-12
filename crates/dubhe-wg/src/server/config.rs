//! WireGuard 服务端配置、密钥解析、中继接口与统计。

use super::*;

pub(super) fn invalid_input(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

/// 解析标准 base64（带 `=` 填充）形式的 32 字节 WireGuard 密钥。
pub fn parse_base64_key(value: &str) -> io::Result<[u8; 32]> {
    use base64::Engine as _;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|_| invalid_input("WireGuard 密钥不是合法 base64"))?;
    let length = decoded.len();
    decoded
        .try_into()
        .map_err(|_| invalid_input(format!("WireGuard 密钥必须是 32 字节，实际 {length} 字节")))
}

/// 单个 peer 的服务端配置。
///
/// `allowed_ips` 同时用于源地址过滤：只有源 IP 落在其中一条网段的、已通过
/// Noise 认证的隧道内报文才会被转发。它不会自动参与出站路由；出站目标由
/// 报文原始目的地址决定，交给 `OutboundDialer` 做策略判断。
#[derive(Clone)]
pub struct WireguardPeerConfig {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub allowed_ips: Vec<IpNet>,
    /// `None` / `Some(0)` 表示不启用 persistent keepalive。
    pub keepalive_secs: Option<u16>,
}

impl std::fmt::Debug for WireguardPeerConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireguardPeerConfig")
            .field("public_key", &self.public_key)
            .field("preshared_key", &self.preshared_key.map(|_| "[REDACTED]"))
            .field("allowed_ips", &self.allowed_ips)
            .field("keepalive_secs", &self.keepalive_secs)
            .finish()
    }
}

impl WireguardPeerConfig {
    pub fn new(public_key: [u8; 32], allowed_ips: Vec<IpNet>) -> Self {
        Self {
            public_key,
            preshared_key: None,
            allowed_ips,
            keepalive_secs: None,
        }
    }

    pub fn with_preshared_key(mut self, preshared_key: Option<[u8; 32]>) -> Self {
        self.preshared_key = preshared_key;
        self
    }

    pub fn with_keepalive_secs(mut self, keepalive_secs: Option<u16>) -> Self {
        self.keepalive_secs = keepalive_secs;
        self
    }

    #[allow(dead_code)] // 与 WireguardServerConfig::from_base64 成对的库构造入口。
    pub fn from_base64(
        public_key: &str,
        preshared_key: Option<&str>,
        allowed_ips: &[&str],
        keepalive_secs: Option<u16>,
    ) -> io::Result<Self> {
        let preshared_key = match preshared_key {
            Some(value) => Some(parse_base64_key(value)?),
            None => None,
        };
        let mut parsed = Vec::with_capacity(allowed_ips.len());
        for value in allowed_ips {
            parsed.push(
                value.parse::<IpNet>().map_err(|_| {
                    invalid_input(format!("allowed_ips 条目不是有效 CIDR: {value}"))
                })?,
            );
        }
        Ok(Self {
            public_key: parse_base64_key(public_key)?,
            preshared_key,
            allowed_ips: parsed,
            keepalive_secs,
        })
    }
}

/// 服务端运行期配置。
///
/// 注意：WireGuard 私钥只应来自受控配置；本结构体不派生/序列化。
#[derive(Clone)]
pub struct WireguardServerConfig {
    pub private_key: [u8; 32],
    /// 本机在隧道网络中的地址（IPv4/IPv6 均可）。至少一条。
    pub local_addresses: Vec<IpNet>,
    pub peers: Vec<WireguardPeerConfig>,
    pub mtu: usize,
    /// 配置中允许的 peer 总数上限；超出直接拒绝启动。
    pub max_peers: usize,
    pub max_tcp_connections: usize,
    pub max_udp_associations: usize,
    /// 待发送 UDP 数据报队列与隧道内 RX 队列的共用上限。
    pub max_queued_datagrams: usize,
    /// 每秒接受的 handshake initiation 总数（含未知 peer）。
    pub max_handshake_inits_per_sec: u32,
    /// peer 在该时间内没有任何已认证报文时清空其会话与 NAT 关联。
    pub peer_idle_timeout: Duration,
    /// 可选 AmneziaWG (AWG v1.0) 线格式混淆参数。
    pub amnezia: Option<crate::amnezia::AmneziaWgConfig>,
}

impl std::fmt::Debug for WireguardServerConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireguardServerConfig")
            .field("private_key", &"[REDACTED]")
            .field("local_addresses", &self.local_addresses)
            .field("peers", &self.peers)
            .field("mtu", &self.mtu)
            .field("max_peers", &self.max_peers)
            .field("max_tcp_connections", &self.max_tcp_connections)
            .field("max_udp_associations", &self.max_udp_associations)
            .field("max_queued_datagrams", &self.max_queued_datagrams)
            .field(
                "max_handshake_inits_per_sec",
                &self.max_handshake_inits_per_sec,
            )
            .field("peer_idle_timeout", &self.peer_idle_timeout)
            .finish()
    }
}

impl WireguardServerConfig {
    pub fn new(private_key: [u8; 32], local_addresses: Vec<IpNet>) -> Self {
        Self {
            private_key,
            local_addresses,
            peers: Vec::new(),
            mtu: 1420,
            max_peers: 256,
            max_tcp_connections: 256,
            max_udp_associations: 256,
            max_queued_datagrams: 1024,
            max_handshake_inits_per_sec: 50,
            peer_idle_timeout: Duration::from_secs(300),
            amnezia: None,
        }
    }

    #[cfg(test)]
    pub fn with_peer(mut self, peer: WireguardPeerConfig) -> Self {
        self.peers.push(peer);
        self
    }

    #[allow(dead_code)] // 供库调用方直接构造配置；runtime 已按 inbound 字段解析。
    pub fn from_base64(private_key: &str, local_addresses: &[&str]) -> io::Result<Self> {
        let mut parsed = Vec::with_capacity(local_addresses.len());
        for value in local_addresses {
            parsed.push(value.parse::<IpNet>().map_err(|_| {
                invalid_input(format!("local_addresses 条目不是有效 CIDR: {value}"))
            })?);
        }
        Ok(Self::new(parse_base64_key(private_key)?, parsed))
    }

    pub(super) fn validate(&self) -> io::Result<()> {
        if self.private_key.iter().all(|byte| *byte == 0) {
            return Err(invalid_input("WireGuard 服务端私钥不能全为 0"));
        }
        if self.local_addresses.is_empty()
            || self.local_addresses.len() > smoltcp::config::IFACE_MAX_ADDR_COUNT
        {
            return Err(invalid_input(format!(
                "WireGuard 隧道内地址数量必须在 1..={} 内",
                smoltcp::config::IFACE_MAX_ADDR_COUNT
            )));
        }
        if !(576..=1500).contains(&self.mtu) {
            return Err(invalid_input("WireGuard 服务端 mtu 必须在 576..=1500"));
        }
        if self.max_peers == 0 || self.max_peers > 0x00FF_FFFF {
            return Err(invalid_input("max_peers 必须在 1..=0x00FF_FFFF"));
        }
        if self.peers.len() > self.max_peers {
            return Err(invalid_input("peer 数量超过 max_peers"));
        }
        if let Some(awg) = &self.amnezia {
            awg.validate()?;
        }
        if self.max_tcp_connections == 0
            || self.max_udp_associations == 0
            || self.max_queued_datagrams == 0
            || self.max_handshake_inits_per_sec == 0
        {
            return Err(invalid_input("WireGuard 服务端资源上限不能为 0"));
        }
        if self.peer_idle_timeout.is_zero() {
            return Err(invalid_input("peer_idle_timeout 不能为 0"));
        }
        let mut seen = std::collections::HashSet::with_capacity(self.peers.len());
        for peer in &self.peers {
            if peer.public_key.iter().all(|byte| *byte == 0) {
                return Err(invalid_input("peer 公钥不能全为 0"));
            }
            if !seen.insert(peer.public_key) {
                return Err(invalid_input("peer 公钥重复"));
            }
            if peer.allowed_ips.is_empty() {
                return Err(invalid_input("每个 peer 必须配置至少一条 allowed_ips"));
            }
            // 0.0.0.0/0 是显式全量授权；出站访问控制由 dialer 负责。
        }
        Ok(())
    }
}

/// 出站 TCP 流的最小抽象。任何 `tokio`/自定义流只要满足该约束都可注入。
pub trait RelayTcp: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> RelayTcp for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// 出站 UDP 关联的最小抽象。
///
/// `send` / `recv` 返回的 future 在 `select!` 中可能被取消；实现应保证取消
/// 不会丢包或破坏后续调用（`tokio::net::UdpSocket` 满足此约束）。
pub trait RelayUdp: Send + 'static {
    fn send<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;

    fn recv<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>>;
}

/// 拨号返回的 TCP 中继流 future；`'_` 绑定拨号器自身的生命周期。
type BoxDialTcp<'a> = Pin<Box<dyn Future<Output = io::Result<Box<dyn RelayTcp>>> + Send + 'a>>;
/// 拨号返回的 UDP 中继关联 future。
type BoxDialUdp<'a> = Pin<Box<dyn Future<Output = io::Result<Box<dyn RelayUdp>>> + Send + 'a>>;

/// 由运行时注入的出站拨号器（对应 route/direct 接口）。
///
/// 实现方必须执行访问控制与 DNS 解析策略；本模块只传入隧道内报文的原始
/// 目的 `SocketAddr`，不会自行放行任何目标。
pub trait OutboundDialer: Send + Sync + 'static {
    fn relay_tcp(
        &self,
        stream: Box<dyn RelayTcp>,
        mut target: Box<dyn RelayTcp>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'static>> {
        Box::pin(async move {
            let mut stream = stream;
            tokio::io::copy_bidirectional(&mut stream, &mut target).await?;
            Ok(())
        })
    }

    fn dial_tcp(&self, target: SocketAddr) -> BoxDialTcp<'_>;

    fn dial_udp(&self, target: SocketAddr) -> BoxDialUdp<'_>;
}

/// 已 `connect` 到固定目标的 UDP 关联；供测试的 loopback 拨号使用。
#[cfg(test)]
pub struct ConnectedUdpSocket(pub tokio::net::UdpSocket);

#[cfg(test)]
impl RelayUdp for ConnectedUdpSocket {
    fn send<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(async move { self.0.send(payload).await.map(|_| ()) })
    }

    fn recv<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<usize>> + Send + 'a>> {
        Box::pin(async move { self.0.recv(buffer).await })
    }
}

/// 服务端统计快照。计数器均为单调递增。
///
/// 运行层目前只导出 `received_datagrams`/`sent_datagrams`/`queued_datagrams`；
/// 其余诊断计数由测试断言使用，保留在快照中以维持统计面的完整性。
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct WireguardServerStats {
    pub received_datagrams: u64,
    pub sent_datagrams: u64,
    pub dropped_datagrams: u64,
    pub invalid_packets: u64,
    pub unknown_peers: u64,
    pub completed_handshakes: u64,
    pub expired_peers: u64,
    pub tcp_connections: usize,
    pub udp_associations: usize,
    pub queued_datagrams: usize,
}

#[derive(Default)]
pub(super) struct Stats {
    pub(super) received: AtomicU64,
    pub(super) sent: AtomicU64,
    pub(super) dropped: AtomicU64,
    pub(super) invalid: AtomicU64,
    pub(super) unknown_peers: AtomicU64,
    pub(super) handshakes: AtomicU64,
    pub(super) expired_peers: AtomicU64,
}
