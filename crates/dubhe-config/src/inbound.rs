//! 入站入口定义：公共信封 + 正交传输/安全层 + 协议专属参数。
//!
//! 每个入站由统一信封（`tag`、`type`、`listen`、可选 `transport`、可选 `security`）
//! 与具体协议的强类型配置（`InboundSpec`）组成；跨入口与组合合法性校验在
//! `validate` 中完成。未知字段、显式 `null` 与重复键一律失败关闭。

use super::*;

fn is_false(value: &bool) -> bool {
    !*value
}

/// 历史 ECH 密钥对（轮换平滑过渡期内继续接受旧公钥握手，但不进入 `retry_configs`）。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsEchKeyPair {
    pub config: String,
    pub private_key: String,
}

impl fmt::Debug for TlsEchKeyPair {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsEchKeyPair")
            .field("config_len", &self.config.len())
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// 入站 TLS ECH（RFC 9849）服务端密钥配置。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsEchServer {
    /// Base64（标准/URL 安全）或 PEM `ECH CONFIGS` 编码的当前活跃 `ECHConfigList`。
    pub config: String,
    /// Base64（标准/URL 安全）或十六进制编码的当前活跃 HPKE KEM 私钥（X25519 为 32 字节）。
    pub private_key: String,
    /// 可选旧密钥对列表（轮换过渡期内仍可解密，但仅对外广播当前活跃 `config`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous_keys: Vec<TlsEchKeyPair>,
}

impl fmt::Debug for TlsEchServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsEchServer")
            .field("config_len", &self.config.len())
            .field("private_key", &"[REDACTED]")
            .field("previous_keys", &self.previous_keys.len())
            .finish()
    }
}

/// 入站 TLS 证书配置。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsServer {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    /// Linux kTLS 内核发送卸载（需与 `kernel_rx` 一同开启；内核未启用 `tls` 模块或非 Linux 自动回落用户态）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub kernel_tx: bool,
    /// Linux kTLS 内核接收卸载（需与 `kernel_tx` 一同开启；内核未启用 `tls` 模块或非 Linux 自动回落用户态）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub kernel_rx: bool,
    /// 可选 RFC 9849 服务端 ECH（Encrypted Client Hello）配置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ech: Option<TlsEchServer>,
}

impl fmt::Debug for TlsServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TlsServer")
            .field("tls_paths", &"[REDACTED]")
            .field("kernel_tx", &self.kernel_tx)
            .field("kernel_rx", &self.kernel_rx)
            .field("ech", &self.ech.is_some())
            .finish()
    }
}

/// 入站安全层配置（正交于协议与传输层；省略表示无安全层/明文）。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum InboundSecurity {
    Tls(TlsServer),
    Reality(Box<Reality>),
}

/// 入站传输层配置（正交于协议与安全层；省略表示原生 RAW 承载）。
#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum InboundTransport {
    Ws(WebSocket),
    Grpc(Grpc),
    Xhttp(Box<Xhttp>),
    HttpUpgrade(HttpUpgrade),
    Kcp(Kcp),
    Http(V2rayHttp),
    Quic(V2rayQuic),
}

impl InboundTransport {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Ws(_) => "ws",
            Self::Grpc(_) => "grpc",
            Self::Xhttp(_) => "xhttp",
            Self::HttpUpgrade(_) => "httpupgrade",
            Self::Kcp(_) => "kcp",
            Self::Http(_) => "http",
            Self::Quic(_) => "quic",
        }
    }
}

impl fmt::Debug for InboundTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ws(websocket) => formatter.debug_tuple("Ws").field(websocket).finish(),
            // 路径/服务名/主机可能含私有材料，调试输出仅标记已配置。
            Self::Grpc(_) => formatter.write_str("Grpc([CONFIGURED])"),
            Self::Xhttp(_) => formatter.write_str("Xhttp([CONFIGURED])"),
            Self::HttpUpgrade(_) => formatter.write_str("HttpUpgrade([CONFIGURED])"),
            Self::Kcp(_) => formatter.write_str("Kcp([CONFIGURED])"),
            Self::Http(_) => formatter.write_str("Http([CONFIGURED])"),
            Self::Quic(_) => formatter.write_str("Quic([CONFIGURED])"),
        }
    }
}

/// 入站 PROXY protocol v1/v2 配置（用于接收 Nginx stream / HAProxy / 四层 LB 透传的真实源 IP）。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProxyProtocol {
    /// 允许携带 PROXY protocol 头的前置代理/负载均衡网段列表（必须非空；非白名单源直接拒绝）。
    pub trusted_proxies: Vec<IpNet>,
}

/// 统一入站信封：公共路由/监听元信息 + 正交 `transport`/`security` + 协议专属参数。
#[derive(Clone)]
pub struct Inbound {
    pub tag: String,
    pub listen: SocketAddr,
    pub transport: Option<InboundTransport>,
    pub security: Option<InboundSecurity>,
    pub proxy_protocol: Option<ProxyProtocol>,
    pub spec: InboundSpec,
}

#[derive(Clone)]
pub enum InboundSpec {
    Socks5(Socks5Inbound),
    Http(HttpInbound),
    Mixed(MixedInbound),
    DokodemoDoor(DokodemoDoorInbound),
    Wireguard(WireguardInbound),
    Naive(NaiveInbound),
    TrustTunnel(TrustTunnelInbound),
    Sudoku(SudokuInbound),
    AnyTls(AnyTlsInbound),
    Trojan(TrojanInbound),
    Shadowsocks(ShadowsocksInbound),
    Vless(VlessInbound),
    Vmess(VmessInbound),
    Snell(SnellInbound),
    Hysteria2(Hysteria2Inbound),
    Tuic(TuicInbound),
    ShadowTls(ShadowTlsInbound),
    Nw3(Nw3Inbound),
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5Inbound {
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub allow_insecure: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpInbound {
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub allow_insecure: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MixedInbound {
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub allow_insecure: bool,
}

/// 固定目标转发；不做系统级透明代理重定向。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DokodemoDoorInbound {
    pub address: String,
    pub port: u16,
    #[serde(default = "default_dokodemo_network")]
    pub network: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffing: Option<Sniffing>,
}

/// AmneziaWG 报文魔数配置：兼容 v1.0 固定值（`u32`）与 v2.0 区间（`"min-max"`）。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum AmneziaHeaderSpec {
    Single(u32),
    Range(String),
}

impl AmneziaHeaderSpec {
    pub fn parse_range(&self) -> anyhow::Result<(u32, u32)> {
        match self {
            Self::Single(v) => {
                anyhow::ensure!(*v > 0, "AmneziaWG 魔数不得为 0");
                Ok((*v, *v))
            }
            Self::Range(raw) => {
                let s = raw.trim();
                if let Some((a, b)) = s.split_once('-') {
                    let min: u32 = a
                        .trim()
                        .parse()
                        .map_err(|_| anyhow::anyhow!("AmneziaWG 魔数区间下界无效"))?;
                    let max: u32 = b
                        .trim()
                        .parse()
                        .map_err(|_| anyhow::anyhow!("AmneziaWG 魔数区间上界无效"))?;
                    anyhow::ensure!(
                        min > 0 && min <= max,
                        "AmneziaWG 魔数区间必须满足 1 <= min <= max"
                    );
                    Ok((min, max))
                } else {
                    let v: u32 = s
                        .parse()
                        .map_err(|_| anyhow::anyhow!("AmneziaWG 魔数格式无效"))?;
                    anyhow::ensure!(v > 0, "AmneziaWG 魔数不得为 0");
                    Ok((v, v))
                }
            }
        }
    }
}

/// AmneziaWG (AWG v1.0 / v1.5 / v2.0) 线格式混淆参数。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AmneziaWgOptions {
    #[serde(default)]
    pub jc: u16,
    #[serde(default)]
    pub jmin: u16,
    #[serde(default)]
    pub jmax: u16,
    #[serde(default)]
    pub s1: u16,
    #[serde(default)]
    pub s2: u16,
    #[serde(default)]
    pub s3: u16,
    #[serde(default)]
    pub s4: u16,
    pub h1: AmneziaHeaderSpec,
    pub h2: AmneziaHeaderSpec,
    pub h3: AmneziaHeaderSpec,
    pub h4: AmneziaHeaderSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub i5: Option<String>,
}

/// WireGuard 服务端：UDP-only，用户在隧道内发起 TCP/UDP，由本机终止后经 route/direct 转发。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardInbound {
    /// 服务端静态私钥（base64，32 字节）。
    pub private_key: String,
    /// 本机隧道内 IPv4/IPv6 CIDR 列表，至少一条。
    pub address: Vec<String>,
    pub peers: Vec<WireguardServerPeerOptions>,
    /// IP MTU；缺省 1420，范围 576-1500。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_peers: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tcp_connections: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_udp_associations: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_queued_datagrams: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_handshake_inits_per_sec: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_idle_timeout_secs: Option<u64>,
    /// 可选 AmneziaWG 线格式混淆配置（Jc/Jmin/Jmax/S1/S2/H1..H4）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amnezia: Option<AmneziaWgOptions>,
}

impl fmt::Debug for WireguardInbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Wireguard")
            .field("peers", &self.peers)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveInbound {
    pub users: Vec<User>,
    /// 同一实际端口增加 UDP QUIC/HTTP3；TCP H1/H2 保持开启。
    #[serde(default)]
    pub h3: bool,
    /// sing-box H1 首八块填充及 UoT；默认裸流对齐 forwardproxy，不自动探测。
    #[serde(default)]
    pub h1_padding: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustTunnelInbound {
    pub users: Vec<User>,
    /// 同一端口增加 UDP QUIC/HTTP3（ALPN h3）；TCP HTTP/2（ALPN h2）始终开启。
    #[serde(default)]
    pub h3: bool,
    /// `_udp2` UDP 会话空闲超时秒数（默认 120）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_idle_timeout_secs: Option<u64>,
}

/// Sudoku：4×4 数独低熵/ASCII 隐写代理 + KIP 密钥交换 + HTTPMask 隧道。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SudokuInbound {
    pub key: Secret,
    /// 可选多用户白名单/归因映射：user.password 可填 128-hex split key、任意 PSK 或 16-hex user_hash；
    /// 为空时允许任何持有匹配 ServerAEADSeed 的客户端连接（对齐上游单 key 语义）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<User>,
    /// `"chacha20-poly1305"`（默认）| `"aes-128-gcm"` | `"none"`
    #[serde(default = "crate::sudoku::default_sudoku_aead")]
    pub aead_method: String,
    /// 0..=100（默认 10）
    #[serde(default = "crate::sudoku::default_sudoku_padding_min")]
    pub padding_min: u8,
    /// 0..=100（默认 30，需 >= padding_min）
    #[serde(default = "crate::sudoku::default_sudoku_padding_max")]
    pub padding_max: u8,
    /// `"prefer_entropy"`（默认）| `"prefer_ascii"` | `"up_ascii_down_entropy"` | `"up_entropy_down_ascii"`
    #[serde(default = "crate::sudoku::default_sudoku_table_type")]
    pub table_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_table: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_tables: Vec<String>,
    #[serde(default = "default_true")]
    pub enable_pure_downlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub httpmask: Option<SudokuHttpMask>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<Fallback>,
}

impl fmt::Debug for SudokuInbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SudokuInbound")
            .field("key", &"[REDACTED]")
            .field("users", &self.users)
            .field("aead_method", &self.aead_method)
            .field("padding_min", &self.padding_min)
            .field("padding_max", &self.padding_max)
            .field("table_type", &self.table_type)
            .field("custom_table", &self.custom_table)
            .field("custom_tables", &self.custom_tables)
            .field("enable_pure_downlink", &self.enable_pure_downlink)
            .field("handshake_timeout_secs", &self.handshake_timeout_secs)
            .field("httpmask", &self.httpmask)
            .field("fallbacks", &self.fallbacks.len())
            .finish()
    }
}

/// AnyTLS：TLS 之上的密码哈希认证与多流复用。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsInbound {
    pub users: Vec<User>,
    /// 按上游原始文本下发的正式方案；省略使用规范默认值。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_scheme: Option<String>,
    /// 认证失败时的回落目标列表（支持 SNI / ALPN / path 匹配与 PROXY protocol）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<Fallback>,
    /// 空闲会话超时（毫秒）：会话内无活跃子流超过该时长后服务端主动关闭。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_session_timeout_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanInbound {
    pub users: Vec<User>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<Fallback>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure_transport: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksInbound {
    pub method: ShadowsocksMethod,
    pub password: Secret,
    #[serde(
        default,
        deserialize_with = "shadowsocks::present_users",
        skip_serializing_if = "Option::is_none"
    )]
    pub users: Option<Vec<User>>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VlessInbound {
    pub users: Vec<VlessUser>,
    #[serde(default = "default_true")]
    pub xudp: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallbacks: Vec<Fallback>,
    /// Xray VLESS Encryption（`mlkem768x25519plus...`）服务端配置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decryption: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure_transport: bool,
}

impl fmt::Debug for VlessInbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessInbound")
            .field("users", &self.users)
            .field("xudp", &self.xudp)
            .field("fallbacks", &self.fallbacks)
            .field(
                "decryption",
                &self.decryption.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allow_insecure_transport", &self.allow_insecure_transport)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VmessInbound {
    pub users: Vec<VmessUser>,
    #[serde(default = "default_true")]
    pub xudp: bool,
    #[serde(default)]
    pub packetaddr: bool,
    #[serde(default)]
    pub allow_insecure_body: bool,
    #[serde(default)]
    pub allow_authenticated_length: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnellInbound {
    pub psk: Secret,
    pub version: u8,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<SnellUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_mode: Option<String>,
    /// v6 记录模式：`default`（缺省）、`unshaped` 或 `unsafe-raw`；v4/v5 禁止配置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

/// Hysteria2：QUIC/HTTP-3 密码认证、TCP 流与 UDP DATAGRAM。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Inbound {
    pub users: Vec<User>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<Hysteria2Obfs>,
    #[serde(default = "default_true")]
    pub udp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u64>,
    #[serde(default)]
    pub ignore_client_bandwidth: bool,
    /// 非 Brutal 模式的回退拥塞控制：`cubic`（缺省）、`new_reno` 或 `bbr`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
    /// BBR 增益档位：`conservative`、`standard`（缺省）或 `aggressive`（仅 `congestion_control = "bbr"` 时有效）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bbr_profile: Option<String>,
    /// 禁用 Brutal 丢包补偿（默认 false，对应上游 `bandwidth.disableLossCompensation`）。
    #[serde(default)]
    pub disable_loss_compensation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masquerade: Option<Hysteria2Masquerade>,
}

/// TUIC v5：QUIC/TLS 1.3，UUID 与 TLS exporter 认证。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuicInbound {
    pub users: Vec<TuicUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<u32>,
    /// QUIC 拥塞控制：`cubic`（缺省）、`new_reno` 或 `bbr`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
    /// BBR 增益档位：`conservative`、`standard`（缺省）或 `aggressive`（仅 `congestion_control = "bbr"` 时有效）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bbr_profile: Option<String>,
    /// 服务端是否接受 TLS 1.3 0-RTT；默认关闭。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_rtt_handshake: Option<bool>,
}

/// ShadowTLS v3：真实 TLS 握手伪装与 HMAC 认证，认证后交给同进程 detour 入站。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsInbound {
    #[serde(default = "default_shadowtls_version")]
    pub version: u8,
    pub users: Vec<User>,
    pub handshake: ShadowTlsHandshake,
    /// 按 ClientHello SNI 选择伪装握手目标；未命中时使用 `handshake`。
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub handshake_for_server_name: std::collections::BTreeMap<String, ShadowTlsHandshake>,
    /// v3 wildcard SNI：`authed` 仅认证成功时使用 SNI:443，`all` 未认证回落也使用。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wildcard_sni: Option<ShadowTlsWildcardSni>,
    #[serde(default)]
    pub strict_mode: bool,
    pub detour: String,
}

/// NW3（Nowhere Protocol v3）Portal；复用 Nowhere 的 GPL-3.0-only 实现。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Nw3Inbound {
    /// 32 个小写十六进制字符的共享密钥。
    pub key: String,
    /// Morph 线格式伪装；默认开启，必须与客户端配置一致。
    #[serde(default = "default_true")]
    pub morph: bool,
    /// Morph 掩码级别（`core` 或 `full`）；省略时使用 Nowhere 3.6 默认值（`core`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade: Option<Nw3MorphGrade>,
    /// Morph 流密码（`aes` 或 `chacha`）；省略时使用 Nowhere 3.6 默认值（`aes`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<Nw3MorphCipher>,
    /// 出口选择：默认直连目标；`egress` 交给同 Portal 注册的 Egress 服务；
    /// 其余取值为 `[USER:PASS@]HOST:PORT` 形式的 SOCKS5 上游。
    #[serde(default)]
    pub out: Nw3Out,
    /// 直连目标的源地址绑定：`auto` 或具体 IP；与 `dial4`/`dial6` 互斥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial: Option<String>,
    /// 仅 IPv4 源地址；与 `dial`/`dial6` 互斥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial4: Option<String>,
    /// 仅 IPv6 源地址；与 `dial`/`dial4` 互斥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial6: Option<String>,
    /// 源到目标限速（Mbps）；0 或省略表示不限制。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<u32>,
    /// 目标到源限速（Mbps）；0 或省略表示不限制。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etar: Option<u32>,
}

impl fmt::Debug for Nw3Inbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 共享密钥不进入调试输出。
        formatter
            .debug_struct("Nw3")
            .field("morph", &self.morph)
            .field("grade", &self.grade)
            .field("cipher", &self.cipher)
            .field("out", &self.out)
            .finish()
    }
}

const KNOWN_INBOUND_TYPES: &[&str] = &[
    "socks5",
    "http",
    "mixed",
    "dokodemo-door",
    "wireguard",
    "naive",
    "trusttunnel",
    "sudoku",
    "anytls",
    "trojan",
    "shadowsocks",
    "vless",
    "vmess",
    "snell",
    "hysteria2",
    "tuic",
    "shadowtls",
    "nw3",
];

/// 递归拒绝任意层级 JSON Object 中重复键的 `serde_json::Value` 包装器。
struct UniqueJsonValue(serde_json::Value);

impl<'de> Deserialize<'de> for UniqueJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct UniqueValueVisitor;

        impl<'de> serde::de::Visitor<'de> for UniqueValueVisitor {
            type Value = UniqueJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("any valid JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Bool(value)))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Number(value.into())))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Number(value.into())))
            }

            fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(|number| UniqueJsonValue(serde_json::Value::Number(number)))
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::String(value.to_owned())))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::String(value)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueJsonValue(serde_json::Value::Null))
            }

            fn visit_seq<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(item) = access.next_element::<UniqueJsonValue>()? {
                    items.push(item.0);
                }
                Ok(UniqueJsonValue(serde_json::Value::Array(items)))
            }

            fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut map = serde_json::Map::new();
                while let Some((key, value)) = access.next_entry::<String, UniqueJsonValue>()? {
                    if map.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                    }
                    map.insert(key, value.0);
                }
                Ok(UniqueJsonValue(serde_json::Value::Object(map)))
            }
        }

        deserializer.deserialize_any(UniqueValueVisitor)
    }
}

/// 读取无重复键的 JSON Object（递归检查所有嵌套对象），确保信封拆包与派生
/// `Deserialize` 具有一致的重复键失败关闭语义。
pub(super) fn deserialize_unique_object<'de, D>(
    deserializer: D,
) -> Result<serde_json::Map<String, serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct UniqueMapVisitor;

    impl<'de> serde::de::Visitor<'de> for UniqueMapVisitor {
        type Value = serde_json::Map<String, serde_json::Value>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("JSON object")
        }

        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut map = serde_json::Map::new();
            while let Some((key, value)) = access.next_entry::<String, UniqueJsonValue>()? {
                if map.contains_key(&key) {
                    return Err(serde::de::Error::custom(format!("duplicate field `{key}`")));
                }
                map.insert(key, value.0);
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(UniqueMapVisitor)
}

pub(super) fn take_required<T, E>(
    map: &mut serde_json::Map<String, serde_json::Value>,
    field: &'static str,
) -> Result<T, E>
where
    T: serde::de::DeserializeOwned,
    E: serde::de::Error,
{
    let value = map.remove(field).ok_or_else(|| E::missing_field(field))?;
    serde_json::from_value(value).map_err(E::custom)
}

pub(super) fn take_optional_non_null<T, E>(
    map: &mut serde_json::Map<String, serde_json::Value>,
    field: &'static str,
) -> Result<Option<T>, E>
where
    T: serde::de::DeserializeOwned,
    E: serde::de::Error,
{
    match map.remove(field) {
        None => Ok(None),
        Some(value) => serde_json::from_value(value).map(Some).map_err(E::custom),
    }
}

pub(super) fn parse_spec<T, E>(map: serde_json::Map<String, serde_json::Value>) -> Result<T, E>
where
    T: serde::de::DeserializeOwned,
    E: serde::de::Error,
{
    serde_json::from_value(serde_json::Value::Object(map)).map_err(E::custom)
}

impl<'de> Deserialize<'de> for Inbound {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut map = deserialize_unique_object(deserializer)?;
        let kind: String = take_required(&mut map, "type")?;
        let tag: String = take_required(&mut map, "tag")?;
        let listen: SocketAddr = take_required(&mut map, "listen")?;
        let transport: Option<InboundTransport> = take_optional_non_null(&mut map, "transport")?;
        let security: Option<InboundSecurity> = take_optional_non_null(&mut map, "security")?;
        let proxy_protocol: Option<ProxyProtocol> =
            take_optional_non_null(&mut map, "proxy_protocol")?;

        let spec = match kind.as_str() {
            "socks5" => InboundSpec::Socks5(parse_spec(map)?),
            "http" => InboundSpec::Http(parse_spec(map)?),
            "mixed" => InboundSpec::Mixed(parse_spec(map)?),
            "dokodemo-door" => InboundSpec::DokodemoDoor(parse_spec(map)?),
            "wireguard" => InboundSpec::Wireguard(parse_spec(map)?),
            "naive" => InboundSpec::Naive(parse_spec(map)?),
            "trusttunnel" => InboundSpec::TrustTunnel(parse_spec(map)?),
            "sudoku" => InboundSpec::Sudoku(parse_spec(map)?),
            "anytls" => InboundSpec::AnyTls(parse_spec(map)?),
            "trojan" => InboundSpec::Trojan(parse_spec(map)?),
            "shadowsocks" => InboundSpec::Shadowsocks(parse_spec(map)?),
            "vless" => InboundSpec::Vless(parse_spec(map)?),
            "vmess" => InboundSpec::Vmess(parse_spec(map)?),
            "snell" => InboundSpec::Snell(parse_spec(map)?),
            "hysteria2" => InboundSpec::Hysteria2(parse_spec(map)?),
            "tuic" => InboundSpec::Tuic(parse_spec(map)?),
            "shadowtls" => InboundSpec::ShadowTls(parse_spec(map)?),
            "nw3" => InboundSpec::Nw3(parse_spec(map)?),
            other => {
                return Err(serde::de::Error::unknown_variant(
                    other,
                    KNOWN_INBOUND_TYPES,
                ));
            }
        };

        Ok(Self {
            tag,
            listen,
            transport,
            security,
            proxy_protocol,
            spec,
        })
    }
}

impl Serialize for Inbound {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::Error as _;

        let body = match &self.spec {
            InboundSpec::Socks5(value) => serde_json::to_value(value),
            InboundSpec::Http(value) => serde_json::to_value(value),
            InboundSpec::Mixed(value) => serde_json::to_value(value),
            InboundSpec::DokodemoDoor(value) => serde_json::to_value(value),
            InboundSpec::Wireguard(value) => serde_json::to_value(value),
            InboundSpec::Naive(value) => serde_json::to_value(value),
            InboundSpec::TrustTunnel(value) => serde_json::to_value(value),
            InboundSpec::Sudoku(value) => serde_json::to_value(value),
            InboundSpec::AnyTls(value) => serde_json::to_value(value),
            InboundSpec::Trojan(value) => serde_json::to_value(value),
            InboundSpec::Shadowsocks(value) => serde_json::to_value(value),
            InboundSpec::Vless(value) => serde_json::to_value(value),
            InboundSpec::Vmess(value) => serde_json::to_value(value),
            InboundSpec::Snell(value) => serde_json::to_value(value),
            InboundSpec::Hysteria2(value) => serde_json::to_value(value),
            InboundSpec::Tuic(value) => serde_json::to_value(value),
            InboundSpec::ShadowTls(value) => serde_json::to_value(value),
            InboundSpec::Nw3(value) => serde_json::to_value(value),
        }
        .map_err(S::Error::custom)?;

        let mut map = serde_json::Map::new();
        map.insert(
            "type".to_owned(),
            serde_json::Value::String(self.kind_name().to_owned()),
        );
        map.insert(
            "tag".to_owned(),
            serde_json::Value::String(self.tag.clone()),
        );
        map.insert(
            "listen".to_owned(),
            serde_json::to_value(self.listen).map_err(S::Error::custom)?,
        );
        if let serde_json::Value::Object(entries) = body {
            for (key, value) in entries {
                map.insert(key, value);
            }
        }
        if let Some(transport) = &self.transport {
            map.insert(
                "transport".to_owned(),
                serde_json::to_value(transport).map_err(S::Error::custom)?,
            );
        }
        if let Some(security) = &self.security {
            map.insert(
                "security".to_owned(),
                serde_json::to_value(security).map_err(S::Error::custom)?,
            );
        }
        if let Some(proxy_protocol) = &self.proxy_protocol {
            map.insert(
                "proxy_protocol".to_owned(),
                serde_json::to_value(proxy_protocol).map_err(S::Error::custom)?,
            );
        }
        map.serialize(serializer)
    }
}

fn default_dokodemo_network() -> String {
    "tcp".to_owned()
}

fn default_shadowtls_version() -> u8 {
    3
}

/// ShadowTLS 伪装握手服务器；该连接只承载真实 TLS 握手，不参与内层代理。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsHandshake {
    pub server: String,
    pub server_port: u16,
}

/// ShadowTLS v3 wildcard SNI 模式。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum ShadowTlsWildcardSni {
    #[serde(rename = "authed")]
    Authed,
    #[serde(rename = "all")]
    All,
}

impl ShadowTlsHandshake {
    /// 域名在解析前做 ASCII 校验；IP 字面量直接作为目标。
    pub fn target(&self) -> Result<dubhe_core::session::Target> {
        use dubhe_core::session::{Host, Target};
        ensure!(
            !self.server.is_empty() && self.server.len() <= 255,
            "ShadowTLS handshake.server 长度无效"
        );
        let host = match self.server.parse::<std::net::IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(self.server.clone()),
        };
        let target = Target {
            host,
            port: self.server_port,
        };
        dubhe_core::address::encode(&target)
            .map_err(|_| anyhow::anyhow!("ShadowTLS handshake.server 无效"))?;
        ensure!(target.port != 0, "ShadowTLS handshake.server_port 不得为 0");
        Ok(target)
    }
}

impl fmt::Debug for ShadowTlsHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowTlsHandshake")
            .field("server", &self.server)
            .field("server_port", &self.server_port)
            .finish()
    }
}

impl Inbound {
    pub fn kind_name(&self) -> &'static str {
        match &self.spec {
            InboundSpec::Socks5(_) => "socks5",
            InboundSpec::Http(_) => "http",
            InboundSpec::Mixed(_) => "mixed",
            InboundSpec::DokodemoDoor(_) => "dokodemo-door",
            InboundSpec::Wireguard(_) => "wireguard",
            InboundSpec::Naive(_) => "naive",
            InboundSpec::TrustTunnel(_) => "trusttunnel",
            InboundSpec::Sudoku(_) => "sudoku",
            InboundSpec::AnyTls(_) => "anytls",
            InboundSpec::Trojan(_) => "trojan",
            InboundSpec::Shadowsocks(_) => "shadowsocks",
            InboundSpec::Vless(_) => "vless",
            InboundSpec::Vmess(_) => "vmess",
            InboundSpec::Snell(_) => "snell",
            InboundSpec::Hysteria2(_) => "hysteria2",
            InboundSpec::Tuic(_) => "tuic",
            InboundSpec::ShadowTls(_) => "shadowtls",
            InboundSpec::Nw3(_) => "nw3",
        }
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// 该入口实际会占用的网络类型 `(tcp, udp)`。
    pub fn networks(&self) -> (bool, bool) {
        match &self.spec {
            InboundSpec::DokodemoDoor(dokodemo) => {
                crate::dokodemo_networks(&dokodemo.network).unwrap_or((true, true))
            }
            InboundSpec::Shadowsocks(_) | InboundSpec::Nw3(_) => (true, true),
            InboundSpec::Naive(naive) => (true, naive.h3),
            InboundSpec::TrustTunnel(tt) => (true, tt.h3),
            InboundSpec::Sudoku(_) => (true, false),
            InboundSpec::Hysteria2(_) | InboundSpec::Tuic(_) | InboundSpec::Wireguard(_) => {
                (false, true)
            }
            _ => match &self.transport {
                Some(InboundTransport::Kcp(_) | InboundTransport::Quic(_)) => (false, true),
                Some(InboundTransport::Xhttp(xhttp)) if xhttp.h3 => (false, true),
                _ => (true, false),
            },
        }
    }

    /// 该入口配置的 REALITY 安全层；未配置时为 `None`。
    pub fn reality(&self) -> Option<&Reality> {
        match self.security.as_ref() {
            Some(InboundSecurity::Reality(reality)) => Some(reality),
            _ => None,
        }
    }

    /// VLESS Encryption 服务端配置字符串；未配置时为 `None`。
    pub fn decryption(&self) -> Option<&str> {
        match &self.spec {
            InboundSpec::Vless(vless) => vless.decryption.as_deref(),
            _ => None,
        }
    }

    /// 该入口配置的 TLS 证书与私钥路径；未配置 TLS 或使用 REALITY 时为 `None`。
    pub fn tls_paths(&self) -> Option<(&Path, &Path)> {
        match self.security.as_ref() {
            Some(InboundSecurity::Tls(tls)) => {
                Some((tls.certificate.as_path(), tls.private_key.as_path()))
            }
            _ => None,
        }
    }

    /// 该入口配置的完整 TLS 服务端参数。
    pub fn tls_server(&self) -> Option<&TlsServer> {
        match self.security.as_ref() {
            Some(InboundSecurity::Tls(tls)) => Some(tls),
            _ => None,
        }
    }

    /// 该入口配置的 HTTPUpgrade 传输参数。
    pub fn httpupgrade(&self) -> Option<&HttpUpgrade> {
        match &self.transport {
            Some(InboundTransport::HttpUpgrade(httpupgrade)) => Some(httpupgrade),
            _ => None,
        }
    }

    /// 是否启用了标准 TLS 安全层。
    pub fn has_tls(&self) -> bool {
        matches!(self.security, Some(InboundSecurity::Tls(_)))
    }
}

impl fmt::Debug for Inbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("Inbound");
        debug
            .field("type", &self.kind_name())
            .field("tag", &self.tag)
            .field("listen", &self.listen);
        match &self.spec {
            InboundSpec::Socks5(v) => {
                debug
                    .field("users", &v.users)
                    .field("allow_insecure", &v.allow_insecure);
            }
            InboundSpec::Http(v) => {
                debug
                    .field("users", &v.users)
                    .field("allow_insecure", &v.allow_insecure);
            }
            InboundSpec::Mixed(v) => {
                debug
                    .field("users", &v.users)
                    .field("allow_insecure", &v.allow_insecure);
            }
            InboundSpec::DokodemoDoor(v) => {
                debug
                    .field("address", &v.address)
                    .field("port", &v.port)
                    .field("network", &v.network)
                    .field("sniffing", &v.sniffing);
            }
            InboundSpec::Wireguard(v) => {
                debug.field("peers", &v.peers);
            }
            InboundSpec::Naive(v) => {
                debug.field("users", &v.users);
            }
            InboundSpec::TrustTunnel(v) => {
                debug
                    .field("users", &v.users)
                    .field("h3", &v.h3)
                    .field("udp_idle_timeout_secs", &v.udp_idle_timeout_secs);
            }
            InboundSpec::Sudoku(v) => {
                debug.field("sudoku", v);
            }
            InboundSpec::AnyTls(v) => {
                debug.field("users", &v.users);
            }
            InboundSpec::Trojan(v) => {
                debug
                    .field("users", &v.users)
                    .field("allow_insecure_transport", &v.allow_insecure_transport);
            }
            InboundSpec::Shadowsocks(v) => {
                debug
                    .field("method", &v.method)
                    .field("password", &v.password)
                    .field("users", &v.users);
            }
            InboundSpec::Vless(v) => {
                debug
                    .field("users", &v.users)
                    .field("xudp", &v.xudp)
                    .field("allow_insecure_transport", &v.allow_insecure_transport);
            }
            InboundSpec::Vmess(v) => {
                debug
                    .field("users", &v.users)
                    .field("xudp", &v.xudp)
                    .field("packetaddr", &v.packetaddr)
                    .field("allow_insecure_body", &v.allow_insecure_body)
                    .field("allow_authenticated_length", &v.allow_authenticated_length);
            }
            InboundSpec::Snell(v) => {
                debug.field("users", &v.users).field("version", &v.version);
            }
            InboundSpec::Hysteria2(v) => {
                debug
                    .field("users", &v.users)
                    .field("obfs", &v.obfs.is_some())
                    .field("udp", &v.udp);
            }
            InboundSpec::Tuic(v) => {
                debug.field("users", &v.users).field("alpn", &v.alpn);
            }
            InboundSpec::ShadowTls(v) => {
                debug
                    .field("version", &v.version)
                    .field("users", &v.users)
                    .field("handshake", &v.handshake)
                    .field("strict_mode", &v.strict_mode)
                    .field("detour", &v.detour);
            }
            InboundSpec::Nw3(v) => {
                debug.field("morph", &v.morph).field("out", &v.out);
            }
        }
        if let Some(transport) = &self.transport {
            debug.field("transport", transport);
        }
        if let Some(security) = &self.security {
            debug.field("security", security);
        }
        if let Some(proxy_protocol) = &self.proxy_protocol {
            debug.field("proxy_protocol", proxy_protocol);
        }
        debug.field("tls_paths", &"[REDACTED]").finish()
    }
}
