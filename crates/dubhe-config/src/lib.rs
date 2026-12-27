use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, ensure};
use base64::Engine;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use dubhe_core::session::Network;

mod anytls;
pub mod anytls_padding;
mod dokodemo;
mod fallback;
mod grpc;
mod httpupgrade;
mod inbound;
mod kcp;
mod naive;
mod outbound;
mod reality;
mod service;
mod shadowsocks;
pub mod snell_obfs;
mod sudoku;
mod v2ray_http;
mod v2ray_quic;
mod validate;
pub mod vless_encryption;
mod vmess;
mod websocket;
#[cfg(test)]
mod websocket_tests;
mod xhttp;
pub use anytls::AnyTlsClientOptions;
pub use dokodemo::networks as dokodemo_networks;
pub use dokodemo::{DokodemoDoor, SniffKind, Sniffing};
pub use fallback::{Dest, Endpoint, Fallback};
pub use grpc::Grpc;
pub use httpupgrade::HttpUpgrade;
pub use inbound::*;
pub use kcp::{Kcp, KcpHeader, KcpSecurity};
pub use naive::{NaiveClientOptions, NaiveHttpVersion};
pub use outbound::*;
pub use reality::PreparedReality;
pub use reality::{Reality, RealityTarget};
pub use service::*;
pub use shadowsocks::{Secret, ShadowsocksMethod};
#[cfg(feature = "shadowsocks")]
pub use shadowsocks::{ShadowsocksKeys, prepare as prepare_shadowsocks};
pub use sudoku::SudokuHttpMask;
pub use v2ray_http::V2rayHttp;
pub use v2ray_quic::V2rayQuic;
pub use vmess::VmessUser;
pub use websocket::{EarlyData, WebSocket};
pub use xhttp::{Mode, Padding as XhttpPadding, Range as XhttpRange, Xhttp};

/// 当前用户态 WireGuard 接口（smoltcp）允许的最大地址数，由 `dubhe-wg` 编译期断言一致性。
pub const MAX_WIREGUARD_IFACE_ADDRS: usize = 2;

/// 入站/出站共用的布尔默认值。
pub(crate) fn default_true() -> bool {
    true
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub inbounds: Vec<Inbound>,
    pub outbounds: Vec<Outbound>,
    pub route: RouteConfig,
    #[serde(default)]
    pub limits: Limits,
    /// 可选 DNS 配置；省略时沿用系统解析器。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsConfig>,
    /// 后台服务列表（如 `nw3_egress`、`reverse_bridge`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<Service>,
    /// 外部地理数据集；省略时不支持 `geosite:` / `geoip:` / `mmdb:` 规则。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<GeoConfig>,
    /// 管理/统计 API；只允许回环监听，必须提供 Bearer token。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<ApiConfig>,
    /// 流式入站的首包嗅探策略；dokodemo-door 使用自己的 `sniffing` 字段。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniffing: Option<SniffingPolicy>,
    /// 部署标识：面板每次提交生成新的 32 位小写十六进制 ID。
    ///
    /// 内核只是把它当**公开关联标记**回显在 `GET /status` 里，用于确认「跑的
    /// 是不是我提交的那一版」。它不是配置哈希、不是认证凭据，也不参与选路；
    /// 手写配置可以省略。复用同一个非空 ID 却改业务内容会被拒绝，避免一个
    /// 标签指向两份不同配置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
}

impl Config {
    /// 遍历配置中的 `nw3_egress` 服务。
    pub fn nw3_egress_services(&self) -> impl Iterator<Item = (&str, &Nw3EgressService)> {
        self.services
            .iter()
            .filter_map(|service| match &service.spec {
                ServiceSpec::Nw3Egress(egress) => Some((service.tag.as_str(), egress)),
                ServiceSpec::ReverseBridge(_) => None,
            })
    }

    /// 遍历配置中的 `reverse_bridge` 服务。
    pub fn reverse_bridge_services(&self) -> impl Iterator<Item = (&str, &ReverseBridgeService)> {
        self.services
            .iter()
            .filter_map(|service| match &service.spec {
                ServiceSpec::ReverseBridge(bridge) => Some((service.tag.as_str(), bridge)),
                ServiceSpec::Nw3Egress(_) => None,
            })
    }
}

fn default_sniff_timeout() -> u64 {
    300
}

/// 全站首包嗅探策略。
///
/// 语义对齐 Xray/sing-box：嗅探出的域名默认只参与路由选择；只有协议出现在
/// `dest_override` 且未设置 `route_only` 时，才用域名替换拨号目标。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SniffingPolicy {
    #[serde(default)]
    pub enabled: bool,
    /// 生效的入口 tag；空表示所有支持流式嗅探的入口。
    #[serde(default)]
    pub inbounds: Vec<String>,
    /// 允许改写拨号目标的协议；空表示只影响路由。
    #[serde(default)]
    pub dest_override: Vec<SniffKind>,
    /// 即使列出 `dest_override` 也只影响路由。
    #[serde(default)]
    pub route_only: bool,
    /// 首包读取期限（毫秒），默认 300。
    #[serde(default = "default_sniff_timeout")]
    pub timeout_ms: u64,
}

/// 管理/统计 API 配置。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// 只允许回环地址，避免明文 Bearer token 暴露到网络。
    pub listen: SocketAddr,
    /// 至少 16 字节的可见 ASCII token；与 `token_file` 二选一。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    /// 从文件读取 token；文件在启动和 `check` 时读取，权限必须为 0600。
    /// 与 `token` 二选一，且修改文件内容后需要重启服务。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
}

impl std::fmt::Debug for ApiConfig {
    /// token 是写权限凭据，诊断输出里只保留是否配置。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiConfig")
            .field("listen", &self.listen)
            .field(
                "token",
                &if self.token.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("token_file", &self.token_file)
            .finish()
    }
}

impl ApiConfig {
    /// 解析并校验最终 token。`token_file` 只在启动/检查时读取一次。
    pub fn load_token(&self) -> Result<String> {
        let token = match &self.token_file {
            Some(path) => {
                ensure!(
                    self.token.is_empty(),
                    "api.token 与 api.token_file 只能配置一个"
                );
                use std::io::Read;
                let mut file =
                    std::fs::File::open(path).map_err(|_| anyhow!("api.token_file 不可读取"))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = file
                        .metadata()
                        .map_err(|_| anyhow!("api.token_file 不可读取"))?
                        .permissions()
                        .mode();
                    ensure!(
                        mode & 0o077 == 0,
                        "api.token_file 权限必须为 0600（不得允许组或其他用户读取）"
                    );
                }
                let mut input = String::new();
                file.read_to_string(&mut input)
                    .map_err(|_| anyhow!("api.token_file 不可读取"))?;
                input.trim_end_matches(['\r', '\n']).to_owned()
            }
            None => self.token.clone(),
        };
        validate_api_token(&token)?;
        Ok(token)
    }
}

fn validate_api_token(token: &str) -> Result<()> {
    ensure!(
        (16..=512).contains(&token.len()),
        "api.token 长度必须在 16-512 字节"
    );
    ensure!(
        token.bytes().all(|byte| byte.is_ascii_graphic()),
        "api.token 必须是可见 ASCII"
    );
    Ok(())
}

/// 可选 DNS 配置。
///
/// 显式配置时不再读取系统 DNS；`hosts` 先于服务器查询，精确匹配域名
/// （忽略 ASCII 大小写与尾点）。
///
/// `servers` 支持三种写法，并禁止在同一列表中混用明文与加密服务器：
/// - `IP` 或 `IP:PORT`：明文 UDP，端口缺省 53；
/// - `tls://IP:PORT`：DNS over TLS，端口缺省 853；
/// - `https://IP:PORT/PATH`：DNS over HTTPS，端口缺省 443、路径缺省
///   `/dns-query`。加密服务器的主机必须是 IP 字面量，避免引导解析递归。
///
/// 加密服务器必须显式提供 `ca_file`，与上游代理一致，不读取系统根证书；
/// `server_name` 用于证书校验与 SNI，省略时按服务器 IP 地址校验。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// DNS 服务器：明文 UDP 或加密的 DoT/DoH。
    #[serde(default)]
    pub servers: Vec<String>,
    /// 静态 hosts：域名 → IP 列表。
    #[serde(default)]
    pub hosts: BTreeMap<String, Vec<String>>,
    /// DoT/DoH 的 PEM CA 文件；存在加密服务器时必填。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// DoT/DoH 的证书校验名与 SNI；省略时使用服务器 IP。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// 按域名选择服务器；首条命中后只使用该条目的服务器列表。
    #[serde(default)]
    pub rules: Vec<DnsRule>,
    /// 启用乐观缓存（stale-while-revalidate）：记录 TTL 到期后在宽限窗口内
    /// 先行返回旧地址，并在后台去重触发一次异步刷新，消除热域名 DNS 尾延迟。
    #[serde(default, skip_serializing_if = "is_false")]
    pub optimistic: bool,
    /// 乐观缓存过期后的最大宽限秒数（仅 `optimistic: true` 时有效，缺省 3600 秒，范围 1..=86400）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optimistic_timeout_secs: Option<u64>,
}

/// DNS 分流规则：字段间 AND、同字段多值 OR，与路由规则一致。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRule {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    pub servers: Vec<String>,
    /// 并发查询该规则的多个服务器，首个成功结果生效；缺省顺序回退。
    #[serde(default)]
    pub race: bool,
}

/// 解析后的 DNS 服务器端点。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsServer {
    Udp(SocketAddr),
    Tls(SocketAddr),
    Https(SocketAddr, String),
}

impl DnsConfig {
    /// 解析服务器列表；重复地址去重，保持配置顺序。
    ///
    /// 同一列表内明文与加密服务器不能混用：加密查询走独立的 DoT/DoH
    /// 实现，明文查询走既有 hickory UDP 解析器，混用会产生两种超时与
    /// 重试语义。
    pub fn server_endpoints(&self) -> Result<Vec<DnsServer>> {
        parse_dns_servers(&self.servers, "dns.servers")
    }
}

/// 解析一个 DNS 服务器列表；同一列表内不能混用明文与加密服务器。
pub fn parse_dns_servers(servers: &[String], label: &str) -> Result<Vec<DnsServer>> {
    let mut endpoints: Vec<DnsServer> = Vec::new();
    for server in servers {
        let endpoint = if let Some(rest) = server.strip_prefix("tls://") {
            DnsServer::Tls(parse_dns_address(rest, 853, server, label)?)
        } else if let Some(rest) = server.strip_prefix("https://") {
            let (authority, path) = match rest.split_once('/') {
                Some((authority, path)) => (authority, format!("/{path}")),
                None => (rest, "/dns-query".to_owned()),
            };
            ensure!(
                path.len() <= 256 && path.is_ascii() && !path.contains(['?', '#']),
                "{label} 的 HTTPS 路径无效"
            );
            ensure!(
                path.bytes().all(|byte| byte.is_ascii_graphic()),
                "{label} 的 HTTPS 路径必须是可见 ASCII"
            );
            DnsServer::Https(parse_dns_address(authority, 443, server, label)?, path)
        } else {
            DnsServer::Udp(parse_dns_address(server, 53, server, label)?)
        };
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
        }
    }
    let encrypted = endpoints
        .iter()
        .filter(|endpoint| !matches!(endpoint, DnsServer::Udp(_)))
        .count();
    ensure!(
        encrypted == 0 || encrypted == endpoints.len(),
        "{label} 不能混用明文与 tls://、https:// 服务器"
    );
    Ok(endpoints)
}

/// 解析 `HOST[:PORT]`；主机只接受 IP 字面量，端口缺省为 `default_port`。
fn parse_dns_address(
    raw: &str,
    default_port: u16,
    server: &str,
    label: &str,
) -> Result<SocketAddr> {
    let address = match raw.parse::<SocketAddr>() {
        Ok(address) => address,
        Err(_) => {
            let ip =
                if let Some(inner) = raw.strip_prefix('[').and_then(|raw| raw.strip_suffix(']')) {
                    inner
                        .parse::<std::net::Ipv6Addr>()
                        .map(std::net::IpAddr::V6)
                } else {
                    raw.parse::<std::net::IpAddr>()
                };
            let ip = ip.map_err(|_| {
                anyhow!("{label} 项 {server:?} 必须是 IP 或 IP:PORT（加密服务器只接受 IP 字面量）")
            })?;
            SocketAddr::new(ip, default_port)
        }
    };
    ensure!(address.port() != 0, "{label} 端口不得为 0");
    Ok(address)
}

/// NW3 Portal 的出口选择。
///
/// `Direct` 由 Portal 自行解析并连接目标；`Egress` 把目标连接交给通过共享密钥
/// 注册到同一 Portal 的 Egress 服务；`Socks` 是 `[USER:PASS@]HOST:PORT` 形式的
/// NW3 Morph 掩码级别（Nowhere 3.5+；3.6 起默认 `core`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Nw3MorphGrade {
    Core,
    Full,
}

impl Nw3MorphGrade {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Full => "full",
        }
    }
}

/// NW3 Morph 掩码流密码（Nowhere 3.4+；3.6 起默认 `aes`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Nw3MorphCipher {
    Aes,
    #[serde(rename = "chacha")]
    ChaCha,
}

impl Nw3MorphCipher {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes => "aes",
            Self::ChaCha => "chacha",
        }
    }
}

/// SOCKS5 上游。三者都不经过本内核的 route/outbounds。
#[derive(Clone, Default, PartialEq, Eq)]
pub enum Nw3Out {
    #[default]
    Direct,
    Egress,
    /// 原始 SOCKS5 端点；可能包含认证信息，因此 Debug/Serialize 之外的输出必须脱敏。
    Socks(String),
}

impl Nw3Out {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Direct => "direct",
            Self::Egress => "egress",
            Self::Socks(raw) => raw,
        }
    }

    /// 脱敏描述：SOCKS 上游只显示类别，不输出用户名或密码。
    fn describe(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Egress => "egress",
            Self::Socks(_) => "socks",
        }
    }
}

impl fmt::Debug for Nw3Out {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.describe())
    }
}

impl<'de> Deserialize<'de> for Nw3Out {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "direct" => Ok(Self::Direct),
            "egress" => Ok(Self::Egress),
            _ => {
                validate_socks_out(&raw).map_err(serde::de::Error::custom)?;
                Ok(Self::Socks(raw))
            }
        }
    }
}

impl Serialize for Nw3Out {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

/// 校验 Nowhere Portal 的 `out` SOCKS5 端点写法：`[USER:PASS@]HOST:PORT`。
///
/// 这里只做本地早期校验；端点的最终语义由 Nowhere 的 `SocksConfig` 在
/// `Server::check` 构造 Portal 时再次确认。
fn validate_socks_out(raw: &str) -> std::result::Result<(), String> {
    if raw.is_empty() {
        return Err("out 不得为空".into());
    }
    if !raw.is_ascii() {
        return Err("out 必须是 ASCII".into());
    }
    if raw
        .chars()
        .any(|ch| ch.is_whitespace() || matches!(ch, '?' | '#'))
    {
        return Err("out 不得包含空白、? 或 #".into());
    }
    let bytes = raw.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err("out 中的 % 必须构成合法的 %XX 转义".into());
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    let (credentials, endpoint) = match raw.split_once('@') {
        Some((credentials, endpoint)) => {
            if endpoint.contains('@') {
                return Err("out 至多包含一个 @".into());
            }
            (Some(credentials), endpoint)
        }
        None => (None, raw),
    };
    if let Some(credentials) = credentials {
        let Some((user, password)) = credentials.split_once(':') else {
            return Err("SOCKS5 认证必须写成 USER:PASS".into());
        };
        if user.is_empty() || password.is_empty() || password.contains(':') {
            return Err("SOCKS5 认证必须是非空且不含额外冒号的 USER:PASS".into());
        }
    }
    validate_socks_endpoint(endpoint)
}

fn validate_socks_endpoint(endpoint: &str) -> std::result::Result<(), String> {
    let (host, raw_port) = if let Some(rest) = endpoint.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err("IPv6 端点缺少 ]".into());
        };
        if rest[..end].parse::<std::net::Ipv6Addr>().is_err() {
            return Err("[] 内必须是 IPv6 地址".into());
        }
        let port = rest[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| "IPv6 端点缺少端口".to_string())?;
        (&rest[..end], port)
    } else {
        let (host, port) = endpoint
            .rsplit_once(':')
            .ok_or_else(|| "SOCKS5 端点必须是 HOST:PORT".to_string())?;
        (host, port)
    };
    if host.is_empty() {
        return Err("SOCKS5 端点主机不得为空".into());
    }
    let port: u16 = raw_port
        .parse()
        .map_err(|_| "SOCKS5 端点端口必须是 1-65535".to_string())?;
    if port == 0 {
        return Err("SOCKS5 端点端口不得为 0".into());
    }
    Ok(())
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub name: String,
    pub password: String,
}

impl fmt::Debug for User {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 上层配置的派生 Debug 也必须沿用此处的密码脱敏。
        formatter
            .debug_struct("User")
            .field("name", &self.name)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Snell 用户：userkey 只用于本地身份匹配，任何输出均脱敏。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnellUser {
    #[serde(default)]
    pub name: String,
    pub userkey: Secret,
}

impl fmt::Debug for SnellUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SnellUser")
            .field("name", &self.name)
            .field("userkey", &"[REDACTED]")
            .finish()
    }
}

/// TUIC v5 用户：UUID 与密码共同派生 TLS exporter token。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuicUser {
    pub name: String,
    pub uuid: String,
    pub password: Secret,
}

impl fmt::Debug for TuicUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TuicUser")
            .field("name", &self.name)
            .field("uuid", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// Hysteria2 混淆配置；当前只支持 salamander。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Obfs {
    #[serde(rename = "type")]
    pub kind: Hysteria2ObfsType,
    pub password: Secret,
    /// gecko 的最小线上分片长度；其他类型禁止配置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_packet_size: Option<u64>,
    /// gecko 的最大线上分片长度；其他类型禁止配置。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_packet_size: Option<u64>,
}

impl fmt::Debug for Hysteria2Obfs {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2Obfs")
            .field("type", &self.kind)
            .field("password", &"[REDACTED]")
            .field("min_packet_size", &self.min_packet_size)
            .field("max_packet_size", &self.max_packet_size)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum Hysteria2ObfsType {
    #[serde(rename = "salamander")]
    Salamander,
    #[serde(rename = "gecko")]
    Gecko,
}

/// Hysteria2 未认证请求的伪装响应。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Masquerade {
    #[serde(rename = "type")]
    pub kind: Hysteria2MasqueradeType,
    /// `string` 类型的响应体。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// `string` 类型的 HTTP 状态码；缺省 200。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    /// `file` 类型的站点根目录。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    /// `proxy` 类型的反代上游 URL（`http://` 或 `https://`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// `proxy` 类型是否将上游请求的 `Host` 重写为目标站点主机名。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rewrite_host: bool,
    /// `proxy` 类型使用 `https://` 时显式跳过上游证书校验（默认 false，失败关闭）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub insecure: bool,
    /// `proxy` 类型使用 `https://` 时的 PEM 根证书路径。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub enum Hysteria2MasqueradeType {
    #[serde(rename = "string")]
    String,
    #[serde(rename = "file")]
    File,
    #[serde(rename = "proxy")]
    Proxy,
}

/// 解析后的 `masquerade.proxy` 上游地址。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MasqueradeProxyUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub base_path: String,
}

/// 严格解析 Hysteria2 `masquerade.proxy.url`（仅允许 `http://` 或 `https://`）。
pub fn parse_masquerade_proxy_url(raw: &str) -> anyhow::Result<MasqueradeProxyUrl> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'#' || b == b'?')
    {
        anyhow::bail!("masquerade.url 必须为不含空白/查询/片段的合法 http(s) URL");
    }
    let (tls, rest) = if let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("HTTPS://"))
    {
        (true, rest)
    } else if let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("HTTP://"))
    {
        (false, rest)
    } else {
        anyhow::bail!("masquerade.url 必须以 http:// 或 https:// 开头");
    };
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        anyhow::bail!("masquerade.url 主机部分无效（不允许 userinfo）");
    }
    let default_port = if tls { 443 } else { 80 };
    let (host, port, is_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            anyhow::bail!("masquerade.url IPv6 主机缺少右括号");
        };
        let ip_str = &after_open[..close];
        ip_str
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| anyhow::anyhow!("masquerade.url IPv6 主机无效"))?;
        let suffix = &after_open[close + 1..];
        let port = if suffix.is_empty() {
            default_port
        } else if let Some(port_str) = suffix.strip_prefix(':') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| anyhow::anyhow!("masquerade.url 端口无效"))?;
            anyhow::ensure!(port > 0, "masquerade.url 端口必须大于 0");
            port
        } else {
            anyhow::bail!("masquerade.url IPv6 主机后缀无效");
        };
        (ip_str.to_owned(), port, true)
    } else {
        let (host_part, port) = match authority.rsplit_once(':') {
            Some((h, port_str)) => {
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| anyhow::anyhow!("masquerade.url 端口无效"))?;
                anyhow::ensure!(port > 0, "masquerade.url 端口必须大于 0");
                (h, port)
            }
            None => (authority, default_port),
        };
        anyhow::ensure!(
            !host_part.is_empty()
                && host_part.is_ascii()
                && !host_part.contains(':')
                && !host_part.starts_with('.')
                && !host_part.ends_with('.'),
            "masquerade.url 主机名无效"
        );
        (host_part.to_owned(), port, false)
    };
    let host_header = if is_ipv6 {
        if port == default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(MasqueradeProxyUrl {
        tls,
        host,
        port,
        host_header,
        base_path: base_path.to_owned(),
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub enum VlessFlow {
    #[default]
    #[serde(rename = "")]
    None,
    #[serde(rename = "xtls-rprx-vision")]
    Vision,
}

impl<'de> Deserialize<'de> for VlessFlow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // 只接受字符串，不能让枚举的外部标签对象或 null 变成合法 flow。
        match String::deserialize(deserializer)?.as_str() {
            "" => Ok(Self::None),
            "xtls-rprx-vision" => Ok(Self::Vision),
            _ => Err(serde::de::Error::custom("不支持的 VLESS flow")),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VlessUser {
    pub name: String,
    pub uuid: String,
    #[serde(default)]
    pub flow: VlessFlow,
    /// Xray `users[].reverse: { tag }`：该用户的命令 4 连接成为反向隧道，
    /// 并归属到 `tag` 指向的 `reverse` 出站。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse: Option<ReverseTag>,
}

impl VlessUser {
    /// 该用户是否被允许建立反向隧道。
    pub fn reverse_tag(&self) -> Option<&str> {
        self.reverse.as_ref().map(|reverse| reverse.tag.as_str())
    }
}

/// Xray 的 `reverse: { tag: "..." }` 结构。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseTag {
    pub tag: String,
}

impl fmt::Debug for VlessUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessUser")
            .field("name", &self.name)
            .field("uuid", &"[REDACTED]")
            .field("flow", &self.flow)
            .field("reverse", &self.reverse_tag())
            .finish()
    }
}

/// 仅接受标准 8-4-4-4-12 UUID 文本；大小写等价，不接受其他字符串派生身份。
pub fn parse_uuid(value: &str) -> Option<[u8; 16]> {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let mut uuid = [0; 16];
    let mut offset = 0;
    for (index, byte) in uuid.iter_mut().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            if bytes[offset] != b'-' {
                return None;
            }
            offset += 1;
        }
        *byte = (dubhe_core::util::hex_digit(bytes[offset])? << 4)
            | dubhe_core::util::hex_digit(bytes[offset + 1])?;
        offset += 2;
    }
    Some(uuid)
}

/// WireGuard 出站的隧道参数。
///
/// `endpoint` 是 UDP 对端地址；隧道内目标由路由规则决定，不使用 AllowedIPs
/// 过滤。密钥必须是 32 字节 base64。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardOptions {
    /// 本地静态私钥（base64）。
    pub private_key: String,
    /// 对端静态公钥（base64）。
    pub peer_public_key: String,
    /// 可选预共享密钥（base64）；必须同样是 32 字节。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// 隧道本地地址，支持 IPv4/IPv6 CIDR；通常使用 `/32` 或 `/128`。
    pub address: Vec<String>,
    /// IP MTU；缺省 1420，范围 576-1500。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    /// 持久保活间隔（秒）；缺省不保活。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u16>,
}

impl fmt::Debug for WireguardOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireguardOptions")
            .field("peer_public_key", &"[REDACTED]")
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("address", &self.address)
            .field("mtu", &self.mtu)
            .field("keepalive_secs", &self.keepalive_secs)
            .finish()
    }
}

/// WireGuard 服务端 peer 配置。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardServerPeerOptions {
    /// 客户端静态公钥（base64，32 字节）。
    pub public_key: String,
    /// 可选预共享密钥（base64，32 字节）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// 该 peer 允许的隧道内源地址 CIDR；同时作为源地址 ACL。
    pub allowed_ips: Vec<String>,
    /// persistent keepalive 间隔（秒）；`0` 或缺省表示关闭。
    #[serde(
        default,
        alias = "keepalive_secs",
        skip_serializing_if = "Option::is_none"
    )]
    pub keepalive: Option<u16>,
}

impl fmt::Debug for WireguardServerPeerOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireguardServerPeerOptions")
            .field("public_key", &self.public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allowed_ips", &self.allowed_ips)
            .field("keepalive", &self.keepalive)
            .finish()
    }
}

/// TUIC 出站参数。
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuicClientOptions {
    /// UDP 承载：QUIC DATAGRAM（默认）或每条消息一条单向流。
    #[serde(default)]
    pub udp_relay_mode: TuicUdpRelayMode,
    /// 真实QUIC控制器：cubic（默认）、new_reno、bbr。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
    /// BBR 增益档位：`conservative`、`standard`（缺省）或 `aggressive`（仅 `congestion_control = "bbr"` 时生效）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bbr_profile: Option<String>,
    /// 默认关闭；只提前发送标准Connect元数据/Heartbeat，业务仍等待握手与认证写入。
    #[serde(default)]
    pub zero_rtt_handshake: bool,
}

/// Snell 正式出站参数；敏感字段使用统一脱敏类型。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnellClientOptions {
    pub psk: Secret,
    pub version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userkey: Option<Secret>,
    /// 仅 v6：default（缺省）、unshaped、unsafe-raw。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_uri: Option<String>,
    /// 仅TCP顺序复用；UDP仍独立建连，不是并发多路复用。
    #[serde(default)]
    pub reuse: bool,
}

impl SnellClientOptions {
    pub fn validate(&self) -> Result<()> {
        ensure!(matches!(self.version, 4..=6), "Snell version 仅支持4/5/6");
        if self.version == 6 {
            ensure!(
                (12..=255).contains(&self.psk.0.len()),
                "Snell v6 PSK长度必须在12到255字节之间"
            );
            ensure!(
                self.mode
                    .as_deref()
                    .is_none_or(|mode| matches!(mode, "default" | "unshaped" | "unsafe-raw")),
                "Snell v6 mode无效"
            );
        } else {
            ensure!(
                (1..=4096).contains(&self.psk.0.len()),
                "Snell PSK长度必须在1到4096字节之间"
            );
            ensure!(self.mode.is_none(), "Snell mode仅适用于v6");
        }
        ensure!(
            self.userkey
                .as_ref()
                .is_none_or(|key| (1..=255).contains(&key.0.len())),
            "Snell userkey长度必须在1到255字节之间"
        );
        snell_obfs::validate(
            self.version,
            self.obfs_mode.as_deref(),
            self.obfs_host.as_deref(),
            self.obfs_uri.as_deref(),
        )?;
        Ok(())
    }
}

/// TUIC UDP 承载方式。
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TuicUdpRelayMode {
    #[default]
    Native,
    Quic,
}

/// 解析 WireGuard 的 32 字节 base64 密钥。
///
/// 同时接受标准（带 `=`）与无填充形式；长度或内容不符时返回 `None`。
pub fn parse_wireguard_key(value: &str) -> Option<[u8; 32]> {
    let engine = base64::engine::general_purpose::STANDARD;
    let bytes = engine
        .decode(value)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(value))
        .ok()?;
    bytes.try_into().ok()
}

/// WireGuard 服务端入站的静态校验；运行期 `WireguardServer::new` 会再次校验。
#[allow(clippy::too_many_arguments)]
fn validate_wireguard_server(
    index: usize,
    private_key: &str,
    addresses: &[String],
    peers: &[WireguardServerPeerOptions],
    mtu: Option<u16>,
    max_peers: Option<usize>,
    max_tcp_connections: Option<usize>,
    max_udp_associations: Option<usize>,
    max_queued_datagrams: Option<usize>,
    max_handshake_inits_per_sec: Option<u32>,
    peer_idle_timeout_secs: Option<u64>,
) -> Result<()> {
    let key = parse_wireguard_key(private_key)
        .ok_or_else(|| anyhow!("inbounds[{index}].private_key 必须是 32 字节 base64"))?;
    ensure!(
        key.iter().any(|byte| *byte != 0),
        "inbounds[{index}].private_key 不得全为 0"
    );
    let max_iface_addrs = MAX_WIREGUARD_IFACE_ADDRS;
    ensure!(
        (1..=max_iface_addrs).contains(&addresses.len()),
        "inbounds[{index}].address 数量必须在 1-{max_iface_addrs} 之间（当前 smoltcp 接口容量）"
    );
    for (address_index, value) in addresses.iter().enumerate() {
        let network = value
            .parse::<IpNet>()
            .map_err(|_| anyhow!("inbounds[{index}].address[{address_index}] 不是有效 CIDR"))?;
        ensure!(
            !network.addr().is_unspecified() && !network.addr().is_multicast(),
            "inbounds[{index}].address[{address_index}] 必须是非未指定/组播地址"
        );
    }
    ensure!(
        (1..=256).contains(&peers.len()),
        "inbounds[{index}].peers 数量必须在 1-256 之间"
    );
    let mut public_keys = HashSet::with_capacity(peers.len());
    let mut networks: Vec<(usize, IpNet)> = Vec::new();
    for (peer_index, peer) in peers.iter().enumerate() {
        let public_key = parse_wireguard_key(&peer.public_key).ok_or_else(|| {
            anyhow!("inbounds[{index}].peers[{peer_index}].public_key 必须是 32 字节 base64")
        })?;
        ensure!(
            public_key.iter().any(|byte| *byte != 0),
            "inbounds[{index}].peers[{peer_index}].public_key 不得全为 0"
        );
        ensure!(
            public_keys.insert(public_key),
            "inbounds[{index}].peers[{peer_index}].public_key 重复"
        );
        if let Some(preshared_key) = &peer.preshared_key {
            ensure!(
                parse_wireguard_key(preshared_key).is_some(),
                "inbounds[{index}].peers[{peer_index}].preshared_key 必须是 32 字节 base64"
            );
        }
        ensure!(
            !peer.allowed_ips.is_empty(),
            "inbounds[{index}].peers[{peer_index}].allowed_ips 不得为空"
        );
        ensure!(
            peer.allowed_ips.len() <= 16,
            "inbounds[{index}].peers[{peer_index}].allowed_ips 最多 16 条"
        );
        for (network_index, value) in peer.allowed_ips.iter().enumerate() {
            let network = value.parse::<IpNet>().map_err(|_| {
                anyhow!(
                    "inbounds[{index}].peers[{peer_index}].allowed_ips[{network_index}] 不是有效 CIDR"
                )
            })?;
            ensure!(
                !network.addr().is_multicast(),
                "inbounds[{index}].peers[{peer_index}].allowed_ips[{network_index}] 不得为组播"
            );
            networks.push((peer_index, network));
        }
    }
    // 本入口的静态 ACL 策略拒绝跨 peer 重叠；这是本地配置限制，
    // 不声称 WireGuard 协议本身禁止最长前缀匹配的 AllowedIPs。
    for left in 0..networks.len() {
        for right in left + 1..networks.len() {
            let (left_peer, left_network) = networks[left];
            let (right_peer, right_network) = networks[right];
            if left_peer == right_peer {
                continue;
            }
            let overlaps = match (&left_network, &right_network) {
                (IpNet::V4(_), IpNet::V4(_)) | (IpNet::V6(_), IpNet::V6(_)) => {
                    left_network.contains(&right_network.addr())
                        || right_network.contains(&left_network.addr())
                }
                _ => false,
            };
            ensure!(
                !overlaps,
                "inbounds[{index}].peers[{left_peer}].allowed_ips 与 peers[{right_peer}] 重叠"
            );
        }
    }
    if let Some(mtu) = mtu {
        ensure!(
            (576..=1500).contains(&mtu),
            "inbounds[{index}].mtu 必须在 576-1500 之间"
        );
    }
    let max_peers = max_peers.unwrap_or(256);
    ensure!(
        (1..=65_536).contains(&max_peers),
        "inbounds[{index}].max_peers 必须在 1-65536 之间"
    );
    ensure!(
        peers.len() <= max_peers,
        "inbounds[{index}].peers 数量超过 max_peers"
    );
    for (name, value) in [
        ("max_tcp_connections", max_tcp_connections),
        ("max_udp_associations", max_udp_associations),
    ] {
        if let Some(value) = value {
            ensure!(
                (1..=65_536).contains(&value),
                "inbounds[{index}].{name} 必须在 1-65536 之间"
            );
        }
    }
    if let Some(value) = max_queued_datagrams {
        ensure!(
            (1..=1_000_000).contains(&value),
            "inbounds[{index}].max_queued_datagrams 必须在 1-1000000 之间"
        );
    }
    if let Some(value) = max_handshake_inits_per_sec {
        ensure!(
            (1..=100_000).contains(&value),
            "inbounds[{index}].max_handshake_inits_per_sec 必须在 1-100000 之间"
        );
    }
    if let Some(value) = peer_idle_timeout_secs {
        ensure!(
            (1..=86_400).contains(&value),
            "inbounds[{index}].peer_idle_timeout_secs 必须在 1-86400 之间"
        );
    }
    Ok(())
}

pub use dubhe_core::geo_config::{GeoConfig, RuleSetSource};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub default: String,
    /// 域名目标的 IP 规则匹配策略。
    #[serde(default)]
    pub domain_strategy: DomainStrategy,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

/// 域名目标的 IP 规则匹配策略。
///
/// `as-is`（默认）只按原始目标匹配，不在路由阶段解析域名；`ip-if-non-match`
/// 在没有任何规则命中时才解析域名并重试 IP 条件。解析失败按未命中处理，
/// 最终回落到默认出站。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DomainStrategy {
    #[default]
    AsIs,
    IpIfNonMatch,
}

/// `ip_cidrs` 的一项：要么是具体 CIDR，要么是地理数据集引用。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged)]
pub enum IpEntry {
    Cidr(IpNet),
    Geo(String),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default)]
    pub inbounds: Vec<String>,
    #[serde(default)]
    pub networks: Vec<Network>,
    #[serde(default)]
    pub domains: Vec<String>,
    /// 域名后缀匹配（忽略大小写与尾点）。
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    /// 域名包含匹配（忽略大小写）。
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    /// 域名正则匹配（RE2 语法，作用于小写域名）；对齐 sing-box `domain_regex`。
    #[serde(default)]
    pub domain_regex: Vec<String>,
    /// IP 目标匹配：可以是 CIDR（`10.0.0.0/8`），也可以是地理数据集引用
    /// （`geoip:cn`、`mmdb:CN`）。后者在配置加载阶段展开或转为运行期匹配，
    /// 与 Xray 的 `"ip": ["geoip:cn"]` 写法一致。
    #[serde(default)]
    pub ip_cidrs: Vec<IpEntry>,
    /// `true` 时匹配私有/内网目标地址；对齐 Xray `geoip:private`、sing-box `ip_is_private`。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ip_is_private: bool,
    #[serde(default)]
    pub ports: Vec<PortRange>,
    /// 反转本条规则的匹配结果；对齐 sing-box `invert`、Xray 的 `!` 前缀。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invert: bool,
    pub outbound: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

/// 单个源 IP 的默认握手槽上限。
///
/// 取 `max_handshakes`(128) 的 1/4：单个 NAT/家宽出口 IP 可并发握手 32 条
/// （满足现代浏览器多标签与多线程测速突发建连），而仍占不满全局闸门。
fn default_per_ip_handshakes() -> usize {
    32
}

fn default_xhttp_buffer_bytes() -> usize {
    8 * 1024 * 1024
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_connections: usize,
    pub max_handshakes: usize,
    /// 单个源 IP 同时可占用的握手槽上限。
    ///
    /// `max_handshakes` 是每个入口的**全局**闸门：一个 IP 开满它就等于
    /// 让该入口对其他所有 IP 不可用（实测 64 条不发 ClientHello 的连接可让
    /// 合法握手 0/3）。这个字段给单个源 IP 单独设上限，保证握手机会不被
    /// 一方独占。`0` 表示不限制（退化为原行为）。
    #[serde(default = "default_per_ip_handshakes")]
    pub per_ip_handshakes: usize,
    pub max_grpc_streams: usize,
    pub max_grpc_streams_per_connection: usize,
    pub max_xhttp_sessions: usize,
    /// XHTTP 各会话认证前可排队负载的**全入口共享字节预算**。
    ///
    /// 此前每个会话只按条数（`sc_max_buffered_posts`）限流，会话数又是
    /// 入口级（默认 256）：最坏名义容量是
    /// `sc_max_each_post_bytes × sc_max_buffered_posts × max_xhttp_sessions`
    /// = 1 MB × 30 × 256 ≈ 7.15 GiB，且全部发生在认证之前。
    /// 这个预算把总量压到固定上限，permit 跟随载荷、载荷被读走即归还。
    #[serde(default = "default_xhttp_buffer_bytes")]
    pub xhttp_buffer_bytes: usize,
    pub max_replay_entries: usize,
    pub max_vmess_replay_entries: usize,
    pub max_reality_replay_entries: usize,
    pub max_udp_associations: usize,
    pub max_udp_targets: usize,
    pub udp_queue_bytes: usize,
    pub udp_queue_packets: usize,
    pub max_udp_payload: usize,
    pub handshake_timeout_ms: u64,
    pub dial_timeout_ms: u64,
    pub dial_attempt_timeout_ms: u64,
    pub dns_timeout_ms: u64,
    pub max_dns_queries: usize,
    pub udp_idle_timeout_ms: u64,
    /// TCP 中继双向空闲超时；`0` 表示不限制。对齐 Xray `connIdle` 的默认 300 秒。
    pub idle_timeout_ms: u64,
    /// 下行关闭后等待上行余量数据的空闲超时（毫秒）；`0` 表示不单独收紧（沿用 `idle_timeout_ms`）。
    /// 对齐 Xray `policy.levels.*.uplinkOnly`（默认 2 秒，快速回收半关闭僵尸连接）。
    pub uplink_only_ms: u64,
    /// 上行关闭后等待下行余量数据的空闲超时（毫秒）；`0` 表示不单独收紧（沿用 `idle_timeout_ms`）。
    /// 对齐 Xray `policy.levels.*.downlinkOnly`（默认 5 秒，持续下载不中断、静默后快速回收）。
    pub downlink_only_ms: u64,
    pub shutdown_timeout_ms: u64,
    pub stats_interval_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            max_handshakes: 128,
            per_ip_handshakes: 32,
            max_grpc_streams: 256,
            max_grpc_streams_per_connection: 16,
            max_xhttp_sessions: 256,
            // 与 udp_queue_bytes 同量级：够若干个满 POST 排队，
            // 又不会让未认证流量把进程内存打满。
            xhttp_buffer_bytes: 8 * 1024 * 1024,
            max_replay_entries: 65536,
            max_vmess_replay_entries: 65536,
            max_reality_replay_entries: 65536,
            max_udp_associations: 256,
            max_udp_targets: 64,
            udp_queue_bytes: 262_144,
            udp_queue_packets: 64,
            max_udp_payload: 65_507,
            handshake_timeout_ms: 10_000,
            dial_timeout_ms: 10_000,
            dial_attempt_timeout_ms: 2_000,
            dns_timeout_ms: 5_000,
            max_dns_queries: 64,
            udp_idle_timeout_ms: 60_000,
            idle_timeout_ms: 300_000,
            uplink_only_ms: 2_000,
            downlink_only_ms: 5_000,
            shutdown_timeout_ms: 5_000,
            stats_interval_ms: 30_000,
        }
    }
}

#[cfg(test)]
mod tests;
