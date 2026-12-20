//! 出站配置的正交信封定义：`type` + `tag` + 可选 `via` + 可选 `transport` + 可选 `security` + 协议载荷。
//!
//! 消除了原先 30+ `Option` 字段的 `Outbound` 上帝结构体和 `OutboundTransport` 扁平杂烩，
//! 每个出站协议和承载变体拥有独立强类型结构与 `#[serde(deny_unknown_fields)]`。

use std::{collections::BTreeMap, fmt};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use super::{
    AnyTlsClientOptions, Hysteria2Obfs, Kcp, Mode, NaiveClientOptions, NaiveHttpVersion, Secret,
    ShadowsocksMethod, SnellClientOptions, SudokuHttpMask, TuicClientOptions, TuicUdpRelayMode,
    V2rayQuic, VlessFlow, XhttpPadding,
    inbound::{deserialize_unique_object, parse_spec, take_optional_non_null, take_required},
};

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

fn is_default_anytls_interval(value: &u64) -> bool {
    *value == super::anytls::DEFAULT_INTERVAL_MS
}

fn default_anytls_interval() -> u64 {
    super::anytls::DEFAULT_INTERVAL_MS
}

fn is_default_naive_http_version(value: &NaiveHttpVersion) -> bool {
    *value == NaiveHttpVersion::default()
}

fn is_default_tuic_udp_mode(value: &TuicUdpRelayMode) -> bool {
    *value == TuicUdpRelayMode::default()
}

/// 到上游代理的 TLS 参数。
///
/// 本内核不内置公网根证书：`ca_file`（PEM 证书链）与 `certificate_sha256`（服务端叶证书
/// DER 的 SHA-256 指纹锁定）至少配置其一，避免把系统信任库的存在当成隐式安全默认。
/// 同时配置两者时，服务端证书必须既通过 CA 链与主机名校验，又匹配固定指纹。
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutboundTls {
    /// 信任锚 PEM 文件路径；未配置 `certificate_sha256` 时必填。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    /// 服务端叶证书 DER 的 SHA-256 指纹列表（64 位十六进制或冒号分隔字节对，命中任一即信任）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificate_sha256: Vec<String>,
    /// 证书校验名/SNI；省略时使用 `endpoint` 的主机名（IP 端点按 IP 校验）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

impl OutboundTls {
    /// 校验出站 TLS 信任参数（fail-closed：绝不隐式信任系统根证书或跳过校验）。
    pub fn validate(&self, path: &str) -> Result<()> {
        ensure!(
            self.ca_file.is_some() || !self.certificate_sha256.is_empty(),
            "{path} 缺少必填字段 ca_file 或 certificate_sha256"
        );
        if let Some(ca_file) = &self.ca_file {
            ensure!(
                !ca_file.trim().is_empty()
                    && ca_file.is_ascii()
                    && !ca_file.chars().any(|ch| ch.is_control()),
                "{path}.ca_file 必须是非空 ASCII 路径且不含控制字符"
            );
        }
        if !self.certificate_sha256.is_empty() {
            ensure!(
                self.certificate_sha256.len() <= dubhe_tls::MAX_CERTIFICATE_SHA256_PINS,
                "{path}.certificate_sha256 数量不得超过 {}",
                dubhe_tls::MAX_CERTIFICATE_SHA256_PINS
            );
            for (pin_idx, pin) in self.certificate_sha256.iter().enumerate() {
                dubhe_tls::parse_certificate_sha256(pin).map_err(|err| {
                    anyhow::anyhow!("{path}.certificate_sha256[{pin_idx}] 无效: {err}")
                })?;
            }
        }
        if let Some(name) = &self.server_name {
            ensure!(
                (1..=253).contains(&name.len())
                    && name.is_ascii()
                    && !name
                        .chars()
                        .any(|ch| ch.is_ascii_whitespace() || ch.is_control()),
                "{path}.server_name 无效"
            );
        }
        Ok(())
    }
}

impl fmt::Debug for OutboundTls {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundTls")
            .field("ca_file", &self.ca_file.as_ref().map(|_| "[REDACTED]"))
            .field("certificate_sha256_count", &self.certificate_sha256.len())
            .field("server_name", &self.server_name)
            .finish()
    }
}

pub use dubhe_tls::config::OutboundReality;

/// 出站安全层：与入站 `InboundSecurity` 严格对称，`tls` 与 `reality` 类型级互斥。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum OutboundSecurity {
    Tls(OutboundTls),
    Reality(OutboundReality),
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum OutboundHttpVersion {
    #[serde(rename = "1.1")]
    Http1,
    #[default]
    #[serde(rename = "2")]
    Http2,
    #[serde(rename = "3")]
    Http3,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WsClientTransport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpUpgradeClientTransport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GrpcClientTransport {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check_timeout: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_without_stream: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_windows_size: Option<u32>,
}

/// XHTTP 出站分离下行设置（对齐 Xray `downloadSettings`）：
/// 允许在独立端点、安全层、HTTP 版本或路径上建立 `GET {path}/{session}` 下行流，
/// 与主上行 `POST` 共享同一 `session_id`。
#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct XhttpDownloadSettings {
    /// 独立下行端点（`host:port`）；省略时复用主出站 `endpoint`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// 下行路径；省略时复用主 XHTTP 的 `path`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// 下行 Host / `:authority`；省略时复用主 XHTTP 的 `host` 或下行端点。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// 下行 HTTP 版本（`1.1` / `2` / `3`）；省略时复用主 XHTTP 的 `http_version`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<OutboundHttpVersion>,
    /// 下行自定义请求头；为空时复用主 XHTTP 的 `headers`。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// 下行 x_padding 范围；省略时复用主 XHTTP 的 `x_padding`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding: Option<XhttpPadding>,
    /// 下行 HTTP/3 QUIC 参数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic: Option<V2rayQuic>,
    /// 下行独立安全层（`tls` / `reality`）；省略且未覆盖端点时复用主安全层。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<OutboundSecurity>,
}

impl fmt::Debug for XhttpDownloadSettings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpDownloadSettings")
            .field("endpoint", &self.endpoint)
            .field("path", &self.path)
            .field("host", &self.host)
            .field("http_version", &self.http_version)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("x_padding", &self.x_padding)
            .field("quic", &self.quic)
            .field("security", &self.security)
            .finish()
    }
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct XhttpClientTransport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<OutboundHttpVersion>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding: Option<XhttpPadding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_post_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic: Option<V2rayQuic>,
    /// 独立下行承载设置（对齐 Xray `downloadSettings`）；仅支持分离模式（`auto` / `stream-up` / `packet-up`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_settings: Option<Box<XhttpDownloadSettings>>,
}

impl XhttpClientTransport {
    pub fn http_version(&self) -> OutboundHttpVersion {
        self.http_version.unwrap_or_default()
    }
}

impl fmt::Debug for XhttpClientTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpClientTransport")
            .field("path", &self.path)
            .field("host", &self.host)
            .field("mode", &self.mode)
            .field("http_version", &self.http_version)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("x_padding", &self.x_padding)
            .field("max_post_bytes", &self.max_post_bytes)
            .field("quic", &self.quic)
            .field("download_settings", &self.download_settings)
            .finish()
    }
}

/// 出站传输层：与入站 `InboundTransport` 严格对称。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum OutboundTransport {
    Ws(WsClientTransport),
    Grpc(GrpcClientTransport),
    HttpUpgrade(HttpUpgradeClientTransport),
    Xhttp(Box<XhttpClientTransport>),
    Kcp(Kcp),
    Quic(V2rayQuic),
}

impl OutboundTransport {
    /// 这些承载直接使用 UDP，不能套在仅提供 TCP CONNECT 的上一跳内。
    pub fn uses_udp_socket(&self) -> bool {
        match self {
            Self::Kcp(_) | Self::Quic(_) => true,
            Self::Xhttp(xhttp) => {
                xhttp.http_version() == OutboundHttpVersion::Http3
                    || xhttp.download_settings.as_ref().is_some_and(|dl| {
                        dl.http_version.unwrap_or_else(|| xhttp.http_version())
                            == OutboundHttpVersion::Http3
                    })
            }
            Self::Ws(_) | Self::Grpc(_) | Self::HttpUpgrade(_) => false,
        }
    }

    pub(crate) fn validate(&self, has_tls: bool, index: usize) -> Result<()> {
        match self {
            Self::Ws(ws) => {
                validate_path(ws.path.as_deref(), true, index)?;
                validate_host(ws.host.as_deref(), index)?;
            }
            Self::HttpUpgrade(hu) => {
                validate_path(hu.path.as_deref(), true, index)?;
                validate_host(hu.host.as_deref(), index)?;
            }
            Self::Grpc(grpc) => {
                validate_path(Some(&grpc.path), false, index)?;
                if let Some(authority) = &grpc.authority {
                    ensure!(
                        (1..=255).contains(&authority.len())
                            && authority.bytes().all(|byte| byte.is_ascii_graphic())
                            && authority.parse::<http::uri::Authority>().is_ok(),
                        "outbounds[{index}].transport.authority 无效"
                    );
                }
                if let Some(user_agent) = &grpc.user_agent {
                    ensure!(
                        user_agent.len() <= 512
                            && !user_agent.contains(['\r', '\n'])
                            && http::header::HeaderValue::from_str(user_agent).is_ok(),
                        "outbounds[{index}].transport.user_agent 无效"
                    );
                }
                for (name, value) in [
                    ("idle_timeout", grpc.idle_timeout),
                    ("health_check_timeout", grpc.health_check_timeout),
                ] {
                    ensure!(
                        value.is_none_or(|seconds| seconds <= 86_400),
                        "outbounds[{index}].transport.{name} 必须在0到86400秒之间"
                    );
                }
                ensure!(
                    grpc.initial_windows_size
                        .is_none_or(|size| size <= 2_147_483_647),
                    "outbounds[{index}].transport.initial_windows_size 必须在0到2147483647之间"
                );
            }
            Self::Xhttp(xhttp) => {
                let h3 = xhttp.http_version() == OutboundHttpVersion::Http3;
                ensure!(
                    h3 || xhttp.quic.is_none(),
                    "outbounds[{index}].transport.quic 仅适用于 xhttp HTTP/3"
                );
                ensure!(
                    !h3 || has_tls,
                    "outbounds[{index}] QUIC 承载必须配置 security.type=tls（含 ca_file）"
                );
                validate_path(xhttp.path.as_deref(), false, index)?;
                validate_host(xhttp.host.as_deref(), index)?;
                if let Some(quic) = &xhttp.quic {
                    quic.validate(index).map_err(|_| {
                        anyhow::anyhow!("outbounds[{index}].transport.quic 参数无效")
                    })?;
                }
                if let Some(padding) = xhttp.x_padding {
                    ensure!(
                        padding.from <= padding.to && padding.to <= 16_384,
                        "outbounds[{index}].transport.x_padding 必须满足 from<=to<=16384"
                    );
                }
                if let Some(max) = xhttp.max_post_bytes {
                    ensure!(
                        (64..=65_536).contains(&max),
                        "outbounds[{index}].transport.max_post_bytes 必须在64到65536之间"
                    );
                }
                validate_xhttp_headers(&xhttp.headers, index, "transport.headers")?;
                if let Some(dl) = &xhttp.download_settings {
                    ensure!(
                        xhttp.mode != Some(Mode::StreamOne),
                        "outbounds[{index}].transport.download_settings 不支持 stream-one 模式"
                    );
                    if let Some(endpoint) = &dl.endpoint {
                        let ambiguous_ipv6 =
                            !endpoint.starts_with('[') && endpoint.matches(':').count() > 1;
                        ensure!(
                            !ambiguous_ipv6
                                && dubhe_core::session::parse_endpoint(endpoint).is_some(),
                            "outbounds[{index}].transport.download_settings.endpoint 必须是合法 HOST:PORT 或 [IPv6]:PORT"
                        );
                    }
                    ensure!(
                        !(has_tls && dl.endpoint.is_some() && dl.security.is_none()),
                        "outbounds[{index}].transport.download_settings 覆盖 endpoint 且主出站启用了安全层时，必须显式配置 security（避免静默降级为明文）"
                    );
                    validate_path(dl.path.as_deref(), false, index)?;
                    validate_host(dl.host.as_deref(), index)?;
                    validate_xhttp_headers(
                        &dl.headers,
                        index,
                        "transport.download_settings.headers",
                    )?;
                    if let Some(padding) = dl.x_padding {
                        ensure!(
                            padding.from <= padding.to && padding.to <= 16_384,
                            "outbounds[{index}].transport.download_settings.x_padding 必须满足 from<=to<=16384"
                        );
                    }
                    let dl_h3 = dl.http_version.unwrap_or_else(|| xhttp.http_version())
                        == OutboundHttpVersion::Http3;
                    ensure!(
                        dl_h3 || dl.quic.is_none(),
                        "outbounds[{index}].transport.download_settings.quic 仅适用于 HTTP/3"
                    );
                    if let Some(quic) = &dl.quic {
                        quic.validate(index).map_err(|_| {
                            anyhow::anyhow!(
                                "outbounds[{index}].transport.download_settings.quic 参数无效"
                            )
                        })?;
                    }
                    let dl_has_tls = match &dl.security {
                        Some(OutboundSecurity::Tls(tls)) => {
                            tls.validate(&format!(
                                "outbounds[{index}].transport.download_settings.security"
                            ))?;
                            true
                        }
                        Some(OutboundSecurity::Reality(reality)) => {
                            ensure!(
                                !dl_h3,
                                "outbounds[{index}].transport.download_settings 的 HTTP/3 不支持 REALITY"
                            );
                            dubhe_tls::reality_client::RealityClient::from_config(reality)
                                .map_err(|err| {
                                    anyhow::anyhow!(
                                        "outbounds[{index}].transport.download_settings.security REALITY 无效: {err}"
                                    )
                                })?;
                            false
                        }
                        None => dl.endpoint.is_none() && has_tls,
                    };
                    ensure!(
                        !dl_h3 || dl_has_tls,
                        "outbounds[{index}].transport.download_settings 的 HTTP/3 必须配置 TLS（含 ca_file）"
                    );
                }
            }
            Self::Kcp(kcp) => {
                kcp.validate(index)
                    .map_err(|_| anyhow::anyhow!("outbounds[{index}].transport 参数无效"))?;
            }
            Self::Quic(quic) => {
                ensure!(
                    has_tls,
                    "outbounds[{index}] QUIC 承载必须配置 security.type=tls（含 ca_file）"
                );
                quic.validate(index)
                    .map_err(|_| anyhow::anyhow!("outbounds[{index}].transport 参数无效"))?;
            }
        }
        Ok(())
    }
}

fn validate_xhttp_headers(
    headers: &BTreeMap<String, String>,
    index: usize,
    label: &str,
) -> Result<()> {
    ensure!(headers.len() <= 16, "outbounds[{index}].{label} 最多16项");
    for (name, value) in headers {
        ensure!(
            name.len() <= 64
                && http::header::HeaderName::from_bytes(name.as_bytes()).is_ok()
                && !matches!(
                    name.to_ascii_lowercase().as_str(),
                    "host"
                        | "connection"
                        | "content-length"
                        | "transfer-encoding"
                        | "upgrade"
                        | "te"
                        | "trailer"
                        | "cookie"
                        | "x-padding"
                        | "x-session"
                        | "x_session"
                        | "x-seq"
                        | "x_seq"
                        | "x_padding"
                )
                && value.len() <= 1024
                && value.is_ascii()
                && http::header::HeaderValue::from_str(value).is_ok(),
            "outbounds[{index}].{label} 含无效或受保护的头"
        );
    }
    Ok(())
}

fn validate_path(path: Option<&str>, allow_query: bool, index: usize) -> Result<()> {
    if let Some(path) = path {
        ensure!(
            (1..=1024).contains(&path.len())
                && path.starts_with('/')
                && path.bytes().all(|byte| byte.is_ascii_graphic())
                && !path.contains('#')
                && (allow_query || !path.contains('?')),
            "outbounds[{index}].transport.path 必须是以 / 开头的 ASCII 路径"
        );
    }
    Ok(())
}

fn validate_host(host: Option<&str>, index: usize) -> Result<()> {
    if let Some(host) = host {
        ensure!(
            (1..=255).contains(&host.len())
                && host.bytes().all(|byte| byte.is_ascii_graphic())
                && host.parse::<http::uri::Authority>().is_ok(),
            "outbounds[{index}].transport.host 无效"
        );
    }
    Ok(())
}

/// 统一出站信封：协议载荷与传输/安全/链式层正交。
#[derive(Clone)]
pub struct Outbound {
    pub tag: String,
    pub via: Option<String>,
    pub transport: Option<OutboundTransport>,
    pub security: Option<OutboundSecurity>,
    pub spec: OutboundSpec,
}

#[derive(Clone, Debug)]
pub enum OutboundSpec {
    Direct(DirectOutbound),
    Reject,
    Socks5(Socks5Outbound),
    Http(HttpOutbound),
    Vless(VlessOutbound),
    Vmess(VmessOutbound),
    Trojan(TrojanOutbound),
    Shadowsocks(ShadowsocksOutbound),
    Anytls(AnyTlsOutbound),
    Snell(SnellOutbound),
    Naive(NaiveOutbound),
    TrustTunnel(TrustTunnelOutbound),
    Sudoku(SudokuOutbound),
    ShadowTls(ShadowTlsOutbound),
    Hysteria2(Hysteria2Outbound),
    Tuic(TuicOutbound),
    Nw3Vector(Nw3VectorOutbound),
    Wireguard(WireguardOutbound),
    Reverse(ReverseOutbound),
    Selector(SelectorOutbound),
    Urltest(UrltestOutbound),
}

/// 直连出站参数；所有字段均可省略，与既有 `{"type":"direct","tag":"direct"}` 完全兼容。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectOutbound {
    /// 可选出口源 IP（IPv4 或 IPv6）；仅在目标地址族匹配时生效。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind_address: Option<std::net::IpAddr>,
    /// Linux 专用：在 `bind(bind_address:0)` 前启用 `IP_BIND_ADDRESS_NO_PORT`，
    /// 让内核在 `connect()` 时按四元组延迟分配临时端口，防止多出口高并发端口枯竭。
    #[serde(default, skip_serializing_if = "is_false")]
    pub bind_address_no_port: bool,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EmptyOutbound {}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5Outbound {
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl fmt::Debug for Socks5Outbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Socks5Outbound")
            .field("endpoint", &self.endpoint)
            .field("username", &self.username)
            .field("password", &self.password.as_deref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpOutbound {
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl fmt::Debug for HttpOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpOutbound")
            .field("endpoint", &self.endpoint)
            .field("username", &self.username)
            .field("password", &self.password.as_deref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VlessOutbound {
    pub endpoint: String,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<VlessFlow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<String>,
}

impl fmt::Debug for VlessOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VlessOutbound")
            .field("endpoint", &self.endpoint)
            .field("uuid", &"[REDACTED]")
            .field("flow", &self.flow)
            .field(
                "encryption",
                &self.encryption.as_deref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// VMess 出站 UDP 编码模式。
///
/// - 省略：原生逐目标 cmd 2 隧道（每个目标独立连接）；
/// - `packetaddr`：单条 cmd 2 隧道发往 `sp.packet-addr.v2fly.arpa:0`，逐包前缀 IP/端口；
/// - `xudp`：单条 cmd 3 Mux.Cool 隧道，复用 `dubhe-mux` 帧承载全锥形多目标 UDP。
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum VmessPacketEncoding {
    #[serde(rename = "packetaddr")]
    PacketAddr,
    #[serde(rename = "xudp")]
    Xudp,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VmessOutbound {
    pub endpoint: String,
    pub uuid: String,
    /// VMess 正文安全类型；缺省 3（AES-128-GCM），也支持 4。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<u8>,
    /// 出站 UDP 编码模式（`packetaddr` / `xudp`）；省略沿用原生逐目标 cmd 2。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packet_encoding: Option<VmessPacketEncoding>,
}

impl fmt::Debug for VmessOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VmessOutbound")
            .field("endpoint", &self.endpoint)
            .field("uuid", &"[REDACTED]")
            .field("cipher", &self.cipher)
            .field("packet_encoding", &self.packet_encoding)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrojanOutbound {
    pub endpoint: String,
    pub password: String,
}

impl fmt::Debug for TrojanOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrojanOutbound")
            .field("endpoint", &self.endpoint)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowsocksOutbound {
    pub endpoint: String,
    pub method: ShadowsocksMethod,
    pub password: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_over_tcp: bool,
}

impl fmt::Debug for ShadowsocksOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowsocksOutbound")
            .field("endpoint", &self.endpoint)
            .field("method", &self.method)
            .field("password", &"[REDACTED]")
            .field("udp_over_tcp", &self.udp_over_tcp)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnyTlsOutbound {
    pub endpoint: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_reuse: bool,
    #[serde(
        default = "default_anytls_interval",
        skip_serializing_if = "is_default_anytls_interval"
    )]
    pub idle_session_check_interval_ms: u64,
    #[serde(
        default = "default_anytls_interval",
        skip_serializing_if = "is_default_anytls_interval"
    )]
    pub idle_session_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub min_idle_session: usize,
}

impl AnyTlsOutbound {
    pub fn to_options(&self) -> AnyTlsClientOptions {
        AnyTlsClientOptions {
            disable_reuse: self.disable_reuse,
            idle_session_check_interval_ms: self.idle_session_check_interval_ms,
            idle_session_timeout_ms: self.idle_session_timeout_ms,
            min_idle_session: self.min_idle_session,
        }
    }
}

impl fmt::Debug for AnyTlsOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyTlsOutbound")
            .field("endpoint", &self.endpoint)
            .field("password", &"[REDACTED]")
            .field("disable_reuse", &self.disable_reuse)
            .field(
                "idle_session_check_interval_ms",
                &self.idle_session_check_interval_ms,
            )
            .field("idle_session_timeout_ms", &self.idle_session_timeout_ms)
            .field("min_idle_session", &self.min_idle_session)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnellOutbound {
    pub endpoint: String,
    pub psk: Secret,
    pub version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userkey: Option<Secret>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs_uri: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reuse: bool,
}

impl SnellOutbound {
    pub fn to_options(&self) -> SnellClientOptions {
        SnellClientOptions {
            psk: self.psk.clone(),
            version: self.version,
            userkey: self.userkey.clone(),
            mode: self.mode.clone(),
            obfs_mode: self.obfs_mode.clone(),
            obfs_host: self.obfs_host.clone(),
            obfs_uri: self.obfs_uri.clone(),
            reuse: self.reuse,
        }
    }
}

impl fmt::Debug for SnellOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SnellOutbound")
            .field("endpoint", &self.endpoint)
            .field("psk", &self.psk)
            .field("version", &self.version)
            .field("userkey", &self.userkey)
            .field("mode", &self.mode)
            .field("obfs_mode", &self.obfs_mode)
            .field("obfs_host", &self.obfs_host)
            .field("obfs_uri", &self.obfs_uri)
            .field("reuse", &self.reuse)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NaiveOutbound {
    pub endpoint: String,
    pub username: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "is_default_naive_http_version")]
    pub http_version: NaiveHttpVersion,
    #[serde(default, skip_serializing_if = "is_false")]
    pub h1_padding: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_over_tcp: bool,
}

impl NaiveOutbound {
    pub fn to_options(&self) -> NaiveClientOptions {
        NaiveClientOptions {
            http_version: self.http_version,
            h1_padding: self.h1_padding,
            extra_headers: self.extra_headers.clone(),
            udp_over_tcp: self.udp_over_tcp,
        }
    }
}

impl fmt::Debug for NaiveOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NaiveOutbound")
            .field("endpoint", &self.endpoint)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("http_version", &self.http_version)
            .field("h1_padding", &self.h1_padding)
            .field("extra_header_count", &self.extra_headers.len())
            .field("udp_over_tcp", &self.udp_over_tcp)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrustTunnelOutbound {
    pub endpoint: String,
    pub username: String,
    pub password: Secret,
    #[serde(default, skip_serializing_if = "is_false")]
    pub quic: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub health_check: bool,
}

impl fmt::Debug for TrustTunnelOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustTunnelOutbound")
            .field("endpoint", &self.endpoint)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("quic", &self.quic)
            .field("health_check", &self.health_check)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SudokuOutbound {
    pub endpoint: String,
    pub key: Secret,
    #[serde(default = "crate::sudoku::default_sudoku_aead")]
    pub aead_method: String,
    #[serde(default = "crate::sudoku::default_sudoku_padding_min")]
    pub padding_min: u8,
    #[serde(default = "crate::sudoku::default_sudoku_padding_max")]
    pub padding_max: u8,
    #[serde(default = "crate::sudoku::default_sudoku_table_type")]
    pub table_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_table: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_tables: Vec<String>,
    #[serde(default = "crate::default_true")]
    pub enable_pure_downlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub httpmask: Option<SudokuHttpMask>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<String>,
}

impl fmt::Debug for SudokuOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SudokuOutbound")
            .field("endpoint", &self.endpoint)
            .field("key", &"[REDACTED]")
            .field("aead_method", &self.aead_method)
            .field("padding_min", &self.padding_min)
            .field("padding_max", &self.padding_max)
            .field("table_type", &self.table_type)
            .field("custom_table", &self.custom_table)
            .field("custom_tables", &self.custom_tables)
            .field("enable_pure_downlink", &self.enable_pure_downlink)
            .field("httpmask", &self.httpmask)
            .field("multiplex", &self.multiplex)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsOutbound {
    pub endpoint: String,
    pub password: String,
}

impl fmt::Debug for ShadowTlsOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ShadowTlsOutbound")
            .field("endpoint", &self.endpoint)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Hysteria2Outbound {
    pub endpoint: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfs: Option<Hysteria2Obfs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_mbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_mbps: Option<u64>,
    /// 非 Brutal 模式的回退拥塞控制：`cubic`（缺省）、`new_reno` 或 `bbr`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
    /// BBR 增益档位：`conservative`、`standard`（缺省）或 `aggressive`（仅 `congestion_control = "bbr"` 时有效）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bbr_profile: Option<String>,
    /// 禁用 Brutal 丢包补偿（默认 false）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub disable_loss_compensation: bool,
}

impl fmt::Debug for Hysteria2Outbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hysteria2Outbound")
            .field("endpoint", &self.endpoint)
            .field("password", &"[REDACTED]")
            .field("obfs", &self.obfs)
            .field("up_mbps", &self.up_mbps)
            .field("down_mbps", &self.down_mbps)
            .field("congestion_control", &self.congestion_control)
            .field("bbr_profile", &self.bbr_profile)
            .field("disable_loss_compensation", &self.disable_loss_compensation)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TuicOutbound {
    pub endpoint: String,
    pub uuid: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "is_default_tuic_udp_mode")]
    pub udp_relay_mode: TuicUdpRelayMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congestion_control: Option<String>,
    /// BBR 增益档位：`conservative`、`standard`（缺省）或 `aggressive`（仅 `congestion_control = "bbr"` 时有效）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bbr_profile: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub zero_rtt_handshake: bool,
}

impl TuicOutbound {
    pub fn to_options(&self) -> TuicClientOptions {
        TuicClientOptions {
            udp_relay_mode: self.udp_relay_mode,
            congestion_control: self.congestion_control.clone(),
            bbr_profile: self.bbr_profile.clone(),
            zero_rtt_handshake: self.zero_rtt_handshake,
        }
    }
}

impl fmt::Debug for TuicOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TuicOutbound")
            .field("endpoint", &self.endpoint)
            .field("uuid", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("udp_relay_mode", &self.udp_relay_mode)
            .field("congestion_control", &self.congestion_control)
            .field("bbr_profile", &self.bbr_profile)
            .field("zero_rtt_handshake", &self.zero_rtt_handshake)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Nw3VectorOutbound {
    pub url: String,
}

impl fmt::Debug for Nw3VectorOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Nw3VectorOutbound")
            .field("url", &"[REDACTED]")
            .finish()
    }
}

/// WireGuard 多 peer 出站中的单个对端条目。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardOutboundPeer {
    pub endpoint: String,
    pub peer_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// 该 peer 负责的 CIDR 前缀列表（出向按 LPM 选路，入向强制源 IP ACL）。
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u16>,
}

impl fmt::Debug for WireguardOutboundPeer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireguardOutboundPeer")
            .field("endpoint", &self.endpoint)
            .field("peer_public_key", &"[REDACTED]")
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allowed_ips", &self.allowed_ips)
            .field("keepalive_secs", &self.keepalive_secs)
            .finish()
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WireguardOutbound {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub private_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    pub address: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive_secs: Option<u16>,
    /// 多 peer 列表（按 `allowed_ips` 最长前缀匹配选路）；与顶层 `endpoint`/`peer_public_key` 互斥。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<WireguardOutboundPeer>,
}

impl fmt::Debug for WireguardOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireguardOutbound")
            .field("endpoint", &self.endpoint)
            .field("private_key", &"[REDACTED]")
            .field(
                "peer_public_key",
                &self.peer_public_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("address", &self.address)
            .field("mtu", &self.mtu)
            .field("keepalive_secs", &self.keepalive_secs)
            .field("peers", &self.peers)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseOutbound {
    pub domain: String,
    /// 允许未声明 `users[].reverse.tag` 的账户按路由匹配成为本 Portal 载体。
    ///
    /// 默认关闭：Xray 语义下只有显式声明的账户才能建立反向隧道。
    #[serde(default, skip_serializing_if = "is_false")]
    pub route_fallback: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorOutbound {
    pub outbounds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UrltestOutbound {
    pub outbounds: Vec<String>,
    pub probe: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tolerance_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_timeout_ms: Option<u64>,
}

const KNOWN_OUTBOUND_TYPES: &[&str] = &[
    "direct",
    "reject",
    "socks5",
    "http",
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "anytls",
    "snell",
    "naive",
    "trusttunnel",
    "sudoku",
    "shadowtls",
    "hysteria2",
    "tuic",
    "nw3-vector",
    "wireguard",
    "reverse",
    "selector",
    "urltest",
];

impl<'de> Deserialize<'de> for Outbound {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut map = deserialize_unique_object(deserializer)?;
        let kind: String = take_required(&mut map, "type")?;
        let tag: String = take_required(&mut map, "tag")?;
        let via: Option<String> = take_optional_non_null(&mut map, "via")?;
        let transport: Option<OutboundTransport> = take_optional_non_null(&mut map, "transport")?;
        let security: Option<OutboundSecurity> = take_optional_non_null(&mut map, "security")?;

        let spec = match kind.as_str() {
            "direct" => OutboundSpec::Direct(parse_spec(map)?),
            "reject" => {
                let _: EmptyOutbound = parse_spec(map)?;
                OutboundSpec::Reject
            }
            "socks5" => OutboundSpec::Socks5(parse_spec(map)?),
            "http" => OutboundSpec::Http(parse_spec(map)?),
            "vless" => OutboundSpec::Vless(parse_spec(map)?),
            "vmess" => OutboundSpec::Vmess(parse_spec(map)?),
            "trojan" => OutboundSpec::Trojan(parse_spec(map)?),
            "shadowsocks" => OutboundSpec::Shadowsocks(parse_spec(map)?),
            "anytls" => OutboundSpec::Anytls(parse_spec(map)?),
            "snell" => OutboundSpec::Snell(parse_spec(map)?),
            "naive" => OutboundSpec::Naive(parse_spec(map)?),
            "trusttunnel" => OutboundSpec::TrustTunnel(parse_spec(map)?),
            "sudoku" => OutboundSpec::Sudoku(parse_spec(map)?),
            "shadowtls" => OutboundSpec::ShadowTls(parse_spec(map)?),
            "hysteria2" => OutboundSpec::Hysteria2(parse_spec(map)?),
            "tuic" => OutboundSpec::Tuic(parse_spec(map)?),
            "nw3-vector" => OutboundSpec::Nw3Vector(parse_spec(map)?),
            "wireguard" => OutboundSpec::Wireguard(parse_spec(map)?),
            "reverse" => OutboundSpec::Reverse(parse_spec(map)?),
            "selector" => OutboundSpec::Selector(parse_spec(map)?),
            "urltest" => OutboundSpec::Urltest(parse_spec(map)?),
            other => {
                return Err(serde::de::Error::unknown_variant(
                    other,
                    KNOWN_OUTBOUND_TYPES,
                ));
            }
        };

        Ok(Self {
            tag,
            via,
            transport,
            security,
            spec,
        })
    }
}

impl Serialize for Outbound {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::Error as _;

        let body = match &self.spec {
            OutboundSpec::Direct(value) => serde_json::to_value(value),
            OutboundSpec::Reject => Ok(serde_json::json!({})),
            OutboundSpec::Socks5(value) => serde_json::to_value(value),
            OutboundSpec::Http(value) => serde_json::to_value(value),
            OutboundSpec::Vless(value) => serde_json::to_value(value),
            OutboundSpec::Vmess(value) => serde_json::to_value(value),
            OutboundSpec::Trojan(value) => serde_json::to_value(value),
            OutboundSpec::Shadowsocks(value) => serde_json::to_value(value),
            OutboundSpec::Anytls(value) => serde_json::to_value(value),
            OutboundSpec::Snell(value) => serde_json::to_value(value),
            OutboundSpec::Naive(value) => serde_json::to_value(value),
            OutboundSpec::TrustTunnel(value) => serde_json::to_value(value),
            OutboundSpec::Sudoku(value) => serde_json::to_value(value),
            OutboundSpec::ShadowTls(value) => serde_json::to_value(value),
            OutboundSpec::Hysteria2(value) => serde_json::to_value(value),
            OutboundSpec::Tuic(value) => serde_json::to_value(value),
            OutboundSpec::Nw3Vector(value) => serde_json::to_value(value),
            OutboundSpec::Wireguard(value) => serde_json::to_value(value),
            OutboundSpec::Reverse(value) => serde_json::to_value(value),
            OutboundSpec::Selector(value) => serde_json::to_value(value),
            OutboundSpec::Urltest(value) => serde_json::to_value(value),
        }
        .map_err(S::Error::custom)?;

        let mut map = serde_json::Map::new();
        map.insert(
            "type".into(),
            serde_json::Value::String(self.kind().name().into()),
        );
        map.insert("tag".into(), serde_json::Value::String(self.tag.clone()));
        if let Some(via) = &self.via {
            map.insert("via".into(), serde_json::Value::String(via.clone()));
        }
        if let Some(transport) = &self.transport {
            map.insert(
                "transport".into(),
                serde_json::to_value(transport).map_err(S::Error::custom)?,
            );
        }
        if let Some(security) = &self.security {
            map.insert(
                "security".into(),
                serde_json::to_value(security).map_err(S::Error::custom)?,
            );
        }
        if let serde_json::Value::Object(spec_fields) = body {
            for (key, value) in spec_fields {
                map.insert(key, value);
            }
        }
        map.serialize(serializer)
    }
}

impl fmt::Debug for Outbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Outbound")
            .field("tag", &self.tag)
            .field("kind", &self.kind())
            .field("via", &self.via)
            .field("transport", &self.transport)
            .field("security", &self.security)
            .field("spec", &self.spec)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OutboundKind {
    Direct,
    Reject,
    Socks5,
    Http,
    /// VLESS v0 上游（可选 Vision 或 Encryption，TCP/UDP）。
    Vless,
    /// VMess AEAD 上游（TCP/UDP、cipher 3/4）。
    Vmess,
    /// Trojan 上游（必须 TLS 或 REALITY）。
    Trojan,
    /// Shadowsocks AEAD 上游。
    Shadowsocks,
    /// AnyTLS 上游（必须 TLS）。
    Anytls,
    /// Snell v4/v5/v6 上游（TCP 与正式 UDP-over-stream）。
    Snell,
    /// Naive 原生 HTTP/1.1、HTTP/2 或 HTTP/3 CONNECT，可选正式 UoT v2。
    Naive,
    /// TrustTunnel 上游（HTTP/2 over TLS 或 HTTP/3 over QUIC，TCP CONNECT 与 `_udp2` 多路复用 UDP）。
    TrustTunnel,
    /// Sudoku 上游（4×4 数独隐写 + KIP + HTTPMask，TCP/Mux 与 UoT UDP）。
    Sudoku,
    /// ShadowTLS v3 客户端；无目标，仅作为其他 TCP 代理出站的 via detour。
    ShadowTls,
    /// Hysteria2 上游（QUIC/HTTP3，TCP 与 UDP DATAGRAM）。
    Hysteria2,
    /// TUIC v5 上游（QUIC，TCP 与 UDP native/quic）。
    Tuic,
    /// Nowhere Vector 客户端（`vector://`）。
    #[serde(rename = "nw3-vector")]
    Nw3Vector,
    /// WireGuard 出站（隧道内 TCP/UDP）。
    Wireguard,
    /// 反向 Mux portal：普通流量经已注册的反向隧道转发。
    Reverse,
    /// 静态出站组：按 `default`（省略时第一项）解析到一个成员出站。
    Selector,
    /// 延迟探测组：周期性经各成员拨号 `probe`，选择延迟最低者。
    Urltest,
}

impl OutboundKind {
    /// 该出站是否通过上游代理转发。
    pub fn is_proxy(self) -> bool {
        matches!(
            self,
            Self::Socks5
                | Self::Http
                | Self::Vless
                | Self::Vmess
                | Self::Trojan
                | Self::Shadowsocks
                | Self::Anytls
                | Self::Snell
                | Self::Naive
                | Self::TrustTunnel
                | Self::Sudoku
                | Self::ShadowTls
                | Self::Hysteria2
                | Self::Tuic
                | Self::Nw3Vector
                | Self::Wireguard
        )
    }

    /// 管理接口展示与序列化用的稳定名称。
    pub fn name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Reject => "reject",
            Self::Socks5 => "socks5",
            Self::Http => "http",
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks => "shadowsocks",
            Self::Anytls => "anytls",
            Self::Snell => "snell",
            Self::Naive => "naive",
            Self::TrustTunnel => "trusttunnel",
            Self::Sudoku => "sudoku",
            Self::ShadowTls => "shadowtls",
            Self::Hysteria2 => "hysteria2",
            Self::Tuic => "tuic",
            Self::Nw3Vector => "nw3-vector",
            Self::Wireguard => "wireguard",
            Self::Reverse => "reverse",
            Self::Selector => "selector",
            Self::Urltest => "urltest",
        }
    }
}

impl Outbound {
    pub fn kind(&self) -> OutboundKind {
        match &self.spec {
            OutboundSpec::Direct(_) => OutboundKind::Direct,
            OutboundSpec::Reject => OutboundKind::Reject,
            OutboundSpec::Socks5(_) => OutboundKind::Socks5,
            OutboundSpec::Http(_) => OutboundKind::Http,
            OutboundSpec::Vless(_) => OutboundKind::Vless,
            OutboundSpec::Vmess(_) => OutboundKind::Vmess,
            OutboundSpec::Trojan(_) => OutboundKind::Trojan,
            OutboundSpec::Shadowsocks(_) => OutboundKind::Shadowsocks,
            OutboundSpec::Anytls(_) => OutboundKind::Anytls,
            OutboundSpec::Snell(_) => OutboundKind::Snell,
            OutboundSpec::Naive(_) => OutboundKind::Naive,
            OutboundSpec::TrustTunnel(_) => OutboundKind::TrustTunnel,
            OutboundSpec::Sudoku(_) => OutboundKind::Sudoku,
            OutboundSpec::ShadowTls(_) => OutboundKind::ShadowTls,
            OutboundSpec::Hysteria2(_) => OutboundKind::Hysteria2,
            OutboundSpec::Tuic(_) => OutboundKind::Tuic,
            OutboundSpec::Nw3Vector(_) => OutboundKind::Nw3Vector,
            OutboundSpec::Wireguard(_) => OutboundKind::Wireguard,
            OutboundSpec::Reverse(_) => OutboundKind::Reverse,
            OutboundSpec::Selector(_) => OutboundKind::Selector,
            OutboundSpec::Urltest(_) => OutboundKind::Urltest,
        }
    }

    pub fn tls(&self) -> Option<&OutboundTls> {
        match &self.security {
            Some(OutboundSecurity::Tls(tls)) => Some(tls),
            _ => None,
        }
    }

    pub fn reality(&self) -> Option<&OutboundReality> {
        match &self.security {
            Some(OutboundSecurity::Reality(reality)) => Some(reality),
            _ => None,
        }
    }

    pub fn endpoint(&self) -> Option<&str> {
        match &self.spec {
            OutboundSpec::Socks5(s) => Some(&s.endpoint),
            OutboundSpec::Http(s) => Some(&s.endpoint),
            OutboundSpec::Vless(s) => Some(&s.endpoint),
            OutboundSpec::Vmess(s) => Some(&s.endpoint),
            OutboundSpec::Trojan(s) => Some(&s.endpoint),
            OutboundSpec::Shadowsocks(s) => Some(&s.endpoint),
            OutboundSpec::Anytls(s) => Some(&s.endpoint),
            OutboundSpec::Snell(s) => Some(&s.endpoint),
            OutboundSpec::Naive(s) => Some(&s.endpoint),
            OutboundSpec::TrustTunnel(s) => Some(&s.endpoint),
            OutboundSpec::Sudoku(s) => Some(&s.endpoint),
            OutboundSpec::ShadowTls(s) => Some(&s.endpoint),
            OutboundSpec::Hysteria2(s) => Some(&s.endpoint),
            OutboundSpec::Tuic(s) => Some(&s.endpoint),
            OutboundSpec::Wireguard(s) => s
                .endpoint
                .as_deref()
                .or_else(|| s.peers.first().map(|peer| peer.endpoint.as_str())),
            OutboundSpec::Direct(_)
            | OutboundSpec::Reject
            | OutboundSpec::Nw3Vector(_)
            | OutboundSpec::Reverse(_)
            | OutboundSpec::Selector(_)
            | OutboundSpec::Urltest(_) => None,
        }
    }
}
