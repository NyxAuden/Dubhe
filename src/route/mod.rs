use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(feature = "geo")]
use anyhow::Context;
use anyhow::{Result, anyhow, ensure};
use ipnet::IpNet;

#[cfg(feature = "geo")]
use crate::config::Rule;
use crate::config::{Config, DomainStrategy, Outbound, OutboundKind, PortRange};
use crate::session::{Host, Network, Target};

#[derive(Clone, Debug)]
pub struct Router {
    default: Resolved,
    domain_strategy: DomainStrategy,
    rules: Vec<CompiledRule>,
    urltest_groups: Vec<Arc<UrltestGroup>>,
    /// 已编译的代理出站；反向 Bridge 需要按 tag 取得与普通路由相同的实例。
    proxies: HashMap<String, Arc<ProxyOutbound>>,
}

/// 展开一条规则里的地理数据引用。
///
/// 没有配置 `geo` 段时，出现 `geosite:` 等引用会直接报错——静默跳过会让
/// 用户以为规则生效了。
#[cfg(feature = "geo")]
fn expand_geo(
    geo_data: Option<&crate::geo::GeoData>,
    rule: &Rule,
    rule_index: usize,
    budget: &mut crate::geo::ExpansionBudget,
) -> Result<crate::geo::Expanded> {
    let geo_ip_refs: Vec<String> = rule
        .ip_cidrs
        .iter()
        .filter_map(|entry| match entry {
            crate::config::IpEntry::Geo(value) => Some(value.clone()),
            crate::config::IpEntry::Cidr(_) => None,
        })
        .collect();
    let has_domain_refs = rule
        .domains
        .iter()
        .any(|value| crate::geo::code_of(value).is_some());
    if !has_domain_refs && geo_ip_refs.is_empty() {
        return Ok(crate::geo::Expanded::default());
    }
    let Some(data) = geo_data else {
        let sample = rule
            .domains
            .iter()
            .find(|value| crate::geo::code_of(value).is_some())
            .map(String::as_str)
            .or_else(|| geo_ip_refs.first().map(String::as_str))
            .unwrap_or("geosite:");
        anyhow::bail!(
            "规则引用了 {sample}，但配置里没有 geo 段；请设置 geo.geosite / geo.geoip / geo.mmdb，或改成具体值"
        );
    };
    crate::geo::expand(data, &rule.domains, &geo_ip_refs, rule_index, budget)
}

#[cfg(feature = "geo")]
fn ipnet_of(cidr: crate::geo::Cidr) -> Result<IpNet> {
    IpNet::new(cidr.addr, cidr.prefix)
        .with_context(|| format!("地理数据里的 CIDR 无效: {}/{}", cidr.addr, cidr.prefix))
}

fn canonical_cidr(net: IpNet) -> IpNet {
    // 只有完全落在 ::ffff:0:0/96 内的前缀才表示 IPv4 规则。
    if let IpNet::V6(v6) = net
        && let Some(prefix) = v6.prefix_len().checked_sub(96)
        && let Some(ip) = v6.network().to_ipv4_mapped()
    {
        return IpNet::V4(ipnet::Ipv4Net::new_assert(ip, prefix));
    }
    net
}

/// 地理展开项的运行期形态：正则在此预编译。
///
/// 真实 geosite.dat 含正则条目；每次选路重新 `Regex::new` 会在热路径上
/// 重复编译（实测 1000 次约 400 ms，预编译后约 30 μs）。
#[cfg(feature = "geo")]
#[derive(Clone, Debug)]
enum CompiledGeoDomain {
    Full(String),
    Suffix(String),
    /// 仅子域（sing-box 的 `domain_suffix: [".a.test"]` 写法）。
    Subdomain(String),
    Keyword(String),
    Regex(regex::Regex),
}

#[cfg(feature = "geo")]
impl CompiledGeoDomain {
    fn compile(item: &crate::geo::DomainMatcher) -> Result<Self> {
        Ok(match item {
            crate::geo::DomainMatcher::Full(value) => Self::Full(value.clone()),
            crate::geo::DomainMatcher::Suffix(value) => Self::Suffix(value.clone()),
            crate::geo::DomainMatcher::Subdomain(value) => Self::Subdomain(value.clone()),
            crate::geo::DomainMatcher::Keyword(value) => Self::Keyword(value.clone()),
            crate::geo::DomainMatcher::Regex(value) => Self::Regex(
                regex::Regex::new(value)
                    .map_err(|error| anyhow::anyhow!("地理数据里的正则 {value:?} 无效: {error}"))?,
            ),
        })
    }

    /// 语义与 `geo::DomainMatcher::matches` 一致。
    fn matches(&self, domain: &str) -> bool {
        match self {
            Self::Full(value) => domain == value,
            Self::Suffix(value) => matches_domain_suffix(domain, value),
            Self::Subdomain(value) => domain
                .strip_suffix(value.as_str())
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1),
            Self::Keyword(value) => domain.contains(value.as_str()),
            Self::Regex(pattern) => pattern.is_match(domain),
        }
    }
}

/// 一条规则的求值结果。
///
/// `NeedIp` 表示「目标域名尚未解析，IP 条件无法判定」。它**不参与取反**：
/// 否则 `invert` 会把「还不知道」当成「不命中」，凭空命中一条 IP 规则。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleMatch {
    Hit,
    Miss,
    NeedIp,
}

impl RuleMatch {
    /// `invert` 只交换命中与不命中；`NeedIp` 保持未知。
    fn negate(self) -> Self {
        match self {
            Self::Hit => Self::Miss,
            Self::Miss => Self::Hit,
            Self::NeedIp => Self::NeedIp,
        }
    }
}

/// IP 维度的判定结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpOutcome {
    /// 没有任何 IP 条件。
    Always,
    /// 有 IP 条件，但集合为空（例如空分类），永远不成立。
    Never,
    /// 需要目标地址才能判定。
    NeedIp,
    /// 已判定。
    Value(bool),
}

#[derive(Clone, Debug)]
struct CompiledRule {
    inbounds: Vec<String>,
    networks: Vec<Network>,
    domains: Vec<String>,
    domain_suffix: Vec<String>,
    domain_keyword: Vec<String>,
    /// 配置期已编译；非法正则在校验阶段就被拒绝。
    domain_regex: Vec<regex::Regex>,
    ip_cidrs: Vec<IpNet>,
    ip_is_private: bool,
    /// 地理数据集展开出的域名项（正则已预编译）。
    ///
    /// 与 `domains` 组成**同一个 OR 组**：它们都来自配置的 `domains` 数组，
    /// 而 Xray 的 domain 数组内部是并集。曾经把展开项独立成 AND 字段，
    /// 导致「普通域名 + geosite」同写时两者互相要求成立、任何目标都不命中。
    #[cfg(feature = "geo")]
    geo_domains: Vec<CompiledGeoDomain>,
    #[cfg(feature = "geo")]
    geo_domain_used: bool,
    #[cfg(feature = "geo")]
    mmdb_codes: Vec<String>,
    #[cfg(feature = "geo")]
    geo_ip_used: bool,
    #[cfg(feature = "geo")]
    geo: Option<std::sync::Arc<crate::geo::GeoData>>,
    ports: Vec<PortRange>,
    /// 反转本条规则的匹配结果。
    invert: bool,
    destination: Resolved,
}

/// 路由目标的解析结果：静态终端出站，或运行期动态选路的 urltest 组。
#[derive(Clone, Debug)]
enum Resolved {
    /// `reverse` 出站额外携带自身 tag，用于查找已注册的 portal 隧道。
    Static(OutboundKind, Option<Arc<ProxyOutbound>>, Option<Arc<str>>),
    Urltest(Arc<UrltestGroup>),
}

/// `urltest` 组的一个成员及其已解析的出站信息。
#[derive(Clone, Debug)]
pub(crate) struct UrltestMember {
    pub(crate) tag: String,
    kind: OutboundKind,
    proxy: Option<Arc<ProxyOutbound>>,
}

impl UrltestMember {
    /// 探测能否通过这个成员真实拨号。`reject` 与 `reverse` 没有可拨号的
    /// 终端，按 `proxy: None` 当直连会违反它们的语义。
    pub(crate) fn dialable(&self) -> bool {
        matches!(self.kind, OutboundKind::Direct) || self.kind.is_proxy()
    }
}

/// 延迟探测组：周期经各成员拨号 `probe`，选择延迟最低的成员。
///
/// 探测只建立 TCP 连接并立即关闭，不发送业务载荷；UDP 仅复用该选择结果。
#[derive(Debug)]
pub(crate) struct UrltestGroup {
    tag: String,
    members: Vec<UrltestMember>,
    probe: Target,
    interval: Duration,
    tolerance: Duration,
    timeout: Duration,
    current: AtomicUsize,
}

impl UrltestGroup {
    fn new(
        tag: String,
        spec: &crate::config::UrltestOutbound,
        members: Vec<UrltestMember>,
    ) -> Result<Self> {
        let (host, port) = crate::session::parse_endpoint(&spec.probe)
            .ok_or_else(|| anyhow!("urltest 组缺少有效 probe"))?;
        Ok(Self {
            tag,
            members,
            probe: Target { host, port },
            interval: Duration::from_millis(spec.interval_ms.unwrap_or(180_000)),
            tolerance: Duration::from_millis(spec.tolerance_ms.unwrap_or(50)),
            timeout: Duration::from_millis(spec.probe_timeout_ms.unwrap_or(2_000)),
            current: AtomicUsize::new(0),
        })
    }

    pub(crate) fn tag(&self) -> &str {
        &self.tag
    }

    pub(crate) fn members(&self) -> &[UrltestMember] {
        &self.members
    }

    pub(crate) fn probe_target(&self) -> &Target {
        &self.probe
    }

    pub(crate) fn interval(&self) -> Duration {
        self.interval
    }

    pub(crate) fn tolerance(&self) -> Duration {
        self.tolerance
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    /// 当前选中的成员下标。
    pub(crate) fn selected_index(&self) -> usize {
        self.current
            .load(Ordering::Relaxed)
            .min(self.members.len().saturating_sub(1))
    }

    pub(crate) fn select(&self) -> (OutboundKind, Option<Arc<ProxyOutbound>>) {
        let member = &self.members[self.selected_index()];
        (member.kind, member.proxy.clone())
    }

    pub(crate) fn update(&self, index: usize) {
        if index < self.members.len() {
            self.current.store(index, Ordering::Relaxed);
        }
    }
}

impl UrltestMember {
    pub(crate) fn proxy(&self) -> Option<&ProxyOutbound> {
        self.proxy.as_deref()
    }
}

/// 已准备好的 XHTTP `download_settings` 独立下行目标与安全层。
#[derive(Clone)]
#[cfg_attr(not(feature = "transport-http"), allow(dead_code))]
pub(crate) struct XhttpDownloadPrepared {
    pub endpoint: Target,
    pub http_version: crate::config::OutboundHttpVersion,
    pub path: String,
    pub host: String,
    pub headers: std::collections::BTreeMap<String, String>,
    pub x_padding: Option<crate::config::XhttpPadding>,
    pub tls: Option<Arc<crate::tls::ClientTls>>,
    pub reality: Option<Arc<crate::tls::reality_client::RealityClient>>,
    #[cfg(feature = "quic")]
    pub quic: Option<Arc<crate::transport::v2ray_quic_client::ClientPrepared>>,
}

/// 已解析的上游代理出站。认证信息与协议专属状态由 `driver` 自持并脱敏。
#[derive(Clone)]
pub struct ProxyOutbound {
    pub kind: OutboundKind,
    pub endpoint: Target,
    /// 已校验的传输参数；HTTP 包装与 UDP 底层承载分别接线。
    pub transport: Option<crate::config::OutboundTransport>,
    /// XHTTP `download_settings` 独立下行配置（可选）。
    pub(crate) xhttp_download: Option<Arc<XhttpDownloadPrepared>>,
    #[cfg(feature = "transport-kcp")]
    pub(crate) kcp: Option<Arc<crate::transport::kcp_client::Client>>,
    #[cfg(feature = "quic")]
    pub(crate) quic: Option<Arc<crate::transport::v2ray_quic_client::ClientPrepared>>,
    /// 到上游的 TLS；配置在启动时构建，连接只克隆 `Arc`。
    pub tls: Option<Arc<crate::tls::ClientTls>>,
    /// REALITY 客户端；与 `tls` 互斥。
    pub(crate) reality: Option<Arc<crate::tls::reality_client::RealityClient>>,
    /// 链式出站的上一跳；先经它建立到本跳的连接。
    pub via: Option<Arc<ProxyOutbound>>,
    /// 协议专属出站驱动（自持凭据、连接池与客户端状态）。
    pub(crate) driver: Arc<dyn crate::plugin::OutboundDriver>,
}

impl ProxyOutbound {
    pub(crate) fn driver<T: 'static>(&self) -> Option<&T> {
        self.driver.as_any().downcast_ref::<T>()
    }
}

impl PartialEq for ProxyOutbound {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.endpoint == other.endpoint
            && self.transport == other.transport
            && match (&self.xhttp_download, &other.xhttp_download) {
                (None, None) => true,
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
            && {
                #[cfg(feature = "transport-kcp")]
                {
                    match (&self.kcp, &other.kcp) {
                        (None, None) => true,
                        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                        _ => false,
                    }
                }
                #[cfg(not(feature = "transport-kcp"))]
                {
                    true
                }
            }
            && {
                #[cfg(feature = "quic")]
                {
                    match (&self.quic, &other.quic) {
                        (None, None) => true,
                        (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                        _ => false,
                    }
                }
                #[cfg(not(feature = "quic"))]
                {
                    true
                }
            }
            && match (&self.tls, &other.tls) {
                (None, None) => true,
                // 同一出站共享同一个 ClientTls；不同出站即使参数相同也不混用。
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
            && match (&self.reality, &other.reality) {
                (None, None) => true,
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
            && match (&self.via, &other.via) {
                (None, None) => true,
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
            && Arc::ptr_eq(&self.driver, &other.driver)
    }
}

impl Eq for ProxyOutbound {}

impl fmt::Debug for ProxyOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyOutbound")
            .field("kind", &self.kind)
            .field("endpoint", &self.endpoint)
            .field("xhttp_download", &self.xhttp_download.is_some())
            .field("tls", &self.tls.is_some())
            .field("reality", &self.reality.is_some())
            .field("kcp", &{
                #[cfg(feature = "transport-kcp")]
                {
                    self.kcp.is_some()
                }
                #[cfg(not(feature = "transport-kcp"))]
                {
                    false
                }
            })
            .field("quic", &{
                #[cfg(feature = "quic")]
                {
                    self.quic.is_some()
                }
                #[cfg(not(feature = "quic"))]
                {
                    false
                }
            })
            .field("chained", &self.via.is_some())
            .field("driver", &self.driver)
            .finish()
    }
}

/// 路由选择结果：类型与可选的上游代理。
///
/// 出站组可能在两次选择之间切换成员，因此结果持有 `Arc` 快照而不是借用
/// `Router`。
#[derive(Clone, Debug)]
pub struct Selected {
    pub kind: OutboundKind,
    pub proxy: Option<Arc<ProxyOutbound>>,
    /// `reverse` 出站的 tag；其他出站为 `None`。
    pub(crate) reverse: Option<Arc<str>>,
    /// 是否由规则命中，而非回落到默认出站。
    pub(crate) matched: bool,
    /// 为判定 IP 规则而解析出的地址集合。
    ///
    /// 直连拨号**必须**复用它：若再解析一次，DNS 轮询或故障切换可能返回
    /// 不同地址，规则检查过的集合就不再等于实际连接的目标。
    pub(crate) resolved: Option<Vec<std::net::SocketAddr>>,
    /// 按整组地址选路后、逐地址复核所得的允许集。
    /// `None` 表示无需筛选，空集表示没有地址通过复核。
    pub(crate) permitted: Option<Vec<std::net::IpAddr>>,
}

impl Selected {
    /// 规则判定阶段已经解析出的地址（若有）。
    ///
    /// 这不是允许集合，不能直接供拨号使用。
    pub fn resolved_addresses(&self) -> Option<&[std::net::SocketAddr]> {
        self.resolved.as_deref()
    }

    pub(crate) fn allows_cached_peer(&self, peer: std::net::SocketAddr) -> bool {
        self.allows_direct_ip(peer.ip())
            && self
                .resolved
                .as_ref()
                .is_none_or(|addresses| addresses.contains(&peer))
    }

    pub(crate) fn allows_direct_ip(&self, ip: IpAddr) -> bool {
        !ip.to_canonical().is_unspecified()
            && self.permitted.as_ref().is_none_or(|ips| ips.contains(&ip))
    }

    /// 实际允许拨号的地址：解析结果再按逐地址复核结果过滤。
    ///
    /// 规则命中用 `any`（任一地址满足即可），但**拨号只能尝试满足条件的
    /// 地址**。返回 `None` 表示没有可用于直连的地址（无解析结果，或全部
    /// 不满足条件——后者应当拒绝，不能退回「全部尝试」）。
    pub fn dial_addresses(&self) -> Option<Vec<std::net::SocketAddr>> {
        let allowed: Vec<_> = self
            .resolved
            .as_ref()?
            .iter()
            .copied()
            .filter(|address| self.allows_direct_ip(address.ip()))
            .collect();
        (!allowed.is_empty()).then_some(allowed)
    }

    pub fn udp_proxied(&self) -> std::io::Result<bool> {
        if self.reverse.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "该 UDP 路径不支持 reverse 出站",
            ));
        }
        Ok(self.proxy.is_some())
    }
}

impl Router {
    pub fn new(config: &Config) -> Result<Self> {
        // 也校验由库调用方直接构造或修改的配置，保证默认出站一定存在。
        config.validate()?;
        let outbounds: HashMap<&str, &Outbound> = config
            .outbounds
            .iter()
            .map(|outbound| (outbound.tag.as_str(), outbound))
            .collect();
        let proxies = proxy_outbounds(config)?;
        let mut groups: HashMap<String, Arc<UrltestGroup>> = HashMap::new();
        let mut resolve = |tag: &str| {
            resolve_outbound(tag, &outbounds, &proxies, &mut groups, &mut HashSet::new())
        };
        // 数据集只加载一次，由所有规则共享（Arc）。
        #[cfg(feature = "geo")]
        let geo_data = match config.geo.as_ref() {
            Some(geo) => Some(std::sync::Arc::new(crate::geo::load(geo)?)),
            None => None,
        };
        #[cfg(not(feature = "geo"))]
        if config.geo.is_some() {
            anyhow::bail!("当前构建未启用 geo 功能（编译时需启用 --features geo）");
        }
        #[cfg(feature = "geo")]
        let mut expansion = crate::geo::ExpansionBudget::default();
        let rules = config
            .route
            .rules
            .iter()
            .enumerate()
            .map(|(rule_index, rule)| {
                let destination = resolve(&rule.outbound)?;
                #[cfg(not(feature = "geo"))]
                {
                    let _ = rule_index;
                    let has_geo_domain = rule
                        .domains
                        .iter()
                        .any(|value| dubhe_core::geo_config::code_of(value).is_some());
                    let has_geo_ip = rule
                        .ip_cidrs
                        .iter()
                        .any(|entry| matches!(entry, crate::config::IpEntry::Geo(_)));
                    if has_geo_domain || has_geo_ip {
                        anyhow::bail!(
                            "规则引用了地理数据集，但当前构建未启用 geo 功能（编译时需启用 --features geo）"
                        );
                    }
                }
                // `geosite:` / `geoip:` 在此展开成具体项；`mmdb:` 留到运行期。
                #[cfg(feature = "geo")]
                let expanded = expand_geo(geo_data.as_deref(), rule, rule_index, &mut expansion)?;
                let domains: Vec<String> = rule
                    .domains
                    .iter()
                    .filter(|value| dubhe_core::geo_config::code_of(value).is_none())
                    .map(|domain| normalize_domain(domain))
                    .collect();
                let domain_suffix: Vec<String> = rule
                    .domain_suffix
                    .iter()
                    .map(|suffix| normalize_domain(suffix))
                    .collect();
                let domain_keyword: Vec<String> = rule
                    .domain_keyword
                    .iter()
                    .map(|keyword| keyword.to_ascii_lowercase())
                    .collect();
                let domain_regex: Vec<regex::Regex> = rule
                    .domain_regex
                    .iter()
                    .map(|pattern| {
                        regex::Regex::new(pattern).map_err(|error| {
                            anyhow::anyhow!("route.rules 的 domain_regex {pattern:?} 无效: {error}")
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                // 展开项的域名与 `domains` 属于同一个 OR 组（都来自配置的
                // `domains` 数组）；正则在这里预编译一次。
                #[cfg(feature = "geo")]
                let geo_domains = expanded
                    .domains
                    .iter()
                    .map(CompiledGeoDomain::compile)
                    .collect::<Result<Vec<_>>>()?;
                #[cfg_attr(not(feature = "geo"), allow(unused_mut))]
                let mut ip_cidrs: Vec<IpNet> = rule
                    .ip_cidrs
                    .iter()
                    .filter_map(|entry| match entry {
                        crate::config::IpEntry::Cidr(net) => Some(canonical_cidr(*net)),
                        crate::config::IpEntry::Geo(_) => None,
                    })
                    .collect();
                #[cfg(feature = "geo")]
                for cidr in expanded.ips {
                    ip_cidrs.push(canonical_cidr(ipnet_of(cidr)?));
                }
                Ok(CompiledRule {
                    inbounds: rule.inbounds.clone(),
                    networks: rule.networks.clone(),
                    domains,
                    domain_suffix,
                    domain_keyword,
                    domain_regex,
                    ip_cidrs,
                    ip_is_private: rule.ip_is_private,
                    #[cfg(feature = "geo")]
                    geo_domains,
                    #[cfg(feature = "geo")]
                    geo_domain_used: expanded.domain_used,
                    #[cfg(feature = "geo")]
                    mmdb_codes: expanded.mmdb_codes,
                    #[cfg(feature = "geo")]
                    geo_ip_used: expanded.ip_used,
                    #[cfg(feature = "geo")]
                    geo: geo_data.clone(),
                    ports: rule.ports.clone(),
                    invert: rule.invert,
                    destination,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let default = resolve(&config.route.default)?;
        let mut urltest_groups: Vec<_> = groups.into_values().collect();
        urltest_groups.sort_by(|left, right| left.tag().cmp(right.tag()));
        // 仅保存匹配条件及已解析的出站类型，不保存入口用户或密码。
        Ok(Self {
            default,
            domain_strategy: config.route.domain_strategy,
            rules,
            urltest_groups,
            proxies,
        })
    }

    /// 按 tag 取得已编译的代理出站；仅用于反向 Bridge 等主动拨号角色。
    #[cfg_attr(not(any(feature = "vless", feature = "vmess")), allow(dead_code))]
    pub(crate) fn proxy_by_tag(&self, tag: &str) -> Option<Arc<ProxyOutbound>> {
        self.proxies.get(tag).cloned()
    }

    /// 运行时仍可能保留旧Context快照；热替换必须显式停止其空闲出站池。
    pub(crate) fn close_outbound_pools(&self) {
        for proxy in self.proxies.values() {
            proxy.driver.close_pools();
        }
    }

    pub fn select(&self, inbound: &str, network: Network, target: &Target) -> OutboundKind {
        self.select_outbound(inbound, network, target).kind
    }

    /// 返回完整选择结果；上游代理的出站额外带上握手所需信息。
    pub fn select_outbound(&self, inbound: &str, network: Network, target: &Target) -> Selected {
        self.select_with(inbound, network, target, None)
    }

    /// 解析后 IP 规则使用的选择入口；`resolved` 是域名目标的解析结果。
    pub(crate) fn select_with(
        &self,
        inbound: &str,
        network: Network,
        target: &Target,
        resolved: Option<&[IpAddr]>,
    ) -> Selected {
        let literal = match target.host {
            Host::Ip(ip) => Some([ip]),
            Host::Domain(_) => None,
        };
        self.select_for_target(
            inbound,
            network,
            target,
            target.port,
            literal.as_ref().map(|ips| ips.as_slice()).or(resolved),
        )
    }

    pub(crate) fn select_for_target(
        &self,
        inbound: &str,
        network: Network,
        route: &Target,
        port: u16,
        ips: Option<&[IpAddr]>,
    ) -> Selected {
        let domain = match &route.host {
            Host::Domain(domain) => Some(normalize_domain(domain)),
            Host::Ip(_) => None,
        };
        let first_match = |ips: Option<&[IpAddr]>| {
            self.rules.iter().position(|rule| {
                rule.evaluate(inbound, network, port, domain.as_deref(), ips) == RuleMatch::Hit
            })
        };
        let matched = first_match(ips);
        let destination = matched.map_or(&self.default, |index| &self.rules[index].destination);
        let mut selected = resolved_select(destination, matched.is_some());
        // 保留整组地址的选路结果；每个直连地址还必须独立命中同一规则（或同一默认）。
        if let Some(addresses) = ips.filter(|ips| ips.len() > 1)
            && self.rules.iter().any(|rule| {
                rule.evaluate(inbound, network, port, domain.as_deref(), None) == RuleMatch::NeedIp
            })
        {
            selected.permitted = Some(
                addresses
                    .iter()
                    .copied()
                    .filter(|ip| first_match(Some(std::slice::from_ref(ip))) == matched)
                    .collect(),
            );
        }
        selected
    }

    /// 参与本路由器选路的 urltest 组；未引用的组不会探测。
    pub(crate) fn urltest_groups(&self) -> &[Arc<UrltestGroup>] {
        &self.urltest_groups
    }

    /// 该目标是否可能命中带 IP CIDR 的规则。
    ///
    /// 仅检查除 `ip_cidrs` 外的全部条件；用于避免对不可能影响结果的域名
    /// 发起无意义的 DNS 查询。
    pub(crate) fn has_ip_candidates(
        &self,
        inbound: &str,
        network: Network,
        target: &Target,
        port: u16,
    ) -> bool {
        let domain = match &target.host {
            Host::Domain(domain) => Some(normalize_domain(domain)),
            Host::Ip(_) => None,
        };
        // 复用同一求值函数：只有真的因为缺地址而无法判定的规则才值得解析。
        self.rules.iter().any(|rule| {
            rule.evaluate(inbound, network, port, domain.as_deref(), None) == RuleMatch::NeedIp
        })
    }

    /// 域名目标的 IP 规则匹配策略。
    pub(crate) fn domain_strategy(&self) -> DomainStrategy {
        self.domain_strategy
    }
}

fn resolved_select(destination: &Resolved, matched: bool) -> Selected {
    match destination {
        Resolved::Static(kind, proxy, reverse) => Selected {
            kind: *kind,
            proxy: proxy.clone(),
            reverse: reverse.clone(),
            matched,
            resolved: None,
            permitted: None,
        },
        Resolved::Urltest(group) => {
            let (kind, proxy) = group.select();
            Selected {
                kind,
                proxy,
                resolved: None,
                permitted: None,
                reverse: None,
                matched,
            }
        }
    }
}

/// 把 `selector`/`urltest` 组解析到实际选择来源；终端出站直接返回自身。
///
/// `visiting` 只记录当前递归路径，共享成员不会误判为循环。
fn resolve_outbound(
    tag: &str,
    outbounds: &HashMap<&str, &Outbound>,
    proxies: &HashMap<String, Arc<ProxyOutbound>>,
    groups: &mut HashMap<String, Arc<UrltestGroup>>,
    visiting: &mut HashSet<String>,
) -> Result<Resolved> {
    if let Some(group) = groups.get(tag) {
        return Ok(Resolved::Urltest(group.clone()));
    }
    let outbound = outbounds
        .get(tag)
        .copied()
        .ok_or_else(|| anyhow!("路由引用了不存在的出站"))?;
    match &outbound.spec {
        crate::config::OutboundSpec::Selector(selector) => {
            if !visiting.insert(tag.to_owned()) {
                return Err(anyhow!("outbounds 的 selector/urltest 存在循环引用"));
            }
            let member = selector
                .default
                .as_deref()
                .or_else(|| selector.outbounds.first().map(String::as_str))
                .ok_or_else(|| anyhow!("selector 组没有成员"))?;
            let resolved = resolve_outbound(member, outbounds, proxies, groups, visiting);
            visiting.remove(tag);
            resolved
        }
        crate::config::OutboundSpec::Urltest(urltest) => {
            if !visiting.insert(tag.to_owned()) {
                return Err(anyhow!("outbounds 的 selector/urltest 存在循环引用"));
            }
            let mut members = Vec::with_capacity(urltest.outbounds.len());
            for member in &urltest.outbounds {
                match resolve_outbound(member, outbounds, proxies, groups, visiting)? {
                    Resolved::Static(kind, proxy, _) => {
                        let tag = outbounds[member.as_str()].tag.clone();
                        members.push(UrltestMember { tag, kind, proxy });
                    }
                    // 嵌套 urltest 已在配置校验阶段拒绝；直接构造的配置这里也
                    // 失败关闭，避免探测与选路语义变成两跳。
                    Resolved::Urltest(_) => {
                        return Err(anyhow!("urltest 组的成员不得再是 urltest"));
                    }
                }
            }
            let group = Arc::new(UrltestGroup::new(outbound.tag.clone(), urltest, members)?);
            visiting.remove(tag);
            groups.insert(tag.to_owned(), group.clone());
            Ok(Resolved::Urltest(group))
        }
        _ => {
            let kind = outbound.kind();
            Ok(Resolved::Static(
                kind,
                proxies.get(tag).cloned(),
                (kind == OutboundKind::Reverse).then(|| Arc::<str>::from(outbound.tag.as_str())),
            ))
        }
    }
}

/// 启动前检查所有出站的可加载性，包括未参与路由的 TLS 信任锚。
pub fn check_outbounds(config: &Config) -> Result<()> {
    proxy_outbounds(config).map(|_| ())
}

/// 构建所有上游代理出站及其 `via` 链。
///
/// 循环引用与非法引用已由 `Config::validate` 拒绝；这里仍用 `visiting`
/// 防御直接构造的配置，避免递归无界。
fn proxy_outbounds(config: &Config) -> Result<HashMap<String, Arc<ProxyOutbound>>> {
    let by_tag: HashMap<&str, &Outbound> = config
        .outbounds
        .iter()
        .map(|outbound| (outbound.tag.as_str(), outbound))
        .collect();
    let mut cache = HashMap::new();
    for outbound in &config.outbounds {
        if outbound.kind().is_proxy() {
            build_proxy(
                outbound.tag.as_str(),
                &by_tag,
                &mut cache,
                &mut HashSet::new(),
            )?;
        }
    }
    Ok(cache)
}

fn build_proxy(
    tag: &str,
    by_tag: &HashMap<&str, &Outbound>,
    cache: &mut HashMap<String, Arc<ProxyOutbound>>,
    visiting: &mut HashSet<String>,
) -> Result<Arc<ProxyOutbound>> {
    if let Some(proxy) = cache.get(tag) {
        return Ok(proxy.clone());
    }
    ensure!(visiting.insert(tag.to_owned()), "出站 via 存在循环引用");
    let outbound = by_tag
        .get(tag)
        .copied()
        .ok_or_else(|| anyhow!("引用了不存在的出站"))?;
    let via = match &outbound.via {
        Some(via) => Some(build_proxy(via, by_tag, cache, visiting)?),
        None => None,
    };
    let proxy = crate::outbound::drivers::build_proxy(outbound, via)?;
    visiting.remove(tag);
    cache.insert(tag.to_owned(), proxy.clone());
    Ok(proxy)
}

/// 去掉内部 relay 前缀，还原为配置里可见的入口 tag。
///
/// NW3 的 `out=direct` 经内部 SOCKS5 进入控制面，那条连接的 `inbound`
/// 是 `__nw3_relay:<原 tag>`。规则里写的是原 tag，因此匹配前先归一化；
/// 否则 `inbounds: ["nw3-in"]` 对 NW3 流量永远不成立。
fn inbound_tag(inbound: &str) -> &str {
    inbound
        .strip_prefix(crate::runtime::NW3_RELAY_PREFIX)
        .unwrap_or(inbound)
}

impl CompiledRule {
    fn evaluate(
        &self,
        inbound: &str,
        network: Network,
        port: u16,
        domain: Option<&str>,
        resolved: Option<&[IpAddr]>,
    ) -> RuleMatch {
        // 基础条件不成立时，**取反仍然要生效**：端口不符已经足以确定
        // 「这条规则不匹配」，取反后就应当是命中，且不需要地址证据。
        let result = if self.matches_base(inbound, network, port, domain) {
            match self.ip_outcome(resolved) {
                IpOutcome::Always => RuleMatch::Hit,
                IpOutcome::Never => RuleMatch::Miss,
                IpOutcome::NeedIp => RuleMatch::NeedIp,
                IpOutcome::Value(true) => RuleMatch::Hit,
                IpOutcome::Value(false) => RuleMatch::Miss,
            }
        } else {
            RuleMatch::Miss
        };
        // invert 只翻转本条规则，不影响其它规则；未知保持未知。
        if self.invert { result.negate() } else { result }
    }

    /// 判定 IP 维度。
    ///
    /// 设计要点：
    /// - **同一个候选 IP** 必须同时满足 `ip_is_private` 与 CIDR/mmdb 组，
    ///   不能两个条件各自由不同地址满足（否则「命中」没有可指认的依据）。
    /// - 域名未解析时返回 `NeedIp`，交由调用方决定是否解析；
    ///   它不会在 `invert` 下变成命中。
    fn has_mmdb_codes(&self) -> bool {
        #[cfg(feature = "geo")]
        {
            !self.mmdb_codes.is_empty()
        }
        #[cfg(not(feature = "geo"))]
        {
            false
        }
    }

    fn has_geo_ip_used(&self) -> bool {
        #[cfg(feature = "geo")]
        {
            self.geo_ip_used
        }
        #[cfg(not(feature = "geo"))]
        {
            false
        }
    }

    fn has_geo_domains(&self) -> bool {
        #[cfg(feature = "geo")]
        {
            !self.geo_domains.is_empty()
        }
        #[cfg(not(feature = "geo"))]
        {
            false
        }
    }

    fn has_geo_domain_used(&self) -> bool {
        #[cfg(feature = "geo")]
        {
            self.geo_domain_used
        }
        #[cfg(not(feature = "geo"))]
        {
            false
        }
    }

    fn geo_domain_hit(&self, domain: &str) -> bool {
        #[cfg(feature = "geo")]
        {
            self.geo_domains.iter().any(|item| item.matches(domain))
        }
        #[cfg(not(feature = "geo"))]
        {
            let _ = domain;
            false
        }
    }

    fn ip_outcome(&self, resolved: Option<&[IpAddr]>) -> IpOutcome {
        let has_group = !self.ip_cidrs.is_empty() || self.has_mmdb_codes();
        if !self.ip_is_private && !has_group {
            // 完全没有 IP 条件；但如果引用过地理集合且展开为空，
            // 那是「有条件且永远不成立」，不能当成「没有条件」。
            return if self.has_geo_ip_used() {
                IpOutcome::Never
            } else {
                IpOutcome::Always
            };
        }
        if self.has_geo_ip_used() && !has_group {
            return IpOutcome::Never;
        }
        match resolved {
            Some(addresses) if !addresses.is_empty() => {
                IpOutcome::Value(addresses.iter().any(|ip| self.permits_ip(*ip)))
            }
            _ => IpOutcome::NeedIp,
        }
    }

    /// 单个地址是否满足本规则的 IP 条件；`invert` 在整条规则上处理。
    fn permits_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        let has_group =
            !self.ip_cidrs.is_empty() || self.has_mmdb_codes() || self.has_geo_ip_used();
        (!self.ip_is_private || is_private_ip(&ip))
            && (!has_group
                || self.ip_cidrs.iter().any(|cidr| cidr.contains(&ip))
                || self.mmdb_hit(ip))
    }

    fn mmdb_hit(&self, ip: IpAddr) -> bool {
        #[cfg(feature = "geo")]
        {
            let Some(geo) = self.geo.as_deref() else {
                return false;
            };
            self.mmdb_codes
                .iter()
                .any(|code| geo.mmdb_matches(code, ip) == Some(true))
        }
        #[cfg(not(feature = "geo"))]
        {
            let _ = ip;
            false
        }
    }

    /// 除 `ip_cidrs` 外的全部条件。
    fn matches_base(
        &self,
        inbound: &str,
        network: Network,
        port: u16,
        domain: Option<&str>,
    ) -> bool {
        // 空字段不限制；不同字段取交集，同字段的多个值取并集。
        (self.inbounds.is_empty()
            || self.inbounds.iter().any(|tag| tag == inbound_tag(inbound)))
            && (self.networks.is_empty() || self.networks.contains(&network))
            // `domains` 与地理展开项是同一个 OR 组：两者都来自配置的
            // `domains` 数组，而 Xray 的 domain 数组内部是并集。
            && if self.domains.is_empty() && !self.has_geo_domains() {
                // 配了 geo 却展开为空（例如空分类）时，必须视为「永不匹配」，
                // 不能退化成「没有条件」。
                !self.has_geo_domain_used()
            } else {
                domain.is_some_and(|domain| {
                    self.domains.iter().any(|item| item == domain) || self.geo_domain_hit(domain)
                })
            }
            && (self.domain_suffix.is_empty()
                || domain.is_some_and(|domain| {
                    self.domain_suffix
                        .iter()
                        .any(|suffix| matches_domain_suffix(domain, suffix))
                }))
            && (self.domain_keyword.is_empty()
                || domain.is_some_and(|domain| {
                    self.domain_keyword
                        .iter()
                        .any(|keyword| domain.contains(keyword.as_str()))
                }))
            && (self.domain_regex.is_empty()
                || domain.is_some_and(|domain| {
                    self.domain_regex
                        .iter()
                        .any(|pattern| pattern.is_match(domain))
                }))
            && (self.ports.is_empty()
                || self
                    .ports
                    .iter()
                    .any(|range| (range.start..=range.end).contains(&port)))
    }
}

/// 非公网地址，与 sing-box v1.14.4 的 `!N.IsPublicAddr` 逐条对齐，其定义是：
/// `IsPrivate || IsLoopback || IsMulticast || IsLinkLocalUnicast ||
/// IsInterfaceLocalMulticast || IsUnspecified`。
///
/// 因此**不包含** CGNAT 100.64.0.0/10（Go `netip.IsPrivate` 只认 RFC1918 与
/// fc00::/7），也不包含 IPv4 广播地址。不要凭直觉扩充这个集合。
pub(crate) fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_multicast() || v6.is_unspecified()
                // fc00::/7：Go IsPrivate 的 IPv6 部分
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                // fe80::/10：Go IsLinkLocalUnicast
                || (v6.segments()[0] & 0xffc0) == 0xfe80
            // ff01::/16：Go IsInterfaceLocalMulticast（被 is_multicast 覆盖）
        }
    }
}

pub(crate) fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

/// 域名后缀匹配：`example.com` 与 `.example.com` 都匹配自身及子域名，
/// 但不会把 `badexample.com` 误判为后缀命中。
pub(crate) fn matches_domain_suffix(domain: &str, suffix: &str) -> bool {
    let core = suffix.trim_start_matches('.');
    !core.is_empty()
        && (domain == core
            || domain
                .strip_suffix(core)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

#[cfg(test)]
mod tests;
