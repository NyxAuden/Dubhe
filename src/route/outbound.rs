//! 路由出站解析、代理快照、选路结果与 `urltest` 延迟探测组。

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow, ensure};

use crate::config::{Config, Outbound, OutboundKind};
use crate::session::Target;

/// 直连出站的源地址绑定选项。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectBind {
    pub address: IpAddr,
    pub no_port: bool,
}

/// 路由目标的解析结果：静态终端出站，或运行期动态选路的 urltest 组。
#[derive(Clone, Debug)]
pub(super) enum Resolved {
    /// `reverse` 出站额外携带自身 tag，用于查找已注册的 portal 隧道；
    /// `direct` 出站可选携带源地址绑定选项。
    Static(
        OutboundKind,
        Option<Arc<ProxyOutbound>>,
        Option<Arc<str>>,
        Option<DirectBind>,
    ),
    Urltest(Arc<UrltestGroup>),
}

/// `urltest` 组的一个成员及其已解析的出站信息。
#[derive(Clone, Debug)]
pub(crate) struct UrltestMember {
    pub(crate) tag: String,
    kind: OutboundKind,
    proxy: Option<Arc<ProxyOutbound>>,
    direct_bind: Option<DirectBind>,
}

impl UrltestMember {
    /// 探测能否通过这个成员真实拨号。`reject` 与 `reverse` 没有可拨号的
    /// 终端，按 `proxy: None` 当直连会违反它们的语义。
    pub(crate) fn dialable(&self) -> bool {
        matches!(self.kind, OutboundKind::Direct) || self.kind.is_proxy()
    }

    pub(crate) fn proxy(&self) -> Option<&ProxyOutbound> {
        self.proxy.as_deref()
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
    pub(super) fn new(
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

    pub(crate) fn select(&self) -> (OutboundKind, Option<Arc<ProxyOutbound>>, Option<DirectBind>) {
        let member = &self.members[self.selected_index()];
        (member.kind, member.proxy.clone(), member.direct_bind)
    }

    pub(crate) fn update(&self, index: usize) {
        if index < self.members.len() {
            self.current.store(index, Ordering::Relaxed);
        }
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
    pub(crate) tls_connector: Option<tokio_rustls::TlsConnector>,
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
    /// 预烘焙 ALPN 的上游 TLS 连接器；避免每次拨号克隆 `ClientConfig` 与根证书池。
    pub(crate) tls_connector: Option<tokio_rustls::TlsConnector>,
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
    /// `direct` 出站的源地址绑定选项。
    pub(crate) direct_bind: Option<DirectBind>,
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

pub(super) fn resolved_select(destination: &Resolved, matched: bool) -> Selected {
    match destination {
        Resolved::Static(kind, proxy, reverse, direct_bind) => Selected {
            kind: *kind,
            proxy: proxy.clone(),
            reverse: reverse.clone(),
            direct_bind: *direct_bind,
            matched,
            resolved: None,
            permitted: None,
        },
        Resolved::Urltest(group) => {
            let (kind, proxy, direct_bind) = group.select();
            Selected {
                kind,
                proxy,
                resolved: None,
                permitted: None,
                reverse: None,
                direct_bind,
                matched,
            }
        }
    }
}

/// 把 `selector`/`urltest` 组解析到实际选择来源；终端出站直接返回自身。
///
/// `visiting` 只记录当前递归路径，共享成员不会误判为循环。
pub(super) fn resolve_outbound(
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
                    Resolved::Static(kind, proxy, _, direct_bind) => {
                        let tag = outbounds[member.as_str()].tag.clone();
                        members.push(UrltestMember {
                            tag,
                            kind,
                            proxy,
                            direct_bind,
                        });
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
            let direct_bind = match &outbound.spec {
                crate::config::OutboundSpec::Direct(direct) => {
                    direct.bind_address.map(|address| DirectBind {
                        address,
                        no_port: direct.bind_address_no_port,
                    })
                }
                _ => None,
            };
            Ok(Resolved::Static(
                kind,
                proxies.get(tag).cloned(),
                (kind == OutboundKind::Reverse).then(|| Arc::<str>::from(outbound.tag.as_str())),
                direct_bind,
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
pub(super) fn proxy_outbounds(config: &Config) -> Result<HashMap<String, Arc<ProxyOutbound>>> {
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
