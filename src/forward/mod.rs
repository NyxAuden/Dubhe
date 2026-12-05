use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{Config, DomainStrategy, Limits, OutboundKind, SniffKind, SniffingPolicy},
    connections::{Connection, Registry},
    dns::Dns,
    extensions::{BudgetPool, Extensions},
    route::{ProxyOutbound, Router, Selected, UrltestGroup},
    session::{Host, Network, Target},
    telemetry::{Counted, Gauge, Stats},
};

#[cfg(target_os = "linux")]
mod splice;

/// XHTTP 各会话认证前排队负载的进程级共享预算名称。
pub const XHTTP_BYTES_BUDGET: &str = "xhttp_bytes";

/// VLESS Encryption 服务端状态表（挂载于 `Context::extensions`）。
#[derive(Default)]
#[cfg(feature = "vless")]
struct VlessEncryptionRegistry(
    std::collections::HashMap<String, Arc<crate::transport::vless_encryption::Prepared>>,
);

#[derive(Debug)]
struct RouteRejected(&'static str);
impl std::fmt::Display for RouteRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for RouteRejected {}

/// 是否为协议层认证失败。
///
/// VLESS / VMess / Trojan 的认证失败统一用 `PermissionDenied`
/// （见 `src/protocol/vless.rs:123`、`vmess/header.rs:97`、`trojan.rs:49`）。
/// 用于在多路复用入口（gRPC、V2Ray HTTP H2、V2Ray QUIC）里补计数，
/// 这些路径此前用 `let _` 吞掉 dispatch 错误，认证失败完全不可见。
#[cfg_attr(not(feature = "vless"), allow(dead_code))]
pub(crate) fn is_authentication_failure(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::PermissionDenied
}

pub(crate) fn is_route_rejection(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<RouteRejected>())
}

/// 允许连接处理器按需读取当前 `Context` 的共享槽。
///
/// 只有不改变监听器的配置才会热替换该槽；已建立的连接继续持有其握手时的
/// `Arc<Context>` 快照。
#[derive(Default)]
pub(crate) struct SharedContext(std::sync::RwLock<Option<Arc<Context>>>);

impl SharedContext {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn current(&self) -> Option<Arc<Context>> {
        self.0
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    #[allow(dead_code)]
    pub(crate) fn snapshot_or(&self, fallback: &Arc<Context>) -> Arc<Context> {
        self.current().unwrap_or_else(|| fallback.clone())
    }

    pub(crate) fn replace(&self, context: Arc<Context>) {
        *self.0.write().unwrap_or_else(|error| error.into_inner()) = Some(context);
    }

    pub(crate) fn take(&self) -> Option<Arc<Context>> {
        self.0
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .take()
    }
}

/// 对 `tokio_util::task::TaskTracker` 的类型擦除封装。
///
/// 统一在 `spawn` / `track_future` 处把异步闭包擦除为 `BoxFuture`，避免全仓 600+ 个
/// 不同匿名 `Future` 各自单态化一套 `TrackedFuture<F>` 与 Tokio 任务状态机桩。
#[derive(Clone, Debug, Default)]
pub struct TaskTracker(tokio_util::task::TaskTracker);

impl TaskTracker {
    pub fn new() -> Self {
        Self(tokio_util::task::TaskTracker::new())
    }

    pub fn spawn<F>(&self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let boxed: dubhe_core::stream::BoxFuture<'static, F::Output> = Box::pin(future);
        self.0.spawn(boxed)
    }

    pub fn track_future<'a, F>(
        &self,
        future: F,
    ) -> tokio_util::task::task_tracker::TrackedFuture<dubhe_core::stream::BoxFuture<'a, F::Output>>
    where
        F: std::future::Future + Send + 'a,
    {
        let boxed: dubhe_core::stream::BoxFuture<'a, F::Output> = Box::pin(future);
        self.0.track_future(boxed)
    }

    pub fn close(&self) -> bool {
        self.0.close()
    }

    pub async fn wait(&self) {
        self.0.wait().await
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[allow(dead_code)]
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}

pub struct Context {
    pub limits: Limits,
    pub router: Router,
    pub dns: Dns,
    pub stats: Arc<Stats>,
    pub udp_slots: Arc<Semaphore>,
    pub udp_bytes: Arc<Semaphore>,
    /// 进程级命名预算池（如 XHTTP 认证前排队字节预算），跨热重载持久共享。
    pub budgets: BudgetPool,
    /// 类型安全的协议/服务运行时扩展槽（如 reverse portal、VLESS Encryption 状态）。
    pub extensions: Extensions,
    pub children: TaskTracker,
    /// 跨热重载共享的出站后台资源停机信号，先取消再等children。
    pub(crate) outbound_stop: CancellationToken,
    /// 本实例的停机信号：反向 Portal 的载体任务必须能在这里被唤醒，
    /// 不能只依赖对端断开。
    pub(crate) shutdown: CancellationToken,
    pub(crate) sniff: Option<SniffPolicy>,
    pub(crate) connections: Arc<Registry>,
}

/// 流式入站首包嗅探策略的运行期副本。
///
/// 配置期已校验范围与入口引用；这里只保留判定所需的最小状态。
#[derive(Clone)]
pub(crate) struct SniffPolicy {
    inbounds: Vec<String>,
    dest_override: Vec<SniffKind>,
    route_only: bool,
    timeout: Duration,
}

impl SniffPolicy {
    fn new(policy: &SniffingPolicy) -> Option<Self> {
        policy.enabled.then(|| Self {
            inbounds: policy.inbounds.clone(),
            dest_override: policy.dest_override.clone(),
            route_only: policy.route_only,
            timeout: Duration::from_millis(policy.timeout_ms),
        })
    }

    fn applies(&self, inbound: &str) -> bool {
        self.inbounds.is_empty() || self.inbounds.iter().any(|tag| tag == inbound)
    }

    pub(crate) fn timeout(&self) -> Duration {
        self.timeout
    }

    /// 该协议是否允许把嗅探域名作为拨号目标。
    pub(crate) fn overrides(&self, kind: SniffKind) -> bool {
        !self.route_only && self.dest_override.contains(&kind)
    }
}

/// 对已读入的 Mux.Cool 子流首包做嗅探的结果。
///
/// 与流式入站的 `sniff_route` 语义一致；区别只在
/// 子流首包来自 Mux 数据帧，调用方需要自行累积并在拨号后回放这些字节。
#[derive(Debug, PartialEq, Eq)]
pub enum PayloadSniff {
    /// 该入站未启用嗅探。
    Disabled,
    /// 当前缓冲区不足以判定，调用方可以继续累积。
    NeedMore,
    /// 不是可识别的 TLS ClientHello / HTTP/1.1 请求，或超过观察上限。
    Invalid,
    /// 已识别域名；`route` 用于选路，`dial` 仅在 `dest_override` 允许时改写。
    Detected { route: Target, dial: Target },
}

/// 与子任务共享的内部额度租约。RPC/关联创建它并在每个spawn出的reader/mapping
/// 中持有克隆；最后一个持有者释放时才归还许可与计量，避免子任务仍活时提前
/// 收回RPC额度。全局`children`跟踪器仍独立负责停机时等待任务。
#[derive(Clone, Default)]
pub struct Lease(
    // 字段只为持有共享所有权，不读取内容。
    #[allow(dead_code)] Option<Arc<dyn std::any::Any + Send + Sync>>,
);
impl Lease {
    pub fn new<T: Send + Sync + 'static>(value: T) -> Self {
        Self(Some(Arc::new(value)))
    }
}

#[cfg(feature = "vless")]
fn prepare_vless_encryption(
    config: &Config,
) -> anyhow::Result<
    std::collections::HashMap<String, Arc<crate::transport::vless_encryption::Prepared>>,
> {
    let mut prepared = std::collections::HashMap::new();
    for inbound in &config.inbounds {
        let Some(value) = inbound.decryption() else {
            continue;
        };
        let Some(decryption) = crate::config::vless_encryption::parse(value)? else {
            continue;
        };
        let state = crate::transport::vless_encryption::Prepared::new(
            &decryption,
            config.limits.max_replay_entries,
        )
        .map_err(|error| {
            anyhow::anyhow!("入口 {} VLESS Encryption 配置无效: {error}", inbound.tag())
        })?;
        prepared.insert(inbound.tag().to_owned(), Arc::new(state));
    }
    Ok(prepared)
}

fn prepare_extensions(config: &Config) -> anyhow::Result<Extensions> {
    let extensions = Extensions::new();
    #[cfg(any(feature = "vless", feature = "vmess"))]
    extensions.insert(Arc::new(crate::reverse::Registry::new(config)?));
    #[cfg(feature = "vless")]
    {
        let vless_encryption = prepare_vless_encryption(config)?;
        if !vless_encryption.is_empty() {
            extensions.insert(Arc::new(VlessEncryptionRegistry(vless_encryption)));
        }
    }
    #[cfg(not(any(feature = "vless", feature = "vmess")))]
    let _ = config;
    Ok(extensions)
}

impl Context {
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        let router = Router::new(config)?;
        let budgets = BudgetPool::new();
        budgets.get_or_create(XHTTP_BYTES_BUDGET, config.limits.xhttp_buffer_bytes);
        let extensions = prepare_extensions(config)?;
        Ok(Self {
            limits: config.limits.clone(),
            router,
            dns: Dns::from_config(
                config.dns.as_ref(),
                config.limits.max_dns_queries,
                Duration::from_millis(config.limits.dns_timeout_ms),
            )?,
            stats: Arc::new(Stats::with_idle_timeout(config.limits.idle_timeout_ms)),
            udp_slots: Arc::new(Semaphore::new(config.limits.max_udp_associations)),
            udp_bytes: Arc::new(Semaphore::new(config.limits.udp_queue_bytes)),
            budgets,
            extensions,
            children: TaskTracker::new(),
            outbound_stop: CancellationToken::new(),
            shutdown: CancellationToken::new(),
            sniff: config.sniffing.as_ref().and_then(SniffPolicy::new),
            connections: Arc::new(Registry::default()),
        })
    }

    /// 基于旧实例的共享基础设施构造热重载后的 `Context`。
    ///
    /// 统计、活动连接、子任务跟踪与命名预算池保持同一实例；仅替换路由、DNS、
    /// 嗅探与协议扩展状态。
    pub(crate) fn reloaded(config: &Config, previous: &Context) -> anyhow::Result<Self> {
        let router = Router::new(config)?;
        let budgets = previous.budgets.clone();
        budgets.get_or_create(XHTTP_BYTES_BUDGET, config.limits.xhttp_buffer_bytes);
        let extensions = prepare_extensions(config)?;
        // 入站在热重载前后不变：保留既有 VLESS Encryption 重放池，避免热重载清空 0-RTT 防重放状态。
        #[cfg(feature = "vless")]
        if let Some(prev_enc) = previous.extensions.get::<VlessEncryptionRegistry>() {
            extensions.insert(prev_enc);
        }
        Ok(Self {
            limits: config.limits.clone(),
            router,
            dns: Dns::from_config(
                config.dns.as_ref(),
                config.limits.max_dns_queries,
                Duration::from_millis(config.limits.dns_timeout_ms),
            )?,
            stats: previous.stats.clone(),
            udp_slots: previous.udp_slots.clone(),
            udp_bytes: previous.udp_bytes.clone(),
            budgets,
            extensions,
            children: previous.children.clone(),
            outbound_stop: previous.outbound_stop.clone(),
            shutdown: previous.shutdown.clone(),
            sniff: config.sniffing.as_ref().and_then(SniffPolicy::new),
            connections: previous.connections.clone(),
        })
    }

    /// 取得进程级命名预算信号量。
    pub fn budget(&self, name: &'static str, capacity: usize) -> Arc<Semaphore> {
        self.budgets.get_or_create(name, capacity)
    }

    /// 反向 portal 注册表（挂载于 `extensions`）。
    #[cfg(any(feature = "vless", feature = "vmess"))]
    pub(crate) fn reverse(&self) -> Arc<crate::reverse::Registry> {
        self.extensions
            .get_or_insert_with(crate::reverse::Registry::default)
    }

    /// 当前实例是否配置了 reverse portal；有活动反向隧道时禁用热重载。
    pub(crate) fn has_reverse(&self) -> bool {
        #[cfg(any(feature = "vless", feature = "vmess"))]
        {
            !self.reverse().is_empty()
        }
        #[cfg(not(any(feature = "vless", feature = "vmess")))]
        {
            false
        }
    }

    /// 该入口的 VLESS Encryption 服务端状态。
    #[cfg(feature = "vless")]
    pub(crate) fn vless_encryption(
        &self,
        tag: &str,
    ) -> Option<Arc<crate::transport::vless_encryption::Prepared>> {
        self.extensions
            .get::<VlessEncryptionRegistry>()
            .and_then(|registry| registry.0.get(tag).cloned())
    }

    /// 该入口生效的嗅探策略；未启用或入口不在列表内时返回 `None`。
    pub(crate) fn sniff_policy(&self, inbound: &str) -> Option<&SniffPolicy> {
        self.sniff.as_ref().filter(|policy| policy.applies(inbound))
    }

    /// 该入口等待首包做嗅探的最长期限；未启用嗅探时返回 `None`。
    ///
    /// 供 Mux.Cool 子流使用：子流首包不能直接按流读取，需要由调用方限时累积。
    pub fn sniff_timeout(&self, inbound: &str) -> Option<Duration> {
        self.sniff_policy(inbound).map(SniffPolicy::timeout)
    }

    /// 对已累积的子流首包判定嗅探结果。
    ///
    /// 与流式嗅探一致：识别出的域名默认只用于选路，仅当入口配置允许
    /// `dest_override` 时才同时作为拨号目标。
    pub fn sniff_payload(&self, inbound: &str, target: &Target, payload: &[u8]) -> PayloadSniff {
        let Some(policy) = self.sniff_policy(inbound) else {
            return PayloadSniff::Disabled;
        };
        if payload.len() >= crate::sniff::MAX_SNIFF {
            return PayloadSniff::Invalid;
        }
        let domain = match crate::sniff::detect(payload) {
            crate::sniff::Sniffed::NeedMore => return PayloadSniff::NeedMore,
            crate::sniff::Sniffed::Invalid => return PayloadSniff::Invalid,
            crate::sniff::Sniffed::Domain(domain) => domain,
        };
        let kind = if payload.first() == Some(&0x16) {
            SniffKind::Tls
        } else {
            SniffKind::Http
        };
        let route = Target {
            host: Host::Domain(domain),
            port: target.port,
        };
        let dial = if policy.overrides(kind) {
            route.clone()
        } else {
            target.clone()
        };
        PayloadSniff::Detected { route, dial }
    }

    /// UDP 首包嗅探：QUIC Initial 的 SNI 只用于选路，不改变发送目标。
    ///
    /// 供 UDP 关联之外的 UDP 承载（Mux.Cool 的 xudp 会话）复用。
    pub fn udp_route_target(&self, inbound: &str, target: &Target, payload: &[u8]) -> Target {
        crate::sniff::udp_route_target(self, inbound, target, payload)
    }
    /// 路由选择。
    ///
    /// 只要**有规则因为缺少地址而无法判定**（`NeedIp`），就解析域名并重试，
    /// 不管 `domain_strategy` 是 `as-is` 还是 `ip-if-non-match`。
    ///
    /// 此前只有在 `ip-if-non-match` 下才会解析，于是 `as-is`（默认）配上
    /// `{"ip_is_private": true, "outbound": "reject"}` 这类规则时，域名目标
    /// 的 IP 条件永远拿不到证据、规则永远不命中，最终回落到默认出站直连，
    /// **在拨号时才发现是私网**——检查发生在错误的对象上。
    ///
    /// 解析结果随 `Selected.resolved` 传下去，直连拨号复用它，避免二次解析
    /// 得到不同地址集合（DNS 轮询或故障切换会破坏「检查过的地址」这一前提）。
    async fn selected(
        &self,
        inbound: &str,
        network: Network,
        route: &Target,
        target: &Target,
        allow_udp_proxy: bool,
    ) -> io::Result<Selected> {
        let literal = match target.host {
            Host::Ip(ip) => Some([ip]),
            Host::Domain(_) => None,
        };
        let original_ip_policy = route != target
            && self
                .router
                .has_ip_candidates(inbound, network, target, target.port);
        let (mut selected, need_dns_from) = match self.router.select_initial(
            inbound,
            network,
            route,
            target.port,
            literal.as_ref().map(|ips| ips.as_slice()),
        ) {
            crate::route::InitialRoute::Decided(selected) => (selected, None),
            crate::route::InitialRoute::NeedDns { from_rule } => (
                Selected {
                    kind: OutboundKind::Direct,
                    proxy: None,
                    reverse: None,
                    direct_bind: None,
                    matched: false,
                    resolved: None,
                    permitted: None,
                },
                Some(from_rule),
            ),
        };
        // 两种解析理由，任一成立就要解析：
        // 1. **安全**：在命中前有规则因缺少地址而无法判定（`NeedIp`），或嗅探前原始目标命中 IP 策略。
        // 2. **选路**：`ip-if-non-match` 下没有任何规则命中时，按解析结果重试。
        let ip_policy = need_dns_from.is_some() || original_ip_policy;
        let needs_ip = literal.is_none() && ip_policy;
        let retry_by_strategy = literal.is_none()
            && need_dns_from.is_none()
            && !selected.matched
            && self.router.domain_strategy() == DomainStrategy::IpIfNonMatch;
        if needs_ip || retry_by_strategy {
            let resume_from = need_dns_from.unwrap_or(0);
            // 嗅探域名参与规则匹配；IP 证据始终属于实际目标。
            match self.dns.resolve(target).await {
                Ok(addresses) if !addresses.is_empty() => {
                    let ips: Vec<IpAddr> = addresses.iter().map(|address| address.ip()).collect();
                    selected = self.router.select_for_target_from(
                        inbound,
                        network,
                        route,
                        target.port,
                        Some(&ips),
                        resume_from,
                    );
                    if original_ip_policy && selected.kind == OutboundKind::Direct {
                        let original = self.router.select_for_target(
                            inbound,
                            network,
                            target,
                            target.port,
                            Some(&ips),
                        );
                        let allowed = ips
                            .into_iter()
                            .filter(|ip| {
                                original.kind == OutboundKind::Direct
                                    && original
                                        .permitted
                                        .as_ref()
                                        .is_none_or(|set| set.contains(ip))
                                    && selected
                                        .permitted
                                        .as_ref()
                                        .is_none_or(|set| set.contains(ip))
                            })
                            .collect();
                        selected.permitted = Some(allowed);
                    }
                    selected.resolved = Some(addresses);
                }
                _ if needs_ip => {
                    self.stats.reject();
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        RouteRejected("出口规则缺少目标 IP 证据"),
                    ));
                }
                _ => {}
            }
        }
        if selected.kind == OutboundKind::Reject {
            self.stats.reject();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                RouteRejected("路由拒绝"),
            ));
        }
        if target.port == 0 && selected.kind != OutboundKind::Reverse {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "无效目标端口"));
        }
        if ip_policy && (selected.proxy.is_some() || selected.reverse.is_some()) {
            self.stats.reject();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                RouteRejected("远端出站不能使用本地 IP 授权结果"),
            ));
        }
        if selected.kind == OutboundKind::Direct
            && (selected.permitted.as_ref().is_some_and(Vec::is_empty)
                || (original_ip_policy
                    && literal.as_ref().is_some_and(|ips| {
                        self.router
                            .select_for_target(inbound, network, target, target.port, Some(ips))
                            .kind
                            != OutboundKind::Direct
                    })))
        {
            self.stats.reject();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                RouteRejected("没有符合出口规则的目标地址"),
            ));
        }
        if network == Network::Udp && selected.proxy.is_some() {
            if !allow_udp_proxy {
                // 只有共享 UDP 关联实现了代理中继；其余 UDP 路径必须失败关闭，
                // 绝不能静默改走直连。
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "该 UDP 路径尚不支持上游代理出站",
                ));
            }
            if !matches!(
                selected.kind,
                OutboundKind::Socks5
                    | OutboundKind::Shadowsocks
                    | OutboundKind::Trojan
                    | OutboundKind::Vless
                    | OutboundKind::Vmess
                    | OutboundKind::Anytls
                    | OutboundKind::Hysteria2
                    | OutboundKind::Tuic
                    | OutboundKind::Wireguard
                    | OutboundKind::Nw3Vector
                    | OutboundKind::Snell
                    | OutboundKind::Naive
            ) {
                // 普通 HTTP CONNECT 不承载 UDP，不能私自变为 CONNECT-UDP 或改走直连。
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "该上游出站不支持 UDP",
                ));
            }
            if selected
                .proxy
                .as_ref()
                .is_some_and(|proxy| proxy.via.is_some())
            {
                // 链式出站只实现 TCP；嵌套 UDP ASSOCIATE 不在当前范围。
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "链式出站不支持 UDP",
                ));
            }
        }
        Ok(selected)
    }

    pub async fn allowed(
        &self,
        inbound: &str,
        network: Network,
        target: &Target,
    ) -> io::Result<()> {
        self.selected(inbound, network, target, target, false)
            .await
            .map(|_| ())
    }

    /// 共享 UDP 关联使用的选路：允许 SOCKS5 上游，HTTP 仍失败关闭。
    pub async fn udp_selected(&self, inbound: &str, target: &Target) -> io::Result<Selected> {
        self.udp_selected_routed(inbound, target, target).await
    }

    pub(crate) async fn udp_selected_routed(
        &self,
        inbound: &str,
        route: &Target,
        target: &Target,
    ) -> io::Result<Selected> {
        self.selected(inbound, Network::Udp, route, target, true)
            .await
    }

    pub(crate) async fn direct_addresses(
        &self,
        selected: &Selected,
        target: &Target,
    ) -> io::Result<Vec<SocketAddr>> {
        let addresses = if selected.resolved.is_some() {
            selected.dial_addresses()
        } else {
            let mut addresses = self.dns.resolve(target).await?;
            addresses.retain(|address| selected.allows_direct_ip(address.ip()));
            (!addresses.is_empty()).then_some(addresses)
        };
        addresses.ok_or_else(|| {
            self.stats.reject();
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                RouteRejected("没有符合出口规则的目标地址"),
            )
        })
    }

    pub(crate) async fn direct_udp_address(
        &self,
        selected: &Selected,
        target: &Target,
    ) -> io::Result<SocketAddr> {
        self.direct_addresses(selected, target)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "UDP目标无可用地址"))
    }

    /// 建立到目标（或上游代理）的 TCP/TLS 流。
    ///
    /// 直连使用明文 TCP；配置了 `tls` 的上游代理在握手前先完成 TLS。两者
    /// 统一包装为 `Upstream`，便于上层继续按字节转发。
    pub async fn connect(&self, inbound: &str, target: &Target) -> io::Result<Upstream> {
        self.connect_routed(inbound, target, target).await
    }

    /// 路由目标与拨号目标分离的连接：嗅探域名参与规则匹配，实际拨号仍可
    /// 使用原始目标（未启用 `dest_override` 时）。
    /// 按独立的选路目标与拨号目标建立 TCP 上游。
    ///
    /// 通常两者相同；首包嗅探只改写路由目标而保留原始拨号目标时，二者会不同。
    pub async fn connect_routed(
        &self,
        inbound: &str,
        route: &Target,
        dial: &Target,
    ) -> io::Result<Upstream> {
        timeout(
            Duration::from_millis(self.limits.dial_timeout_ms),
            self.connect_routed_inner(inbound, route, dial),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "连接目标超时"))?
    }

    async fn connect_routed_inner(
        &self,
        inbound: &str,
        route: &Target,
        dial: &Target,
    ) -> io::Result<Upstream> {
        let selected = self
            .selected(inbound, Network::Tcp, route, dial, false)
            .await?;
        let mut upstream = match &selected.reverse {
            Some(tag) => {
                #[cfg(any(feature = "vless", feature = "vmess"))]
                {
                    self.reverse().open(tag, dial).await?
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
            None if selected.proxy.is_none() => {
                let addresses = self.direct_addresses(&selected, dial).await?;
                let attempt = Duration::from_millis(self.limits.dial_attempt_timeout_ms);
                let stream =
                    dial_addresses_with_bind(&addresses, attempt, selected.direct_bind).await?;
                let local = stream.local_addr().ok();
                Upstream::new_direct_tcp(stream, local)
            }
            None => {
                self.connect_selected(selected.proxy.as_deref(), dial)
                    .await?
            }
        };
        upstream.track(
            self.connections
                .register(inbound, selected.kind.name(), dial),
        );
        Ok(upstream)
    }

    /// 按已选中的出站建立连接。
    ///
    /// `urltest` 探测复用该函数，因此不经过路由选择，也不改变选择结果。
    pub(crate) async fn connect_selected(
        &self,
        proxy: Option<&ProxyOutbound>,
        target: &Target,
    ) -> io::Result<Upstream> {
        timeout(Duration::from_millis(self.limits.dial_timeout_ms), async {
            let attempt = Duration::from_millis(self.limits.dial_attempt_timeout_ms);
            match proxy {
                None => {
                    let addresses = self.dns.resolve(target).await?;
                    let stream = dial_addresses(&addresses, attempt).await?;
                    let local = stream.local_addr().ok();
                    Ok(Upstream::new_direct_tcp(stream, local))
                }
                Some(proxy) => proxy.driver.connect_tcp(self, proxy, target).await,
            }
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "拨号超时"))?
    }

    /// 建立到代理端点的裸 TCP/TLS 流，不做代理协议握手。
    ///
    /// 供 UDP 中继建立协议专用的长连接；不登记管理接口连接表。
    #[cfg_attr(not(feature = "shadowsocks"), allow(dead_code))]
    pub(crate) async fn dial_proxy_endpoint(&self, proxy: &ProxyOutbound) -> io::Result<Upstream> {
        if proxy.driver.manages_own_tls() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "ShadowTLS 没有可用的裸端点或 UDP 用法",
            ));
        }
        let attempt = Duration::from_millis(self.limits.dial_attempt_timeout_ms);
        let addresses = self.dns.resolve(&proxy.endpoint).await?;
        let stream = dial_addresses(&addresses, attempt).await?;
        let local = stream.local_addr().ok();
        match (&proxy.tls, &proxy.reality) {
            (_, Some(reality)) => {
                let wrapped = reality.connect_stream(stream, None).await?;
                Ok(Upstream::new(Box::new(wrapped), local))
            }
            (None, None) => Ok(Upstream::new(Box::new(stream), local)),
            (Some(tls), None) => {
                let connector = upstream_tls_connector(tls, proxy);
                let wrapped = connector.connect(tls.server_name.clone(), stream).await?;
                Ok(Upstream::new(Box::new(wrapped), local))
            }
        }
    }

    /// 启动所有被路由引用的 `urltest` 组周期探测任务。
    ///
    /// 探测经成员出站拨号配置的 `probe` 目标，只测量 TCP 建连延迟；失败
    /// 成员不参与选择，全部失败时保持当前成员。
    pub fn spawn_urltest_probes(self: &Arc<Self>, stop: CancellationToken) {
        for group in self.router.urltest_groups() {
            let context = Arc::clone(self);
            let group = Arc::clone(group);
            let stop = stop.clone();
            self.children.spawn(async move {
                urltest_loop(context, group, stop).await;
            });
        }
    }

    /// 为代理协议建立完整承载。UDP 命令 2 使用普通 TLS，不套 Vision body。
    /// H1 分离模式的连接工厂也会逐跳穿过同一 via 链，绝不绕过代理直连。
    pub(crate) async fn dial_proxy_transport(
        &self,
        proxy: &ProxyOutbound,
        udp: bool,
    ) -> io::Result<Upstream> {
        let attempt = Duration::from_millis(self.limits.dial_attempt_timeout_ms);
        let handshake = Duration::from_millis(self.limits.handshake_timeout_ms);
        let mut hops = Vec::new();
        let mut current = Some(proxy);
        while let Some(hop) = current {
            hops.push(hop.clone());
            current = hop.via.as_deref();
        }
        hops.reverse();
        let first = hops.first().ok_or_else(|| io::Error::other("出站链为空"))?;
        // 构造工厂不能先查询链首DNS：中间跳的健康池命中时根本无需新拨号。
        let mut factory = base_transport_factory(
            first,
            self.dns.clone(),
            attempt,
            handshake,
            self.children.clone(),
        );
        let last = hops.len() - 1;
        let mut previous: Option<Arc<ProxyOutbound>> = None;
        for (index, hop) in hops.into_iter().enumerate() {
            if let Some(previous) = previous {
                factory = tunnel_factory(
                    factory,
                    previous,
                    hop.endpoint.clone(),
                    handshake,
                    self.children.clone(),
                    self.outbound_stop.clone(),
                );
            }
            let hop = Arc::new(hop);
            factory = proxy_transport_factory(
                factory,
                hop.clone(),
                udp && index == last,
                self.dns.clone(),
                attempt,
                handshake,
                self.children.clone(),
            );
            previous = Some(hop);
        }
        factory().await
    }
}

/// 底层连接工厂不借用 Context；多请求 HTTP/1.1 可以安全地重开同一条链。
pub(crate) type OpenStream =
    Arc<dyn Fn() -> dubhe_core::stream::BoxFuture<'static, io::Result<Upstream>> + Send + Sync>;

fn base_transport_factory(
    proxy: &ProxyOutbound,
    dns: Dns,
    attempt: Duration,
    #[cfg_attr(not(feature = "quic"), allow(unused_variables))] handshake: Duration,
    #[cfg_attr(
        not(any(
            feature = "transport-kcp",
            all(feature = "quic", feature = "transport-http")
        )),
        allow(unused_variables)
    )]
    tracker: TaskTracker,
) -> OpenStream {
    let proxy = proxy.clone();
    Arc::new(move || {
        let proxy = proxy.clone();
        let dns = dns.clone();
        #[cfg(any(
            feature = "transport-kcp",
            all(feature = "quic", feature = "transport-http")
        ))]
        let tracker = tracker.clone();
        Box::pin(async move {
            let addresses = dns.resolve(&proxy.endpoint).await?;
            #[cfg(feature = "quic")]
            if let Some(quic) = &proxy.quic {
                let peer = addresses.first().copied().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "QUIC 端点无可用地址")
                })?;
                #[cfg(feature = "transport-http")]
                if is_xhttp3(&proxy) {
                    let lease = quic.open_dedicated_at(peer, handshake).await?;
                    let options = xhttp_client_options(&proxy)?;
                    let downlink = xhttp_downlink_starter(
                        &proxy,
                        dns.clone(),
                        attempt,
                        handshake,
                        tracker.clone(),
                    );
                    let stream = crate::transport::xhttp_client::connect_h3_with_downlink_tracked(
                        lease.connection(),
                        &options,
                        downlink,
                        &tracker,
                    )
                    .await?;
                    return Ok(lease.wrap(stream));
                }
                return quic.connect_at(peer, handshake).await;
            }
            #[cfg(feature = "transport-kcp")]
            if let Some(kcp) = &proxy.kcp {
                let peer = addresses.first().copied().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::AddrNotAvailable, "mKCP 端点无可用地址")
                })?;
                let stream = kcp.connect_tracked(peer, tracker).await?;
                return Ok(Upstream::new_send(stream, None));
            }
            let stream = dial_addresses(&addresses, attempt).await?;
            let local = stream.local_addr().ok();
            Ok(Upstream::new(Box::new(stream), local))
        })
    })
}

fn tunnel_factory(
    previous: OpenStream,
    hop: Arc<ProxyOutbound>,
    target: Target,
    handshake: Duration,
    tracker: TaskTracker,
    stop: CancellationToken,
) -> OpenStream {
    Arc::new(move || {
        let previous = previous.clone();
        let hop = hop.clone();
        let target = target.clone();
        let tracker = tracker.clone();
        let stop = stop.clone();
        Box::pin(async move {
            timeout(
                handshake,
                hop.driver
                    .connect_via_hop(previous, &hop, &target, handshake, tracker, stop),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "出站链握手超时"))?
        })
    })
}

fn proxy_transport_factory(
    raw: OpenStream,
    proxy: Arc<ProxyOutbound>,
    udp: bool,
    #[cfg_attr(not(feature = "transport-http"), allow(unused_variables))] dns: Dns,
    #[cfg_attr(not(feature = "transport-http"), allow(unused_variables))] attempt: Duration,
    handshake: Duration,
    tracker: TaskTracker,
) -> OpenStream {
    // ShadowTLS 客户端自行完成外层真实 TLS；这里返回裸流，避免重复套 TLS。
    if proxy.driver.manages_own_tls() {
        return raw;
    }
    // QUIC 的 TLS 已在底层完成，HTTP/3 也已由专用连接工厂接管。
    if is_xhttp3(&proxy) {
        return raw;
    }
    let tls_proxy = proxy.clone();
    let secured: OpenStream = Arc::new(move || {
        let raw = raw.clone();
        let proxy = tls_proxy.clone();
        Box::pin(async move {
            timeout(handshake, async {
                let stream = raw().await?;
                #[cfg(feature = "quic")]
                let has_quic = proxy.quic.is_some();
                #[cfg(not(feature = "quic"))]
                let has_quic = false;
                if has_quic || !udp && proxy.driver.uses_controlled_tls() {
                    return Ok(stream);
                }
                if let Some(reality) = &proxy.reality {
                    let local = stream.local_addr().ok();
                    let wrapped = reality
                        .connect_stream(stream, transport_alpn(&proxy))
                        .await?;
                    return Ok(Upstream::new(Box::new(wrapped), local));
                }
                let Some(tls) = &proxy.tls else {
                    return Ok(stream);
                };
                let local = stream.local_addr().ok();
                let connector = upstream_tls_connector(tls, &proxy);
                let wrapped = connector.connect(tls.server_name.clone(), stream).await?;
                if let Some(expected) = transport_alpn(&proxy) {
                    let negotiated = wrapped.get_ref().1.alpn_protocol();
                    if negotiated.is_some_and(|protocol| protocol != expected)
                        || expected == b"h2" && negotiated != Some(expected)
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "上游 ALPN 与配置的传输不一致",
                        ));
                    }
                }
                Ok(Upstream::new(Box::new(wrapped), local))
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "出站安全层握手超时"))?
        })
    });
    Arc::new(move || {
        let secured = secured.clone();
        let proxy = proxy.clone();
        #[cfg(feature = "transport-http")]
        let dns = dns.clone();
        let tracker = tracker.clone();
        Box::pin(async move {
            timeout(handshake, async {
                let stream = secured().await?;
                #[cfg(feature = "transport-http")]
                if let Some(crate::config::OutboundTransport::Xhttp(xhttp)) = &proxy.transport {
                    let options = xhttp_client_options(&proxy)?;
                    let downlink = xhttp_downlink_starter(
                        &proxy,
                        dns.clone(),
                        attempt,
                        handshake,
                        tracker.clone(),
                    );
                    let local = stream.local_addr().ok();
                    let wrapped = match xhttp.http_version() {
                        crate::config::OutboundHttpVersion::Http1 => {
                            crate::transport::xhttp_client::connect_h1_with_downlink_tracked(
                                stream,
                                &options,
                                secured.clone(),
                                downlink,
                                &tracker,
                            )
                            .await?
                        }
                        crate::config::OutboundHttpVersion::Http2 => {
                            crate::transport::xhttp_client::connect_h2_with_downlink_tracked(
                                stream, &options, downlink, &tracker,
                            )
                            .await?
                        }
                        crate::config::OutboundHttpVersion::Http3 => {
                            return Err(io::Error::other("HTTP/3 承载未由 QUIC 工厂接管"));
                        }
                    };
                    return Ok(Upstream::new_send(wrapped, local));
                }
                #[cfg(not(feature = "transport-http"))]
                let _ = &tracker;
                crate::outbound::wrap_transport(stream, &proxy).await
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "出站传输握手超时"))?
        })
    })
}

fn is_xhttp3(proxy: &ProxyOutbound) -> bool {
    matches!(
        &proxy.transport,
        Some(crate::config::OutboundTransport::Xhttp(xhttp))
            if xhttp.http_version() == crate::config::OutboundHttpVersion::Http3
    )
}

#[cfg(feature = "transport-http")]
fn xhttp_downlink_starter(
    proxy: &ProxyOutbound,
    dns: Dns,
    attempt: Duration,
    handshake: Duration,
    tracker: TaskTracker,
) -> Option<crate::transport::xhttp_client::DownlinkStarter> {
    let dl = proxy.xhttp_download.clone()?;
    if proxy.via.is_some() {
        return Some(Arc::new(move |_session, _out, _retry| {
            Box::pin(async {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "XHTTP download_settings 不能与 via 链式出站组合（避免绕过代理链直连）",
                ))
            })
        }));
    }
    let dl_options = crate::transport::xhttp_client::ClientOptions {
        path: dl.path.clone(),
        host: Some(dl.host.clone()),
        mode: crate::config::Mode::StreamUp,
        h3: dl.http_version == crate::config::OutboundHttpVersion::Http3,
        headers: dl.headers.clone(),
        x_padding: dl.x_padding,
        max_post_bytes: 64 * 1024,
    };
    let alpn: Option<&'static [u8]> = match dl.http_version {
        crate::config::OutboundHttpVersion::Http1 => Some(b"http/1.1"),
        crate::config::OutboundHttpVersion::Http2 => Some(b"h2"),
        crate::config::OutboundHttpVersion::Http3 => Some(b"h3"),
    };
    Some(Arc::new(move |session, out, retry| {
        let dl = dl.clone();
        let options = dl_options.clone();
        let dns = dns.clone();
        let tracker = tracker.clone();
        Box::pin(async move {
            match dl.http_version {
                crate::config::OutboundHttpVersion::Http3 => {
                    #[cfg(feature = "quic")]
                    {
                        let quic = dl.quic.as_ref().ok_or_else(|| {
                            io::Error::other("XHTTP download_settings HTTP/3 缺少 QUIC 客户端")
                        })?;
                        let addresses = dns.resolve(&dl.endpoint).await?;
                        let peer = addresses.first().copied().ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::AddrNotAvailable,
                                "XHTTP download_settings QUIC 端点无可用地址",
                            )
                        })?;
                        let lease = quic.open_dedicated_at(peer, handshake).await?;
                        let result = crate::transport::xhttp_client::run_h3_downlink(
                            lease.connection(),
                            options,
                            session,
                            out,
                            retry,
                            tracker,
                        )
                        .await;
                        drop(lease);
                        result
                    }
                    #[cfg(not(feature = "quic"))]
                    {
                        Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "XHTTP download_settings HTTP/3 需要 quic 功能",
                        ))
                    }
                }
                crate::config::OutboundHttpVersion::Http1
                | crate::config::OutboundHttpVersion::Http2 => {
                    let dl_open = dl.clone();
                    let dns_open = dns.clone();
                    let opener: OpenStream = Arc::new(move || {
                        let dl = dl_open.clone();
                        let dns = dns_open.clone();
                        Box::pin(async move {
                            timeout(handshake, async {
                                let addresses = dns.resolve(&dl.endpoint).await?;
                                let tcp = dial_addresses(&addresses, attempt).await?;
                                let local = tcp.local_addr().ok();
                                if let Some(reality) = &dl.reality {
                                    let wrapped = reality.connect_stream(tcp, alpn).await?;
                                    return Ok(Upstream::new(Box::new(wrapped), local));
                                }
                                let Some(tls) = &dl.tls else {
                                    return Ok(Upstream::new(Box::new(tcp), local));
                                };
                                let connector = dl.tls_connector.clone().unwrap_or_else(|| {
                                    tokio_rustls::TlsConnector::from(tls.config.clone())
                                });
                                let wrapped =
                                    connector.connect(tls.server_name.clone(), tcp).await?;
                                if let Some(expected) = alpn {
                                    let negotiated = wrapped.get_ref().1.alpn_protocol();
                                    if negotiated.is_some_and(|p| p != expected)
                                        || expected == b"h2" && negotiated != Some(expected)
                                    {
                                        return Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "XHTTP download_settings ALPN 与配置的传输不一致",
                                        ));
                                    }
                                }
                                Ok(Upstream::new(Box::new(wrapped), local))
                            })
                            .await
                            .map_err(|_| {
                                io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "XHTTP download_settings 握手超时",
                                )
                            })?
                        })
                    });
                    match dl.http_version {
                        crate::config::OutboundHttpVersion::Http1 => {
                            crate::transport::xhttp_client::run_h1_downlink(
                                opener, options, session, out, retry,
                            )
                            .await
                        }
                        crate::config::OutboundHttpVersion::Http2 => {
                            crate::transport::xhttp_client::run_h2_downlink(
                                opener, options, session, out, retry, tracker,
                            )
                            .await
                        }
                        crate::config::OutboundHttpVersion::Http3 => unreachable!(),
                    }
                }
            }
        })
    }))
}

#[cfg(feature = "transport-http")]
fn xhttp_client_options(
    proxy: &ProxyOutbound,
) -> io::Result<crate::transport::xhttp_client::ClientOptions> {
    let Some(crate::config::OutboundTransport::Xhttp(xhttp)) = &proxy.transport else {
        return Err(io::Error::other("缺少 XHTTP 参数"));
    };
    Ok(crate::transport::xhttp_client::ClientOptions {
        path: xhttp.path.clone().unwrap_or_else(|| "/".into()),
        host: Some(
            xhttp
                .host
                .clone()
                .unwrap_or_else(|| match &proxy.endpoint.host {
                    Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", proxy.endpoint.port),
                    Host::Ip(ip) => format!("{ip}:{}", proxy.endpoint.port),
                    Host::Domain(domain) => format!("{domain}:{}", proxy.endpoint.port),
                }),
        ),
        mode: xhttp.mode.unwrap_or_default(),
        h3: xhttp.http_version() == crate::config::OutboundHttpVersion::Http3,
        headers: xhttp.headers.clone(),
        x_padding: xhttp.x_padding,
        max_post_bytes: xhttp.max_post_bytes.unwrap_or(64 * 1024),
    })
}

pub(crate) fn transport_alpn_parts(
    driver: &dyn crate::plugin::OutboundDriver,
    transport: Option<&crate::config::OutboundTransport>,
) -> Option<&'static [u8]> {
    if let Some(alpn) = driver.alpn_override() {
        return Some(alpn);
    }
    let transport = transport?;
    match transport {
        crate::config::OutboundTransport::Grpc(_) => Some(b"h2"),
        crate::config::OutboundTransport::Ws(_)
        | crate::config::OutboundTransport::HttpUpgrade(_) => Some(b"http/1.1"),
        crate::config::OutboundTransport::Xhttp(xhttp) => match xhttp.http_version() {
            crate::config::OutboundHttpVersion::Http1 => Some(b"http/1.1"),
            crate::config::OutboundHttpVersion::Http2 => Some(b"h2"),
            crate::config::OutboundHttpVersion::Http3 => Some(b"h3"),
        },
        crate::config::OutboundTransport::Kcp(_) | crate::config::OutboundTransport::Quic(_) => {
            None
        }
    }
}

pub(crate) fn transport_alpn(proxy: &ProxyOutbound) -> Option<&'static [u8]> {
    transport_alpn_parts(proxy.driver.as_ref(), proxy.transport.as_ref())
}

/// 到上游的 TLS 连接器；复用启动时预烘焙 ALPN 的连接器，避免每次拨号克隆 `ClientConfig`。
fn upstream_tls_connector(
    tls: &crate::tls::ClientTls,
    proxy: &ProxyOutbound,
) -> tokio_rustls::TlsConnector {
    if let Some(connector) = &proxy.tls_connector {
        return connector.clone();
    }
    match transport_alpn(proxy) {
        Some(alpn) => {
            let mut config = (*tls.config).clone();
            config.alpn_protocols = vec![alpn.to_vec()];
            tokio_rustls::TlsConnector::from(Arc::new(config))
        }
        None => tokio_rustls::TlsConnector::from(tls.config.clone()),
    }
}

mod urltest;
#[cfg(test)]
use urltest::choose_member;
use urltest::urltest_loop;

/// 同时具备读写、`Unpin` 与 `Send` 的装箱流。
///
/// trait object 只能附加 auto trait，因此用一个 supertrait 组合出装箱类型。
#[doc(hidden)]
/// 把非 `Sync` 的字节流包装成可共享类型；短临界区加锁，不跨 await。
#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "transport-http",
        feature = "nw3",
        feature = "wireguard",
        feature = "transport-kcp"
    )),
    allow(dead_code)
)]
struct SyncStream<S>(std::sync::Mutex<S>);

impl<S: AsyncRead + Unpin> AsyncRead for SyncStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut stream = self.0.lock().unwrap_or_else(|error| error.into_inner());
        std::pin::Pin::new(&mut *stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SyncStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let mut stream = self.0.lock().unwrap_or_else(|error| error.into_inner());
        std::pin::Pin::new(&mut *stream).poll_write(cx, buffer)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut stream = self.0.lock().unwrap_or_else(|error| error.into_inner());
        std::pin::Pin::new(&mut *stream).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut stream = self.0.lock().unwrap_or_else(|error| error.into_inner());
        std::pin::Pin::new(&mut *stream).poll_shutdown(cx)
    }
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + ?Sized> AsyncStream for T {}

pub(crate) type UpstreamStream = Box<dyn AsyncStream>;

enum UpstreamIo {
    DirectTcp(TcpStream),
    Boxed(UpstreamStream),
}

impl AsyncRead for UpstreamIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::DirectTcp(stream) => stream.is_write_vectored(),
            Self::Boxed(stream) => stream.is_write_vectored(),
        }
    }
}

/// 统一出站流：直连 TCP，或到上游代理的 TLS。
///
/// 保留 TCP 层本地地址供 SOCKS5 应答使用；TLS 不改变该地址。
/// 直连 TCP 保持未装箱的 [`TcpStream`]，既免一次堆分配，也让 Linux kTLS 入站能直接走 `splice(2)`。
pub struct Upstream {
    inner: UpstreamIo,
    local_addr: Option<std::net::SocketAddr>,
    /// 管理接口的连接句柄；丢弃时自动从注册表注销。
    session: Option<Arc<Connection>>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

#[cfg_attr(not(feature = "vless"), allow(dead_code))]
impl Upstream {
    pub(crate) fn new(inner: UpstreamStream, local_addr: Option<std::net::SocketAddr>) -> Self {
        Self {
            inner: UpstreamIo::Boxed(inner),
            local_addr,
            session: None,
        }
    }

    pub(crate) fn new_direct_tcp(
        stream: TcpStream,
        local_addr: Option<std::net::SocketAddr>,
    ) -> Self {
        Self {
            inner: UpstreamIo::DirectTcp(stream),
            local_addr,
            session: None,
        }
    }

    /// 适配只要求 `Send` 的承载；锁只覆盖一次 poll，不跨 await 持有。
    pub(crate) fn new_send<S>(inner: S, local_addr: Option<std::net::SocketAddr>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(
            Box::new(SyncStream(std::sync::Mutex::new(inner))),
            local_addr,
        )
    }

    fn track(&mut self, session: Arc<Connection>) {
        self.session = Some(session);
    }

    /// 拆出底层流、本地地址与连接句柄，供上游协议包装（Shadowsocks）。
    pub(crate) fn into_parts(
        self,
    ) -> (
        UpstreamStream,
        Option<std::net::SocketAddr>,
        Option<Arc<Connection>>,
    ) {
        let boxed = match self.inner {
            UpstreamIo::DirectTcp(stream) => Box::new(stream) as UpstreamStream,
            UpstreamIo::Boxed(stream) => stream,
        };
        (boxed, self.local_addr, self.session)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn try_into_direct_tcp(self) -> Result<(TcpStream, Option<Arc<Connection>>), Self> {
        match self.inner {
            UpstreamIo::DirectTcp(stream) => Ok((stream, self.session)),
            UpstreamIo::Boxed(boxed) => Err(Self {
                inner: UpstreamIo::Boxed(boxed),
                local_addr: self.local_addr,
                session: self.session,
            }),
        }
    }

    /// 用包装后的流重建 `Upstream`，保留本地地址与管理接口句柄。
    pub(crate) fn from_parts(
        inner: UpstreamStream,
        local_addr: Option<std::net::SocketAddr>,
        session: Option<Arc<Connection>>,
    ) -> Self {
        Self {
            inner: UpstreamIo::Boxed(inner),
            local_addr,
            session,
        }
    }

    /// 用只要求 `Send` 的包装流重建 `Upstream`，保留本地地址与管理句柄。
    ///
    /// 记录层等类型可能包含非 `Sync` 的密码上下文；锁只覆盖单次 poll，不跨
    /// await，也不会把同一流并发暴露给多个任务。
    #[cfg_attr(not(feature = "anytls"), allow(dead_code))]
    pub(crate) fn from_parts_send<S>(
        inner: S,
        local_addr: Option<std::net::SocketAddr>,
        session: Option<Arc<Connection>>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_parts(
            Box::new(SyncStream(std::sync::Mutex::new(inner))),
            local_addr,
            session,
        )
    }

    /// 管理接口是否已请求关闭。**只做一次原子读**，不登记 waker。
    ///
    /// 转发路径每次 poll 都调用它；此前这里每次都拿一把互斥锁登记 waker，
    /// 即使绝大多数字节都由 `Ready(Ok(_))` 直接返回。
    fn close_error(&self) -> Option<io::Error> {
        let session = self.session.as_ref()?;
        session
            .is_closed()
            .then(|| io::Error::new(io::ErrorKind::ConnectionAborted, "连接已被管理接口关闭"))
    }

    /// 底层返回 `Pending` 时登记 waker，并复查一次关闭状态，避免「登记前
    /// 刚被取消」导致漏唤醒。
    fn park(&self, cx: &mut std::task::Context<'_>) -> Option<io::Error> {
        let session = self.session.as_ref()?;
        session.register_waker(cx.waker());
        session
            .is_closed()
            .then(|| io::Error::new(io::ErrorKind::ConnectionAborted, "连接已被管理接口关闭"))
    }

    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.local_addr
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "出站连接没有本地地址"))
    }
}

impl AsyncRead for Upstream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Some(error) = self.close_error() {
            return std::task::Poll::Ready(Err(error));
        }
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        match &result {
            std::task::Poll::Ready(Ok(())) => {
                if let Some(session) = &self.session {
                    session.add_download((buf.filled().len() - before) as u64);
                }
            }
            std::task::Poll::Pending => {
                if let Some(error) = self.park(cx) {
                    return std::task::Poll::Ready(Err(error));
                }
            }
            std::task::Poll::Ready(Err(_)) => {}
        }
        result
    }
}

impl AsyncWrite for Upstream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some(error) = self.close_error() {
            return std::task::Poll::Ready(Err(error));
        }
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        match &result {
            std::task::Poll::Ready(Ok(written)) => {
                if let Some(session) = &self.session {
                    session.add_upload(*written as u64);
                }
            }
            std::task::Poll::Pending => {
                if let Some(error) = self.park(cx) {
                    return std::task::Poll::Ready(Err(error));
                }
            }
            std::task::Poll::Ready(Err(_)) => {}
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Some(error) = self.close_error() {
            return std::task::Poll::Ready(Err(error));
        }
        let result = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        if let std::task::Poll::Pending = &result
            && let Some(error) = self.park(cx)
        {
            return std::task::Poll::Ready(Err(error));
        }
        result
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some(error) = self.close_error() {
            return std::task::Poll::Ready(Err(error));
        }
        let result = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        match &result {
            std::task::Poll::Ready(Ok(written)) => {
                if let Some(session) = &self.session {
                    session.add_upload(*written as u64);
                }
            }
            std::task::Poll::Pending => {
                if let Some(error) = self.park(cx) {
                    return std::task::Poll::Ready(Err(error));
                }
            }
            std::task::Poll::Ready(Err(_)) => {}
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

pub async fn dial_addresses(
    addresses: &[std::net::SocketAddr],
    attempt: Duration,
) -> io::Result<TcpStream> {
    dial_addresses_with_bind(addresses, attempt, None).await
}

const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const HAPPY_EYEBALLS_MAX_IN_FLIGHT: usize = 4;
const OUTBOUND_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const OUTBOUND_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

fn configure_outbound_tcp(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(OUTBOUND_KEEPALIVE_TIME)
        .with_interval(OUTBOUND_KEEPALIVE_INTERVAL);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
    Ok(())
}

/// 按 RFC 8305 交错双栈候选地址，保留首个地址所在地址族的优先权。
fn interleave_address_families(addresses: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
    let Some(first) = addresses.first() else {
        return Vec::new();
    };
    let primary_is_v4 = first.is_ipv4();
    let mut primary = addresses
        .iter()
        .copied()
        .filter(|addr| addr.is_ipv4() == primary_is_v4);
    let mut secondary = addresses
        .iter()
        .copied()
        .filter(|addr| addr.is_ipv4() != primary_is_v4);
    let mut ordered = Vec::with_capacity(addresses.len());
    loop {
        let p = primary.next();
        let s = secondary.next();
        if let Some(addr) = p {
            ordered.push(addr);
        }
        if let Some(addr) = s {
            ordered.push(addr);
        }
        if p.is_none() && s.is_none() {
            break;
        }
    }
    ordered
}

async fn dial_single_address(
    address: std::net::SocketAddr,
    attempt: Duration,
    bind: Option<crate::route::DirectBind>,
) -> io::Result<TcpStream> {
    let stream = if let Some(direct_bind) = bind
        && address.is_ipv4() == direct_bind.address.is_ipv4()
    {
        connect_bound(address, attempt, direct_bind).await?
    } else {
        match timeout(attempt, TcpStream::connect(address)).await {
            Ok(result) => result?,
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "地址拨号超时")),
        }
    };
    configure_outbound_tcp(&stream)?;
    Ok(stream)
}

/// RFC 8305 Happy Eyeballs 错峰竞速拨号核心：
/// 单地址零额外开销直连；多地址按 `stagger` 错峰发起并发连接，
/// 任意尝试快速失败时立即补位，首个成功即中止其余在途尝试。
async fn race_dial_with<T, F, Fut>(
    candidates: &[std::net::SocketAddr],
    stagger: Duration,
    max_in_flight: usize,
    dial: F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: Fn(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>> + Send + 'static,
{
    if candidates.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "无可用地址"));
    }
    if candidates.len() == 1 {
        return dial(candidates[0]).await;
    }

    let max_in_flight = max_in_flight.max(1);
    let mut tasks = tokio::task::JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err: Option<io::Error> = None;

    tasks.spawn(dial(candidates[next_idx]));
    next_idx += 1;

    let delay = tokio::time::sleep(stagger);
    tokio::pin!(delay);

    while !tasks.is_empty() || next_idx < candidates.len() {
        if tasks.is_empty() {
            tasks.spawn(dial(candidates[next_idx]));
            next_idx += 1;
            delay.as_mut().reset(tokio::time::Instant::now() + stagger);
        }

        let can_stagger = next_idx < candidates.len() && tasks.len() < max_in_flight;
        tokio::select! {
            biased;
            result = tasks.join_next() => {
                match result {
                    Some(Ok(Ok(stream))) => {
                        tasks.abort_all();
                        return Ok(stream);
                    }
                    Some(Ok(Err(err))) => {
                        last_err = Some(err);
                        if next_idx < candidates.len() && tasks.len() < max_in_flight {
                            tasks.spawn(dial(candidates[next_idx]));
                            next_idx += 1;
                            delay.as_mut().reset(tokio::time::Instant::now() + stagger);
                        }
                    }
                    Some(Err(join_err)) => {
                        last_err = Some(io::Error::other(format!("拨号任务异常结束: {join_err}")));
                    }
                    None => break,
                }
            }
            _ = &mut delay, if can_stagger => {
                tasks.spawn(dial(candidates[next_idx]));
                next_idx += 1;
                delay.as_mut().reset(tokio::time::Instant::now() + stagger);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "无可用地址")))
}

/// 按 RFC 8305 Happy Eyeballs 错峰竞速拨号 TCP，并在配置了 `DirectBind`
/// 且地址族匹配时绑定出口源 IP；建立连接后统一启用 `TCP_NODELAY` 与 TCP Keepalive。
///
/// 在 Linux 上若同时启用 `no_port`，会在 `bind(ip:0)` 之前设置 `IP_BIND_ADDRESS_NO_PORT`，
/// 由内核在 `connect()` 阶段按四元组分配临时端口，避免多出口/高并发场景端口枯竭。
pub async fn dial_addresses_with_bind(
    addresses: &[std::net::SocketAddr],
    attempt: Duration,
    bind: Option<crate::route::DirectBind>,
) -> io::Result<TcpStream> {
    if addresses.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "无可用地址"));
    }
    if addresses.len() == 1 {
        return dial_single_address(addresses[0], attempt, bind).await;
    }

    // 当配置了指定地址族的源 IP 时，先在同地址族内竞速拨号，全部失败后再回退其余地址族，
    // 避免慢响应的绑定出口被非绑定地址族提前抢占。
    if let Some(direct_bind) = bind {
        let mut same_family = Vec::new();
        let mut other_family = Vec::new();
        for &address in addresses {
            if address.is_ipv4() == direct_bind.address.is_ipv4() {
                same_family.push(address);
            } else {
                other_family.push(address);
            }
        }
        if !same_family.is_empty() {
            let err = match race_dial_with(
                &same_family,
                HAPPY_EYEBALLS_DELAY,
                HAPPY_EYEBALLS_MAX_IN_FLIGHT,
                move |addr| dial_single_address(addr, attempt, Some(direct_bind)),
            )
            .await
            {
                Ok(stream) => return Ok(stream),
                Err(err) => err,
            };
            if other_family.is_empty() {
                return Err(err);
            }
            return race_dial_with(
                &other_family,
                HAPPY_EYEBALLS_DELAY,
                HAPPY_EYEBALLS_MAX_IN_FLIGHT,
                move |addr| dial_single_address(addr, attempt, None),
            )
            .await;
        }
    }

    let ordered = interleave_address_families(addresses);
    race_dial_with(
        &ordered,
        HAPPY_EYEBALLS_DELAY,
        HAPPY_EYEBALLS_MAX_IN_FLIGHT,
        move |addr| dial_single_address(addr, attempt, bind),
    )
    .await
}

async fn connect_bound(
    address: std::net::SocketAddr,
    attempt: Duration,
    bind: crate::route::DirectBind,
) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    #[cfg(target_os = "linux")]
    if bind.no_port {
        use std::os::fd::AsRawFd;
        let enable: libc::c_int = 1;
        // Linux 4.2+ 支持在 SOL_IP 上设置 IP_BIND_ADDRESS_NO_PORT（适用于 IPv4/IPv6）
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BIND_ADDRESS_NO_PORT,
                (&enable as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOPROTOOPT)
                && err.raw_os_error() != Some(libc::EINVAL)
            {
                return Err(err);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = bind.no_port;
    socket.bind(std::net::SocketAddr::new(bind.address, 0))?;
    match timeout(attempt, socket.connect(address)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "地址拨号超时")),
    }
}

/// 已建立的 SOCKS5 UDP 中继。
///
/// `control` 只是保活句柄：丢弃它即通知上游释放关联，因此必须与 `socket`
/// 一同存活。
pub struct UdpRelay {
    pub socket: Arc<tokio::net::UdpSocket>,
    /// 只用于保活；可能是明文 TCP，也可能是到上游的 TLS 流。
    #[allow(dead_code)]
    pub control: RelayControl,
}

#[doc(hidden)]
pub type RelayControl = Box<dyn AsyncStream>;

/// 连接上游并建立 UDP ASSOCIATE，返回已连接到中继地址的 UDP 套接字。
pub async fn dial_udp_relay(ctx: &Context, proxy: &ProxyOutbound) -> io::Result<UdpRelay> {
    let attempt = Duration::from_millis(ctx.limits.dial_attempt_timeout_ms);
    let addresses = ctx.dns.resolve(&proxy.endpoint).await?;
    let control = dial_addresses(&addresses, attempt).await?;
    let peer_ip = control.peer_addr()?.ip();
    let mut control: RelayControl = Box::new(control);
    if let Some(tls) = &proxy.tls {
        let connector = tokio_rustls::TlsConnector::from(tls.config.clone());
        control = Box::new(connector.connect(tls.server_name.clone(), control).await?);
    }
    let relay = crate::outbound::socks5_udp_associate(&mut control, proxy, peer_ip).await?;
    let socket = tokio::net::UdpSocket::bind(crate::udp::wildcard(relay.ip())).await?;
    crate::util::prepare_udp_buffers(&socket)?;
    socket.connect(relay).await?;
    Ok(UdpRelay {
        socket: Arc::new(socket),
        control,
    })
}

pub async fn relay<S, T>(client: S, target: T, stats: Arc<Stats>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (uplink, downlink) = relay_blocks();
    relay_sized(client, target, stats, uplink, downlink).await
}

/// 历史 8 KiB 基准（与 Tokio 的 `DEFAULT_BUF_SIZE` 一致）。
///
/// # 与上游实现的对照（2026-11，均为源码核实）
///
/// - **Xray v26.10.31**：分配单位 8 KiB，但同一 reader 可一次读 1–8 块
///   （最多 64 KiB），POSIX 上走 `readv`。
/// - **Nowhere v3.3.0**：每方向固定 32 KiB，方向开始租一块、循环复用。
/// - **sing-box v1.14.4**：普通构建从 32 KiB 起；单方向累计 512,000 B 后
///   升到 65,535 B。
///
/// dubhe 的 8 KiB 是四者中唯一「没有批量读、也没有增长」的组合，这是四流
/// 吞吐低于上游的结构性原因。
///
/// # 已实测的取舍（同机回环、VLESS、四流、同轮配对）
///
/// | 上行/下行 | 下载 | 上传 | 每连接增量 |
/// |---|---:|---:|---:|
/// | 8/8 KiB（当前默认） | 18.2–18.5 | 22.3–22.5 | 47.8–48.9 KiB |
/// | 1/12 KiB | 23.9–24.1 | **4.7–4.85** | 46.0–46.5 KiB |
/// | 16/32 KiB | 28.0–28.5 | 24.0 | 81.5–81.9 KiB |
///
/// 上传对**上行**块大小极敏感：1 KiB 时每 GiB 的成功写次数翻 8 倍，实测
/// CPU/GiB 从 0.63 s 升到 2.43 s。只放大下行（当前默认）是安全的；放大上行
/// 必须同时验证上传。
///
/// 尝试过的自适应实现两次都失败（半关闭、buffered writer 的 flush 时机），
/// 已回退。要重做时**不要重写复制语义**：沿用 Tokio 的
/// `copy_bidirectional_with_sizes`，只在段与段之间换块；上游也都是这么做的。
///
/// # 已核实的上限（不要重复调查）
///
/// - **TLS 读方向不是 16 KiB 天花板。** rustls 的
///   `DEFAULT_RECEIVED_PLAINTEXT_LIMIT = 16 KiB` 是接收明文队列的背压阈值；
///   `tokio_rustls::server::TlsStream::poll_read` 本身**会跨记录循环**，只要
///   调用方 ReadBuf 还有空间，就能在一次 poll 内填满更大的缓冲。因此把目标
///   方向调大是**真正生效**的，不存在「收益只有一半」。
/// - **裸 TCP 有向量读可用**：`TcpStream::try_read_vectored` 已存在，不必
///   自己注册 `AsyncFd`。但 `Upstream` 是 `Box<dyn AsyncStream>`，取不回具体
///   类型；要按 fd 批量读必须先把具体类型保留到装箱之前。
/// - **不要重写双向复制状态机。** 三次失败的教训：`read_done` 的判据是
///   「本次读到的 filled == 读之前的 cap」，不是「== buf.len()」；
///   短写后必须继续循环（`Ready(Ok(n))` 不登记唤醒）；读阻塞且
///   `pos == cap` 时必须先 flush；EOF 后要先 flush 再**持久化**进入
///   shutdown 阶段（重复从 flush 开始会卡住 H3 这类「flush 和 FIN 是两条
///   命令」的传输）。
///
/// 上行（client→target）中继块大小。
///
/// Linux ARM64 原生回环、VLESS+TLS、客户端固定 sing-box 1.11.15、交替 A/B、
/// 各 4 轮、4 秒窗口（Gbit/s）。**方向列按 `copy_bidirectional_with_sizes`
/// 的语义标注**：`iperf3` 不带 `-R` 是客户端发送，即上表「上行」列承载流量。
///
/// | 上行/下行 | 客户端发（uplink） | 客户端收（downlink） | 进程匿名内存增量 |
/// |---|---:|---:|---:|
/// | 8/8 KiB | 13.2 | 12.9 | 412 KB |
/// | 16/32 KiB | 15.5 | 17.6 | 470 KB |
/// | **32/64 KiB** | **18.9** | **18.2** | **516 KB** |
/// | 48/96 KiB | 20.4 | 17.3 | — |
/// | 64/128 KiB | 19.8 | 17.9 | — |
///
/// 32/64 已追平 sing-box（18.3/17.9），再放大只有一端略涨、另一端下降，却要
/// 双倍缓冲。
///
/// **内存列是「单次 iperf3 测试时服务端相对冷空载的 `Anonymous` 增量」，
/// 不是单条 relay 的成本。** iperf3 默认会建立控制连接与数据连接两条 TCP，
/// 而 relay 缓冲 8/8 只占 16 KiB、32/64 占 96 KiB——412 KB 里绝大部分是
/// 首次业务触碰的 worker 栈页、堆 arena 和握手期已释放但仍驻留的页，不能
/// 归给 relay。相邻两档的差（约 104 KiB）接近两条 relay 的名义容量差
/// （160 KiB），但不是等值关系，不要当预算用。
///
/// **此吞吐结论与更早的 macOS 数据相反**（那里 16/32 只到 28 Gbit/s）。
/// macOS 是 kqueue 单核回环，块大小收益被别的瓶颈吃掉；不要用 macOS 数字
/// 否决这项改动。目标平台是 Linux。
pub(crate) const RELAY_UPLINK: usize = 32 * 1024;

/// 下行（target→client）中继块大小；理由见 [`RELAY_UPLINK`]。
pub(crate) const RELAY_DOWNLINK: usize = 64 * 1024;

/// 实验用块大小覆盖：`DUBHE_RELAY_UP_KIB` / `DUBHE_RELAY_DOWN_KIB`。
///
/// 只为基准测试存在，**不是**配置项：生产部署不应依赖它。读完一次后缓存，
/// 热路径上只是一次原子读。
///
/// 已测结论（同机回环、VLESS、四流、同轮配对）：
///
/// | 上行/下行 | 下载 | 上传 | 每连接增量 |
/// |---|---:|---:|---:|
/// | 8/8 KiB（默认） | 18.2–18.5 | 22.3–22.5 | 47.8–48.9 KiB |
/// | 1/12 KiB | 23.9–24.1 | **4.7–4.85** | 46.0–46.5 KiB |
/// | 16/32 KiB | 28.0–28.5 | 24.0 | **81.5–81.9 KiB** |
///
/// 也就是说：`1/12` 用**上传掉 79%** 换来下载 +32%，绝不能当默认值；
/// `16/32` 能到 28 Gbit/s，但每连接多占约 33 KiB，会输掉内存优势。
/// 默认保持 8/8，除非将来能证明业务是纯下行。
fn relay_block_override(side: RelaySide) -> usize {
    use std::sync::OnceLock;
    static UP: OnceLock<usize> = OnceLock::new();
    static DOWN: OnceLock<usize> = OnceLock::new();
    let cell = match side {
        RelaySide::Uplink => &UP,
        RelaySide::Downlink => &DOWN,
    };
    *cell.get_or_init(|| {
        let name = match side {
            RelaySide::Uplink => "DUBHE_RELAY_UP_KIB",
            RelaySide::Downlink => "DUBHE_RELAY_DOWN_KIB",
        };
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|kib| (1..=1024).contains(kib))
            .map_or_else(
                || match side {
                    RelaySide::Uplink => RELAY_UPLINK,
                    RelaySide::Downlink => RELAY_DOWNLINK,
                },
                |kib| kib * 1024,
            )
    })
}

enum RelaySide {
    Uplink,
    Downlink,
}

/// 当前生效的（上行, 下行）中继块大小。
fn relay_blocks() -> (usize, usize) {
    (
        relay_block_override(RelaySide::Uplink),
        relay_block_override(RelaySide::Downlink),
    )
}

/// 服务端原始 TLS 流与出站的中继入口：
///
struct DirectUserCounted<S> {
    inner: S,
    counters: Arc<crate::telemetry::UserCounters>,
}

impl<S: AsyncRead + Unpin> AsyncRead for DirectUserCounted<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &res {
            self.counters.add(true, buf.filled().len() - before);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DirectUserCounted<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &res {
            self.counters.add(false, *n);
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = &res {
            self.counters.add(false, *n);
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// 在 Linux 上若入站为 kTLS 且出站为直连 TCP，自动走内核 `splice(2)` 零拷贝转发；
/// 其余场景透明回落至标准用户态 [`relay`]。
#[cfg_attr(not(any(feature = "trojan", feature = "vless")), allow(dead_code))]
pub(crate) async fn relay_server_tls(
    stream: crate::tls::ServerTlsStream,
    prefix: Vec<u8>,
    target: Upstream,
    stats: Arc<Stats>,
    user: Option<Arc<crate::telemetry::UserCounters>>,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let (stream, target) = match stream {
        crate::tls::ServerTlsStream::Ktls(ktls) => match target.try_into_direct_tcp() {
            Ok((tcp, session)) => {
                return splice::relay_ktls_tcp(ktls, prefix, tcp, session, stats, user).await;
            }
            Err(target) => (crate::tls::ServerTlsStream::Ktls(ktls), target),
        },
        userspace => (userspace, target),
    };

    match user {
        Some(counters) => {
            // `prefix` 在嗅探后已归入用户上行计数，因此 `Prefixed` 包裹在 `DirectUserCounted` 外层避免重复计数。
            let counted = DirectUserCounted {
                inner: stream,
                counters,
            };
            relay(crate::sniff::Prefixed::new(prefix, counted), target, stats).await
        }
        None => relay(crate::sniff::Prefixed::new(prefix, stream), target, stats).await,
    }
}

/// 在 Linux 上若入站为裸 TCP 且出站为直连 TCP，自动走内核 `splice(2)` 零拷贝转发；
/// 其余平台与代理出站透明回落至标准用户态 [`relay`]。
pub(crate) async fn relay_direct_tcp(
    stream: TcpStream,
    prefix: Vec<u8>,
    target: Upstream,
    stats: Arc<Stats>,
    user: Option<Arc<crate::telemetry::UserCounters>>,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let target = match target.try_into_direct_tcp() {
        Ok((tcp, session)) => {
            return splice::relay_tcp_tcp(stream, prefix, tcp, session, stats, user).await;
        }
        Err(target) => target,
    };

    match user {
        Some(counters) => {
            let counted = DirectUserCounted {
                inner: stream,
                counters,
            };
            relay(crate::sniff::Prefixed::new(prefix, counted), target, stats).await
        }
        None => relay(crate::sniff::Prefixed::new(prefix, stream), target, stats).await,
    }
}

/// 双向块大小不对称的中继：`uplink` 是 client→target，`downlink` 是 target→client。
///
/// 只给确有证据的协议使用。块越大，每条连接多占 `uplink + downlink - 16 KiB`
/// 的常驻缓冲；不要全局放大。
pub(crate) async fn relay_sized<S, T>(
    client: S,
    target: T,
    stats: Arc<Stats>,
    uplink: usize,
    downlink: usize,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let _flow = stats.enter(Gauge::Tcp);
    let idle = stats.idle_timeout();
    let client = Counted {
        inner: client,
        stats: stats.clone(),
        uplink: false,
    };
    let target = Counted {
        inner: target,
        stats,
        uplink: true,
    };
    copy_with_idle_sizes(client, target, idle, uplink, downlink).await
}

/// 带空闲超时的双向复制；供不经 `relay` 的中继路径复用同一语义。
pub async fn copy_with_idle<S, T>(client: S, target: T, idle: Option<Duration>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (uplink, downlink) = relay_blocks();
    copy_with_idle_sizes(client, target, idle, uplink, downlink).await
}

/// 同 [`copy_with_idle`]，但两个方向可以各自指定块大小。
async fn copy_with_idle_sizes<S, T>(
    client: S,
    target: T,
    idle: Option<Duration>,
    uplink: usize,
    downlink: usize,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let Some(idle) = idle else {
        let mut client = client;
        let mut target = target;
        tokio::io::copy_bidirectional_with_sizes(&mut client, &mut target, uplink, downlink)
            .await?;
        return Ok(());
    };
    let active = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut client = Activity {
        inner: client,
        active: active.clone(),
    };
    let mut target = Activity {
        inner: target,
        active: active.clone(),
    };
    tokio::select! {
        result = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut target, uplink, downlink) => {
            result?;
        }
        () = idle_watchdog(active, idle) => {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "中继空闲超时"));
        }
    }
    Ok(())
}

/// 每次读写成功只置位原子活跃标志（已在位时只做 Relaxed 读，零时钟系统调用）；
/// 由看门狗按 `idle / 4` 周期清零并衡量单调耗时。
struct Activity<T> {
    inner: T,
    active: Arc<std::sync::atomic::AtomicBool>,
}

impl<T> Activity<T> {
    #[inline]
    fn mark_active(&self) {
        if !self.active.load(std::sync::atomic::Ordering::Relaxed) {
            self.active
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Activity<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result
            && buf.filled().len() > before
        {
            self.mark_active();
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Activity<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &result
            && *n > 0
        {
            self.mark_active();
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    // 必须转发：默认实现会退化为非 vectored 写入，改变底层分块与时序，
    // 在 H2 流控窗口边界上会放大竞态。
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(written)) = &result
            && *written > 0
        {
            self.mark_active();
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

async fn idle_watchdog(active: Arc<std::sync::atomic::AtomicBool>, idle: Duration) {
    let mut last_active = Instant::now();
    // 检查间隔取空闲上限的四分之一，兼顾及时性与定时器开销。
    let tick = (idle / 4).max(Duration::from_millis(1));
    loop {
        tokio::time::sleep(tick).await;
        if active.swap(false, std::sync::atomic::Ordering::Relaxed) {
            last_active = Instant::now();
        } else if last_active.elapsed() >= idle {
            return;
        }
    }
}

impl dubhe_tls::RealityDialer for Context {
    fn dial_timeout(&self) -> Duration {
        Duration::from_millis(self.limits.dial_timeout_ms)
    }

    fn resolve<'a>(
        &'a self,
        target: &'a Target,
    ) -> dubhe_core::stream::BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        Box::pin(async move { self.dns.resolve(target).await })
    }

    fn dial_addresses<'a>(
        &'a self,
        addresses: &'a [SocketAddr],
    ) -> dubhe_core::stream::BoxFuture<'a, io::Result<TcpStream>> {
        let attempt = Duration::from_millis(self.limits.dial_attempt_timeout_ms);
        Box::pin(async move { dial_addresses(addresses, attempt).await })
    }
}

#[cfg(test)]
mod tests;
