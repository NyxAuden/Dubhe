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

pub(crate) mod auth;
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

pub use dubhe_core::task_tracker::TaskTracker;
pub use dubhe_core::user_sessions::UserSessionRegistry;

tokio::task_local! {
    static CURRENT_PEER: std::net::SocketAddr;
    static CURRENT_USER: String;
}

/// 在当前连接任务作用域内绑定客户端真实来源地址（供 `connections::Registry` 记录 `peer`）。
pub(crate) async fn with_connection_peer<F>(peer: std::net::SocketAddr, future: F) -> F::Output
where
    F: std::future::Future,
{
    CURRENT_PEER.scope(peer, future).await
}

/// 在当前连接/子流任务作用域内绑定已认证用户名（供 `connections::Registry` 记录 `user` 与踢人）。
pub(crate) async fn with_connection_user<F>(user: String, future: F) -> F::Output
where
    F: std::future::Future,
{
    CURRENT_USER.scope(user, future).await
}

pub(crate) fn current_connection_peer() -> Option<std::net::SocketAddr> {
    CURRENT_PEER.try_with(|peer| *peer).ok()
}

pub(crate) fn current_connection_user() -> Option<String> {
    CURRENT_USER.try_with(Clone::clone).ok()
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
    /// 按 `(inbound, user)` 维护的活跃会话取消表，跨热重载持久共享。
    pub(crate) user_sessions: UserSessionRegistry,
    /// 入站多用户热重载认证快照槽，跨热重载持久共享。
    pub(crate) auth: auth::SharedAuth,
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
        let stats = Arc::new(Stats::with_timeouts(
            config.limits.idle_timeout_ms,
            config.limits.uplink_only_ms,
            config.limits.downlink_only_ms,
        ));
        Self::new_with_stats(config, stats)
    }

    pub(crate) fn new_with_stats(config: &Config, stats: Arc<Stats>) -> anyhow::Result<Self> {
        let router = Router::new(config)?;
        let budgets = BudgetPool::new();
        budgets.get_or_create(XHTTP_BYTES_BUDGET, config.limits.xhttp_buffer_bytes);
        let extensions = prepare_extensions(config)?;
        let auth = auth::SharedAuth::new(Arc::new(auth::InboundAuthRegistry::build(config, None)?));
        Ok(Self {
            limits: config.limits.clone(),
            router,
            dns: Dns::from_config(
                config.dns.as_ref(),
                config.limits.max_dns_queries,
                Duration::from_millis(config.limits.dns_timeout_ms),
            )?,
            stats,
            udp_slots: Arc::new(Semaphore::new(config.limits.max_udp_associations)),
            udp_bytes: Arc::new(Semaphore::new(config.limits.udp_queue_bytes)),
            budgets,
            extensions,
            children: TaskTracker::new(),
            outbound_stop: CancellationToken::new(),
            shutdown: CancellationToken::new(),
            sniff: config.sniffing.as_ref().and_then(SniffPolicy::new),
            connections: Arc::new(Registry::default()),
            user_sessions: UserSessionRegistry::new(),
            auth,
        })
    }

    /// 基于旧实例的共享基础设施构造热重载后的 `Context`，并同时返回待提交的
    /// 新认证快照（不提前修改 `previous.auth`，确保失败时旧实例零副作用）。
    pub(crate) fn reloaded_with_auth(
        config: &Config,
        previous: &Context,
    ) -> anyhow::Result<(Self, Arc<auth::InboundAuthRegistry>)> {
        let prev_auth = previous.auth.snapshot();
        let next_auth = Arc::new(auth::InboundAuthRegistry::build(config, Some(&prev_auth))?);
        let router = Router::new(config)?;
        let budgets = previous.budgets.clone();
        budgets.get_or_create(XHTTP_BYTES_BUDGET, config.limits.xhttp_buffer_bytes);
        let extensions = prepare_extensions(config)?;
        // 入站在热重载前后不变：保留既有 VLESS Encryption 重放池，避免热重载清空 0-RTT 防重放状态。
        #[cfg(feature = "vless")]
        if let Some(prev_enc) = previous.extensions.get::<VlessEncryptionRegistry>() {
            extensions.insert(prev_enc);
        }
        let context = Self {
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
            user_sessions: previous.user_sessions.clone(),
            auth: previous.auth.clone(),
        };
        Ok((context, next_auth))
    }

    /// 基于旧实例的共享基础设施构造热重载后的 `Context` 并提交认证快照（供测试直接调用）。
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn reloaded(config: &Config, previous: &Context) -> anyhow::Result<Self> {
        let (context, next_auth) = Self::reloaded_with_auth(config, previous)?;
        let _ = previous.auth.replace(next_auth);
        previous.stats.set_timeouts(
            config.limits.idle_timeout_ms,
            config.limits.uplink_only_ms,
            config.limits.downlink_only_ms,
        );
        Ok(context)
    }

    /// 在 `(inbound, user)` 会话作用域内执行异步流：
    /// - 设置 `CURRENT_USER` 供 `GET /connections` 与 `connections.close_user` 归因；
    /// - 监听 `user_sessions.token(inbound, user)`，删人或轮换凭据时立即中断该会话。
    ///
    /// 通过装箱切断调用方状态机膨胀（防止 debug 构建下深层协议栈帧叠加溢出）。
    pub(crate) fn run_for_user<'a, F>(
        &'a self,
        inbound: &'a str,
        user: Option<&'a str>,
        future: F,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>>
    where
        F: std::future::Future<Output = io::Result<()>> + Send + 'a,
    {
        let boxed = Box::pin(future);
        let Some(name) = user else {
            return boxed;
        };
        let token = self.user_sessions.token(inbound, name);
        let name = name.to_owned();
        Box::pin(with_connection_user(name, async move {
            tokio::select! {
                biased;
                _ = token.cancelled() => Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "用户凭据已被移除或变更",
                )),
                result = boxed => result,
            }
        }))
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
                    | OutboundKind::TrustTunnel
                    | OutboundKind::Sudoku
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
        upstream.track(self.connections.register_with_meta(
            inbound,
            selected.kind.name(),
            dial,
            current_connection_peer().map(|peer| peer.to_string()),
            current_connection_user(),
        ));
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

/// 按顺序尝试多个候选地址建立连接：
/// - 候选为空时返回 `AddrNotAvailable`；
/// - 多地址且非最后一个候选时施加 `attempt` 超时上限，避免首个黑洞地址耗尽总预算；
/// - 最后一个候选直接使用调用方剩余总预算；
/// - 任一成功即返回，全部失败时返回最后一个错误。
#[cfg(any(feature = "quic", feature = "transport-kcp"))]
pub(crate) async fn try_addresses<T, F, Fut>(
    addresses: &[SocketAddr],
    attempt: Duration,
    empty_message: &'static str,
    timeout_message: &'static str,
    mut connect: F,
) -> io::Result<T>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            empty_message,
        ));
    }
    let total = addresses.len();
    let mut last_err = None;
    for (index, &peer) in addresses.iter().enumerate() {
        let result = if total > 1 && index + 1 < total {
            match timeout(attempt, connect(peer)).await {
                Ok(res) => res,
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, timeout_message)),
            }
        } else {
            connect(peer).await
        };
        match result {
            Ok(value) => return Ok(value),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, empty_message)))
}

fn base_transport_factory(
    proxy: &ProxyOutbound,
    dns: Dns,
    #[cfg_attr(
        not(any(feature = "quic", feature = "transport-kcp")),
        allow(unused_variables)
    )]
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
                #[cfg(feature = "transport-http")]
                if is_xhttp3(&proxy) {
                    let options = xhttp_client_options(&proxy)?;
                    let downlink = xhttp_downlink_starter(
                        &proxy,
                        dns.clone(),
                        attempt,
                        handshake,
                        tracker.clone(),
                    );
                    return try_addresses(
                        &addresses,
                        attempt,
                        "QUIC 端点无可用地址",
                        "QUIC 候选地址建连超时",
                        |peer| {
                            let quic = quic.clone();
                            let options = options.clone();
                            let downlink = downlink.clone();
                            let tracker = tracker.clone();
                            async move {
                                let lease = quic.open_dedicated_at(peer, handshake).await?;
                                let stream = crate::transport::xhttp_client::connect_h3_with_downlink_tracked(
                                    lease.connection(),
                                    &options,
                                    downlink,
                                    &tracker,
                                )
                                .await?;
                                Ok(lease.wrap(stream))
                            }
                        },
                    )
                    .await;
                }
                return try_addresses(
                    &addresses,
                    attempt,
                    "QUIC 端点无可用地址",
                    "QUIC 候选地址建连超时",
                    |peer| {
                        let quic = quic.clone();
                        async move { quic.connect_at(peer, handshake).await }
                    },
                )
                .await;
            }
            #[cfg(feature = "transport-kcp")]
            if let Some(kcp) = &proxy.kcp {
                return try_addresses(
                    &addresses,
                    attempt,
                    "mKCP 端点无可用地址",
                    "mKCP 候选地址建连超时",
                    |peer| {
                        let kcp = kcp.clone();
                        let tracker = tracker.clone();
                        async move {
                            let stream = kcp.connect_tracked(peer, tracker).await?;
                            Ok(Upstream::new_send(stream, None))
                        }
                    },
                )
                .await;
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
                        let lease = try_addresses(
                            &addresses,
                            attempt,
                            "XHTTP download_settings QUIC 端点无可用地址",
                            "XHTTP download_settings QUIC 候选地址建连超时",
                            |peer| {
                                let quic = quic.clone();
                                async move { quic.open_dedicated_at(peer, handshake).await }
                            },
                        )
                        .await?;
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

mod dial;
mod relay;
mod stream;

pub use dial::{RelayControl, UdpRelay, dial_addresses, dial_addresses_with_bind, dial_udp_relay};
#[cfg(test)]
use dial::{interleave_address_families, race_dial_with};
pub(crate) use relay::relay_direct_tcp;
#[cfg(any(feature = "trojan", feature = "vless"))]
pub(crate) use relay::relay_server_tls;
#[cfg(any(feature = "anytls", feature = "sudoku"))]
pub(crate) use relay::relay_sized;
pub use relay::{copy_with_idle, relay};
pub use stream::{AsyncStream, Upstream};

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

#[cfg(test)]
mod reload_timeout_tests {
    use super::*;

    #[test]
    fn reloaded_with_auth_does_not_mutate_previous_stats_timeouts() {
        let mut base = crate::config::Config::from_json(
            &serde_json::json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "s", "listen": "127.0.0.1:0"}],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"default": "direct"},
                "dns": {"servers": ["127.0.0.1:53"]},
                "limits": {
                    "idle_timeout_ms": 12_000,
                    "uplink_only_ms": 3_000,
                    "downlink_only_ms": 4_000
                }
            })
            .to_string(),
        )
        .unwrap();
        let previous = Context::new(&base).unwrap();
        base.limits.idle_timeout_ms = 25_000;
        base.limits.uplink_only_ms = 6_000;
        base.limits.downlink_only_ms = 7_000;

        let (_next, _next_auth) = Context::reloaded_with_auth(&base, &previous).unwrap();
        assert_eq!(
            previous.stats.idle_timeout(),
            Some(Duration::from_millis(12_000))
        );
        assert_eq!(
            previous.stats.uplink_only_timeout(),
            Some(Duration::from_millis(3_000))
        );
        assert_eq!(
            previous.stats.downlink_only_timeout(),
            Some(Duration::from_millis(4_000))
        );
    }

    #[cfg(any(feature = "quic", feature = "transport-kcp"))]
    #[tokio::test]
    async fn try_addresses_falls_back_with_per_attempt_timeout_and_last_error() {
        let a1: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let a2: SocketAddr = "127.0.0.1:2".parse().unwrap();
        let a3: SocketAddr = "127.0.0.1:3".parse().unwrap();

        // 空列表返回 AddrNotAvailable。
        let empty = try_addresses(
            &[],
            Duration::from_millis(50),
            "empty",
            "timeout",
            |_| async { Ok::<_, io::Error>(()) },
        )
        .await
        .unwrap_err();
        assert_eq!(empty.kind(), io::ErrorKind::AddrNotAvailable);

        // 首地址静默超时（受 attempt 约束），次地址立即失败，末地址成功。
        let mut visited = Vec::new();
        let started = Instant::now();
        let ok = try_addresses(
            &[a1, a2, a3],
            Duration::from_millis(50),
            "empty",
            "timeout",
            |peer| {
                visited.push(peer);
                async move {
                    if peer == a1 {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Err(io::Error::other("slow"))
                    } else if peer == a2 {
                        Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                    } else {
                        Ok(peer)
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(ok, a3);
        assert_eq!(visited, vec![a1, a2, a3]);
        assert!(started.elapsed() < Duration::from_secs(2));

        // 全部失败时返回最后一个错误。
        let err = try_addresses(
            &[a1, a2],
            Duration::from_millis(50),
            "empty",
            "timeout",
            |peer| async move {
                if peer == a1 {
                    Err::<(), _>(io::Error::new(io::ErrorKind::ConnectionReset, "first"))
                } else {
                    Err::<(), _>(io::Error::new(io::ErrorKind::ConnectionRefused, "last"))
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

        // 单地址不受 attempt 限制（交由外层总预算控制）。
        let single = try_addresses(
            &[a1],
            Duration::from_millis(20),
            "empty",
            "timeout",
            |peer| async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                Ok(peer)
            },
        )
        .await
        .unwrap();
        assert_eq!(single, a1);
    }
}
