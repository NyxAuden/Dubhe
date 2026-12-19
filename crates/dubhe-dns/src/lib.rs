use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use hickory_resolver::{
    Resolver, TokioResolver,
    config::{ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig, ResolverOpts},
    net::runtime::TokioRuntimeProvider,
    proto::{
        op::{Message, Query, ResponseCode},
        rr::{Name, RData, RecordType},
    },
};
use rustls::{ClientConfig, pki_types::ServerName};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use dubhe_config::{DnsConfig, DnsServer, parse_dns_servers};
use dubhe_core::{
    matcher::{SuffixTrie, normalize_domain},
    session::{Host, Target},
};
use dubhe_tls as tls;

/// DNS 查询后端。
///
/// 明文服务器继续使用 hickory 的 UDP 解析器；DoT/DoH 使用本仓库既有的
/// rustls 与 h2 直接实现。两种方式不在同一配置列表中混用，见
/// [`DnsConfig::server_endpoints`]。
#[derive(Clone)]
#[allow(clippy::large_enum_variant)] // 配置期构造一次，运行期只匹配；装箱只多一层间接。 
enum Backend {
    Hickory(TokioResolver),
    Encrypted(Encrypted),
    /// 并发查询多个单服务器后端，首个成功结果生效。
    Race(Vec<Backend>),
}

const DOT_POOL_PER_SERVER: usize = 4;

type DohPool =
    tokio::sync::Mutex<HashMap<SocketAddr, (u64, h2::client::SendRequest<bytes::Bytes>)>>;

#[derive(Clone)]
struct Encrypted {
    servers: Vec<DnsServer>,
    /// DoT 使用的基础配置。
    tls: Arc<ClientConfig>,
    /// DoH 预构建的 `h2` ALPN TLS 配置，避免每次查询深拷贝整份 `ClientConfig`。
    tls_h2: Arc<ClientConfig>,
    /// 证书校验名与 SNI；省略时按每个服务器的 IP 地址校验。
    server_name: Option<ServerName<'static>>,
    /// DoH 持久 HTTP/2 连接池（按服务器地址复用多路复用连接，带代次防止误删新连接）。
    doh_pool: Arc<DohPool>,
    /// DoH 连接池单调递增代次。
    doh_next_gen: Arc<AtomicU64>,
    /// DoT 持久 TLS 连接池（每服务器最多保留少量空闲连接）。
    dot_pool: Arc<
        tokio::sync::Mutex<HashMap<SocketAddr, Vec<tokio_rustls::client::TlsStream<TcpStream>>>>,
    >,
}

impl Encrypted {
    fn new(
        servers: Vec<DnsServer>,
        tls: Arc<ClientConfig>,
        server_name: Option<ServerName<'static>>,
    ) -> Self {
        let mut h2_cfg = (*tls).clone();
        h2_cfg.alpn_protocols = vec![b"h2".to_vec()];
        Self {
            servers,
            tls,
            tls_h2: Arc::new(h2_cfg),
            server_name,
            doh_pool: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            doh_next_gen: Arc::new(AtomicU64::new(1)),
            dot_pool: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }
}

/// 区分 DoT/DoH 查询失败是否意味着底层连接失效。
///
/// - `Protocol`：服务器返回了合法的协议级错误响应（如 `NXDOMAIN`、HTTP 非 200、
///   `Content-Type` 不符）或本地请求构造超限，底层连接仍然健康，应保留复用且不重发。
/// - `Transport`：socket / TLS / HTTP/2 读写失败、断流、空响应或响应截断等，
///   应淘汰失效连接并重建重试一次。
enum ExchangeError {
    Protocol(io::Error),
    Transport(io::Error),
}

/// 加密 DNS 与乐观缓存的本地缓存上限及最短/最长 TTL。
///
/// hickory 自身带缓存；DoT/DoH 直接实现，启用 `optimistic` 时所有后端统一走此缓存以支持
/// stale-while-revalidate（过期先行返回 + 后台去重刷新）。
const CACHE_ENTRIES: usize = 1024;
const CACHE_MIN_TTL: u32 = 1;
const CACHE_MAX_TTL: u32 = 3600;
const DEFAULT_OPTIMISTIC_TIMEOUT: Duration = Duration::from_secs(3600);

struct CacheEntry {
    expires: Instant,
    stale_until: Instant,
    addresses: Arc<[IpAddr]>,
}

enum CacheLookup {
    Fresh(Arc<[IpAddr]>),
    Stale(Arc<[IpAddr]>),
    Miss,
}

type SharedLookupResult = Result<Arc<[IpAddr]>, (io::ErrorKind, String)>;
type SingleflightRx = tokio::sync::watch::Receiver<Option<SharedLookupResult>>;
type SingleflightMap = HashMap<(usize, String), SingleflightRx>;

struct SingleflightGuard {
    map: Arc<Mutex<SingleflightMap>>,
    entry: (usize, String),
}

impl Drop for SingleflightGuard {
    fn drop(&mut self) {
        self.map
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.entry);
    }
}

struct InFlightGuard {
    in_flight: Arc<Mutex<HashSet<(usize, String)>>>,
    entry: (usize, String),
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.in_flight
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.entry);
    }
}

/// 按域名选择后端的规则；匹配语义与路由规则一致。
struct Rule {
    matcher: DomainMatcher,
    backend: Backend,
}

struct DomainMatcher {
    domains: HashSet<String>,
    suffixes: SuffixTrie,
    keywords: Vec<String>,
}

impl DomainMatcher {
    fn matches(&self, domain: &str) -> bool {
        self.domains.contains(domain)
            || self.suffixes.matches(domain)
            || self
                .keywords
                .iter()
                .any(|keyword| domain.contains(keyword.as_str()))
    }
}

/// 克隆保留同一解析配置/缓存/查询预算快照，可由独立拨号工厂延迟解析，
/// 不需要强持有Context，也不会在连接池命中前提前查询。
#[derive(Clone)]
pub struct Dns {
    backend: Backend,
    rules: Arc<Vec<Rule>>,
    hosts: Arc<HashMap<String, Vec<IpAddr>>>,
    /// 键按后端分组嵌套，读锁并发零拷贝返回 `Arc<[IpAddr]>`。
    cache: Arc<RwLock<HashMap<usize, HashMap<String, CacheEntry>>>>,
    /// 前台冷缓存未命中 Singleflight 合并表：同一 `(group, key)` 仅发一次上游查询。
    fg_in_flight: Arc<Mutex<SingleflightMap>>,
    /// 乐观缓存后台刷新去重表：同一 `(group, key)` 最多并发一次后台刷新。
    in_flight: Arc<Mutex<HashSet<(usize, String)>>>,
    optimistic_timeout: Option<Duration>,
    permits: Arc<Semaphore>,
    deadline: Duration,
}

fn udp_name_server(address: SocketAddr) -> NameServerConfig {
    let mut connection = ConnectionConfig::udp();
    connection.port = address.port();
    NameServerConfig::new(address.ip(), true, vec![connection])
}

fn default_options() -> ResolverOpts {
    let mut options = ResolverOpts::default();
    // 0.24 默认 IPv4 优先；0.26 改为 IPv6 优先。保持既有语义，避免
    // localhost/双栈目标在 UDP 首地址选择上发生兼容性变化。
    options.ip_strategy = LookupIpStrategy::Ipv4thenIpv6;
    options
}

fn resolver_from_config(
    config: ResolverConfig,
    options: ResolverOpts,
) -> anyhow::Result<TokioResolver> {
    Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(options)
        .build()
        .map_err(|_| anyhow::anyhow!("DNS 解析器初始化失败"))
}

fn system_resolver() -> anyhow::Result<TokioResolver> {
    let mut builder =
        TokioResolver::builder_tokio().map_err(|_| anyhow::anyhow!("无法读取系统 DNS 配置"))?;
    builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4thenIpv6;
    builder
        .build()
        .map_err(|_| anyhow::anyhow!("DNS 解析器初始化失败"))
}

/// 构建单 UDP 服务器的解析器；测试和调用方需要注入受控 DNS 时使用。
pub fn udp_resolver(address: SocketAddr, options: ResolverOpts) -> anyhow::Result<TokioResolver> {
    let mut config = ResolverConfig::default();
    config.add_name_server(udp_name_server(address));
    resolver_from_config(config, options)
}

/// 构建无上游服务器的解析器；仅用于目标已经是 IP、不会触发 DNS 的场景。
pub fn empty_resolver(options: ResolverOpts) -> anyhow::Result<TokioResolver> {
    resolver_from_config(ResolverConfig::default(), options)
}

/// 按服务器列表构建后端；空列表沿用系统配置。
/// 为并发规则构建单服务器后端列表。
fn build_race_backend(endpoints: Vec<DnsServer>, config: &DnsConfig) -> anyhow::Result<Backend> {
    if endpoints.len() <= 1 {
        return build_backend(endpoints, config);
    }
    let shares_encryption = endpoints
        .iter()
        .any(|endpoint| !matches!(endpoint, DnsServer::Udp(_)));
    let (tls, server_name) = if shares_encryption {
        let ca_file = config
            .ca_file
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("dns.ca_file 在配置 tls:// 或 https:// 服务器时必填"))?;
        let server_name = match &config.server_name {
            Some(name) => Some(tls::parse_server_name(name)?),
            None => None,
        };
        (Some(tls::client_config(ca_file)?), server_name)
    } else {
        (None, None)
    };
    let mut backends = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        match endpoint {
            DnsServer::Udp(address) => {
                backends.push(Backend::Hickory(udp_resolver(address, default_options())?));
            }
            endpoint => backends.push(Backend::Encrypted(Encrypted::new(
                vec![endpoint],
                tls.clone().expect("加密服务器共享 TLS 配置"),
                server_name.clone(),
            ))),
        }
    }
    Ok(Backend::Race(backends))
}

fn build_backend(endpoints: Vec<DnsServer>, config: &DnsConfig) -> anyhow::Result<Backend> {
    if endpoints.is_empty() {
        return Ok(Backend::Hickory(system_resolver()?));
    }
    if endpoints
        .iter()
        .any(|endpoint| !matches!(endpoint, DnsServer::Udp(_)))
    {
        let ca_file = config
            .ca_file
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("dns.ca_file 在配置 tls:// 或 https:// 服务器时必填"))?;
        let server_name = match &config.server_name {
            Some(name) => Some(tls::parse_server_name(name)?),
            None => None,
        };
        return Ok(Backend::Encrypted(Encrypted::new(
            endpoints,
            tls::client_config(ca_file)?,
            server_name,
        )));
    }
    let mut resolver_config = ResolverConfig::default();
    for endpoint in endpoints {
        let DnsServer::Udp(address) = endpoint else {
            unreachable!("混合服务器已在配置校验时拒绝");
        };
        resolver_config.add_name_server(udp_name_server(address));
    }
    Ok(Backend::Hickory(resolver_from_config(
        resolver_config,
        default_options(),
    )?))
}

impl Dns {
    pub fn system(max_queries: usize, deadline: Duration) -> anyhow::Result<Self> {
        Ok(Self::new(system_resolver()?, max_queries, deadline))
    }

    /// 按配置构建解析器：无服务器配置时沿用系统配置，`hosts` 始终优先。
    pub fn from_config(
        config: Option<&DnsConfig>,
        max_queries: usize,
        deadline: Duration,
    ) -> anyhow::Result<Self> {
        let Some(config) = config else {
            return Self::system(max_queries, deadline);
        };
        let backend = build_backend(config.server_endpoints()?, config)?;
        let mut rules = Vec::with_capacity(config.rules.len());
        for rule in &config.rules {
            let endpoints = parse_dns_servers(&rule.servers, "dns.rules[].servers")?;
            let mut suffixes = SuffixTrie::default();
            for suffix in &rule.domain_suffix {
                suffixes.insert_suffix(&normalize_domain(suffix));
            }
            rules.push(Rule {
                matcher: DomainMatcher {
                    domains: rule
                        .domains
                        .iter()
                        .map(|domain| normalize_domain(domain))
                        .collect(),
                    suffixes,
                    keywords: rule
                        .domain_keyword
                        .iter()
                        .map(|keyword| keyword.to_ascii_lowercase())
                        .collect(),
                },
                backend: if rule.race {
                    build_race_backend(endpoints, config)?
                } else {
                    build_backend(endpoints, config)?
                },
            });
        }
        let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::with_capacity(config.hosts.len());
        for (domain, values) in &config.hosts {
            let ips: Vec<IpAddr> = values
                .iter()
                .filter_map(|value| value.parse().ok())
                .collect();
            hosts.insert(normalize_domain(domain), ips);
        }
        let optimistic_timeout = config.optimistic.then(|| {
            config
                .optimistic_timeout_secs
                .map(Duration::from_secs)
                .unwrap_or(DEFAULT_OPTIMISTIC_TIMEOUT)
        });
        Ok(Self {
            backend,
            rules: Arc::new(rules),
            hosts: Arc::new(hosts),
            cache: Arc::new(RwLock::new(HashMap::new())),
            fg_in_flight: Arc::new(Mutex::new(HashMap::new())),
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            optimistic_timeout,
            permits: Arc::new(Semaphore::new(max_queries)),
            deadline,
        })
    }

    pub fn new(resolver: TokioResolver, max_queries: usize, deadline: Duration) -> Self {
        Self {
            backend: Backend::Hickory(resolver),
            rules: Arc::new(Vec::new()),
            hosts: Arc::new(HashMap::new()),
            cache: Arc::new(RwLock::new(HashMap::new())),
            fg_in_flight: Arc::new(Mutex::new(HashMap::new())),
            in_flight: Arc::new(Mutex::new(HashSet::new())),
            optimistic_timeout: None,
            permits: Arc::new(Semaphore::new(max_queries)),
            deadline,
        }
    }

    pub async fn resolve(&self, target: &Target) -> io::Result<Vec<SocketAddr>> {
        let domain = match &target.host {
            Host::Ip(ip) => return Ok(vec![SocketAddr::new(*ip, target.port)]),
            Host::Domain(domain) => domain,
        };
        if !self.hosts.is_empty() {
            let key = normalize_domain(domain);
            if let Some(ips) = self.hosts.get(&key) {
                let mut addresses = Vec::with_capacity(ips.len());
                for ip in ips {
                    let address = SocketAddr::new(*ip, target.port);
                    if !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
                return Ok(addresses);
            }
        }
        let _permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "DNS 并发上限"))?;
        let response = timeout(self.deadline, self.lookup(domain.as_str()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS 超时"))??;
        let mut addresses = Vec::with_capacity(response.len());
        for &ip in response.iter() {
            let addr = SocketAddr::new(ip, target.port);
            if !addresses.contains(&addr) {
                addresses.push(addr);
            }
        }
        if addresses.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "DNS 无地址"));
        }
        Ok(addresses)
    }

    fn backend_for(&self, domain: &str) -> (usize, &Backend) {
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.matcher.matches(domain) {
                return (index + 1, &rule.backend);
            }
        }
        (0, &self.backend)
    }

    async fn lookup(&self, domain: &str) -> io::Result<Arc<[IpAddr]>> {
        let key = normalize_domain(domain);
        let (group, backend) = self.backend_for(&key);
        let use_cache =
            self.optimistic_timeout.is_some() || !matches!(backend, Backend::Hickory(_));
        if use_cache {
            match self.cache_get(group, &key) {
                CacheLookup::Fresh(addresses) => return Ok(addresses),
                CacheLookup::Stale(addresses) => {
                    self.spawn_optimistic_refresh(group, key, domain, backend.clone());
                    return Ok(addresses);
                }
                CacheLookup::Miss => {}
            }
        }
        // 前台 Singleflight：同一 `(group, key)` 的并发冷缓存未命中合并为单次上游查询；
        // 若 leader 因超时或取消提前退出，等待方自动回落发起独立查询，绝不死等。
        loop {
            let role = {
                let mut map = self
                    .fg_in_flight
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                let entry_key = (group, key.clone());
                if let Some(rx) = map.get(&entry_key) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    map.insert(entry_key, rx);
                    Ok(tx)
                }
            };
            match role {
                Ok(tx) => {
                    let _guard = SingleflightGuard {
                        map: self.fg_in_flight.clone(),
                        entry: (group, key.clone()),
                    };
                    match Self::query_backend(backend, domain).await {
                        Ok((addresses, ttl)) => {
                            let shared: Arc<[IpAddr]> = Arc::from(addresses);
                            if use_cache {
                                self.cache_put(group, key, &shared, ttl);
                            }
                            let _ = tx.send(Some(Ok(shared.clone())));
                            return Ok(shared);
                        }
                        Err(error) => {
                            let _ = tx.send(Some(Err((error.kind(), error.to_string()))));
                            return Err(error);
                        }
                    }
                }
                Err(mut rx) => {
                    if rx.wait_for(Option::is_some).await.is_ok()
                        && let Some(result) = rx.borrow().clone()
                    {
                        return result.map_err(|(kind, msg)| io::Error::new(kind, msg));
                    }
                    // leader 取消或异常退出：重试并重新竞选 leader。
                }
            }
        }
    }

    fn spawn_optimistic_refresh(&self, group: usize, key: String, domain: &str, backend: Backend) {
        {
            let mut in_flight = self
                .in_flight
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if !in_flight.insert((group, key.clone())) {
                return;
            }
        }
        let dns = self.clone();
        let domain = domain.to_owned();
        tokio::spawn(async move {
            let _guard = InFlightGuard {
                in_flight: dns.in_flight.clone(),
                entry: (group, key.clone()),
            };
            // 后台刷新绝不抢占/阻塞前台查询预算：额度耗尽时跳过本次刷新。
            let Ok(_permit) = dns.permits.clone().try_acquire_owned() else {
                return;
            };
            if let Ok(Ok((addresses, ttl))) =
                timeout(dns.deadline, Self::query_backend(&backend, &domain)).await
                && !addresses.is_empty()
            {
                let shared: Arc<[IpAddr]> = Arc::from(addresses);
                dns.cache_put(group, key, &shared, ttl);
            }
        });
    }

    async fn query_backend(backend: &Backend, domain: &str) -> io::Result<(Vec<IpAddr>, u32)> {
        match backend {
            Backend::Hickory(_) | Backend::Encrypted(_) => {
                Self::backend_lookup(backend, domain).await
            }
            Backend::Race(backends) => {
                let mut tasks = JoinSet::new();
                for sub in backends {
                    let sub = sub.clone();
                    let domain = domain.to_owned();
                    tasks.spawn(async move { Self::backend_lookup(&sub, &domain).await });
                }
                let mut last_error = None;
                while let Some(joined) = tasks.join_next().await {
                    match joined {
                        Ok(Ok((addresses, ttl))) if !addresses.is_empty() => {
                            tasks.abort_all();
                            return Ok((addresses, ttl));
                        }
                        Ok(Ok(_)) => {
                            last_error =
                                Some(io::Error::new(io::ErrorKind::NotFound, "DNS 无地址"));
                        }
                        Ok(Err(error)) => last_error = Some(error),
                        Err(_) => {
                            last_error = Some(io::Error::other("DNS 查询任务异常"));
                        }
                    }
                }
                Err(last_error
                    .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "DNS 无地址")))
            }
        }
    }

    fn cache_get(&self, group: usize, key: &str) -> CacheLookup {
        let expired_hit = {
            let cache = self.cache.read().unwrap_or_else(|error| error.into_inner());
            let Some(bucket) = cache.get(&group) else {
                return CacheLookup::Miss;
            };
            let Some(entry) = bucket.get(key) else {
                return CacheLookup::Miss;
            };
            let now = Instant::now();
            if now < entry.expires {
                return CacheLookup::Fresh(Arc::clone(&entry.addresses));
            }
            if now < entry.stale_until {
                return CacheLookup::Stale(Arc::clone(&entry.addresses));
            }
            true
        };
        if expired_hit {
            let mut cache = self
                .cache
                .write()
                .unwrap_or_else(|error| error.into_inner());
            if let Some(bucket) = cache.get_mut(&group) {
                let now = Instant::now();
                if bucket.get(key).is_some_and(|e| e.stale_until <= now) {
                    bucket.remove(key);
                }
            }
        }
        CacheLookup::Miss
    }

    fn cache_put(&self, group: usize, key: String, addresses: &Arc<[IpAddr]>, ttl: u32) {
        if addresses.is_empty() {
            return;
        }
        let ttl = ttl.clamp(CACHE_MIN_TTL, CACHE_MAX_TTL);
        let now = Instant::now();
        let expires = now + Duration::from_secs(u64::from(ttl));
        let stale_until = match self.optimistic_timeout {
            Some(grace) => expires + grace,
            None => expires,
        };
        let mut cache = self
            .cache
            .write()
            .unwrap_or_else(|error| error.into_inner());
        let replacing = cache
            .get(&group)
            .is_some_and(|bucket| bucket.contains_key(&key));
        if !replacing {
            let total: usize = cache.values().map(HashMap::len).sum();
            if total >= CACHE_ENTRIES {
                for bucket in cache.values_mut() {
                    bucket.retain(|_, entry| entry.stale_until > now);
                }
                let remaining: usize = cache.values().map(HashMap::len).sum();
                if remaining >= CACHE_ENTRIES {
                    // 优先淘汰已进入过期宽限期的陈旧条目，避免陈旧项挤占新鲜记录容量。
                    for bucket in cache.values_mut() {
                        bucket.retain(|_, entry| entry.expires > now);
                    }
                }
                let remaining: usize = cache.values().map(HashMap::len).sum();
                if remaining >= CACHE_ENTRIES {
                    // 全部条目均未过期时，驱逐 expires 最早的条目，保证新热域名仍能入缓存。
                    let earliest = cache
                        .iter()
                        .flat_map(|(&bucket_group, bucket)| {
                            bucket.iter().map(move |(entry_key, entry)| {
                                (entry.expires, bucket_group, entry_key)
                            })
                        })
                        .min_by_key(|(expires, _, _)| *expires)
                        .map(|(_, bucket_group, entry_key)| (bucket_group, entry_key.clone()));
                    if let Some((evict_group, evict_key)) = earliest
                        && let Some(bucket) = cache.get_mut(&evict_group)
                    {
                        bucket.remove(&evict_key);
                        if bucket.is_empty() {
                            cache.remove(&evict_group);
                        }
                    }
                }
            }
        }
        cache.entry(group).or_default().insert(
            key,
            CacheEntry {
                expires,
                stale_until,
                addresses: Arc::clone(addresses),
            },
        );
    }

    /// 单个后端查询；并发模式使用，失败时返回错误。
    async fn backend_lookup(backend: &Backend, domain: &str) -> io::Result<(Vec<IpAddr>, u32)> {
        match backend {
            Backend::Hickory(resolver) => {
                let response = resolver
                    .lookup_ip(domain)
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::NotFound, "DNS 解析失败"))?;
                let addresses: Vec<IpAddr> = response.iter().collect();
                if addresses.is_empty() {
                    return Err(io::Error::new(io::ErrorKind::NotFound, "DNS 无地址"));
                }
                // 用记录自身的剩余有效期。写死 60 秒会把 TTL=1 的答案复用到
                // 一分钟后：故障切换时客户端一直拿着旧地址。
                let ttl = response
                    .valid_until()
                    .saturating_duration_since(std::time::Instant::now())
                    .as_secs()
                    .min(u64::from(u32::MAX)) as u32;
                Ok((addresses, ttl))
            }
            Backend::Encrypted(encrypted) => Self::lookup_encrypted(encrypted, domain).await,
            Backend::Race(_) => Err(io::Error::other("DNS 并发后端不得嵌套")),
        }
    }

    /// 依次尝试给定加密服务器；任一服务器返回地址即成功。
    async fn lookup_encrypted(
        encrypted: &Encrypted,
        domain: &str,
    ) -> io::Result<(Vec<IpAddr>, u32)> {
        let name = Name::from_ascii(domain)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS 域名无效"))?;
        let mut last_error = None;
        for server in &encrypted.servers {
            let mut addresses = Vec::new();
            let mut errors = Vec::new();
            let mut ttl = u32::MAX;
            // 并发查询 A 与 AAAA，减半加密 DNS 往返延迟并保持 IPv4 优先顺序。
            let (a_res, aaaa_res) = tokio::join!(
                query_server(encrypted, server, &name, RecordType::A),
                query_server(encrypted, server, &name, RecordType::AAAA),
            );
            for result in [a_res, aaaa_res] {
                match result {
                    Ok((found, found_ttl)) => {
                        addresses.extend(found);
                        ttl = ttl.min(found_ttl);
                    }
                    Err(error) => errors.push(error),
                }
            }
            dedup(&mut addresses);
            if !addresses.is_empty() {
                // 没有任何有效 TTL 时使用 60 秒的保守值。
                let ttl = if ttl == u32::MAX { 60 } else { ttl };
                return Ok((addresses, ttl));
            }
            last_error = Some(
                errors
                    .pop()
                    .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "DNS 无地址")),
            );
        }
        Err(last_error.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "DNS 无地址")))
    }
}

fn dedup(addresses: &mut Vec<IpAddr>) {
    let mut seen = Vec::with_capacity(addresses.len());
    addresses.retain(|ip| {
        if seen.contains(ip) {
            false
        } else {
            seen.push(*ip);
            true
        }
    });
}

async fn query_server(
    encrypted: &Encrypted,
    server: &DnsServer,
    name: &Name,
    record_type: RecordType,
) -> io::Result<(Vec<IpAddr>, u32)> {
    let (address, tls_name) = match server {
        DnsServer::Udp(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "加密 DNS 后端收到明文服务器",
            ));
        }
        DnsServer::Tls(address) | DnsServer::Https(address, _) => {
            (*address, server_name(encrypted, *address))
        }
    };
    let query = build_query(name, record_type)?;
    match server {
        DnsServer::Tls(_) => dot_query(address, encrypted, tls_name, &query, record_type).await,
        DnsServer::Https(_, path) => {
            doh_query(address, path, encrypted, tls_name, &query, record_type).await
        }
        DnsServer::Udp(_) => unreachable!(),
    }
}

/// 配置了 `server_name` 时所有服务器共用同一校验名，否则使用服务器 IP。
fn server_name(encrypted: &Encrypted, address: SocketAddr) -> ServerName<'static> {
    encrypted
        .server_name
        .clone()
        .unwrap_or_else(|| ServerName::IpAddress(address.ip().into()))
}

fn build_query(name: &Name, record_type: RecordType) -> io::Result<Vec<u8>> {
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name.clone(), record_type));
    message
        .to_vec()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS 查询编码失败"))
}

async fn dot_exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    query: &[u8],
    record_type: RecordType,
) -> Result<(Vec<IpAddr>, u32), ExchangeError> {
    let length = u16::try_from(query.len()).map_err(|_| {
        ExchangeError::Protocol(io::Error::new(io::ErrorKind::InvalidInput, "DNS 查询过大"))
    })?;
    stream
        .write_all(&length.to_be_bytes())
        .await
        .map_err(ExchangeError::Transport)?;
    stream
        .write_all(query)
        .await
        .map_err(ExchangeError::Transport)?;
    stream.flush().await.map_err(ExchangeError::Transport)?;
    let mut length = [0u8; 2];
    stream
        .read_exact(&mut length)
        .await
        .map_err(ExchangeError::Transport)?;
    let length = u16::from_be_bytes(length) as usize;
    if length == 0 {
        return Err(ExchangeError::Transport(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS TLS 响应为空",
        )));
    }
    let mut response = vec![0u8; length];
    stream
        .read_exact(&mut response)
        .await
        .map_err(ExchangeError::Transport)?;
    parse_response(&response, record_type)
}

async fn dot_pool_return<S>(
    dot_pool: &tokio::sync::Mutex<HashMap<SocketAddr, Vec<S>>>,
    address: SocketAddr,
    stream: S,
) {
    let mut pool = dot_pool.lock().await;
    let bucket = pool.entry(address).or_default();
    if bucket.len() < DOT_POOL_PER_SERVER {
        bucket.push(stream);
    }
}

async fn dot_query_inner<S, F, Fut>(
    address: SocketAddr,
    dot_pool: &tokio::sync::Mutex<HashMap<SocketAddr, Vec<S>>>,
    query: &[u8],
    record_type: RecordType,
    connect: F,
) -> io::Result<(Vec<IpAddr>, u32)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: FnOnce() -> Fut,
    Fut: Future<Output = io::Result<S>>,
{
    // 优先复用连接池中的空闲 TLS 连接：协议错误归还连接并直接返回，
    // 仅在传输错误时丢弃失效连接并重建重查一次。
    let pooled = {
        let mut pool = dot_pool.lock().await;
        pool.get_mut(&address).and_then(Vec::pop)
    };
    if let Some(mut stream) = pooled {
        match dot_exchange(&mut stream, query, record_type).await {
            Ok(answer) => {
                dot_pool_return(dot_pool, address, stream).await;
                return Ok(answer);
            }
            Err(ExchangeError::Protocol(error)) => {
                dot_pool_return(dot_pool, address, stream).await;
                return Err(error);
            }
            Err(ExchangeError::Transport(_)) => {}
        }
    }
    let mut stream = connect().await?;
    match dot_exchange(&mut stream, query, record_type).await {
        Ok(answer) => {
            dot_pool_return(dot_pool, address, stream).await;
            Ok(answer)
        }
        Err(ExchangeError::Protocol(error)) => {
            dot_pool_return(dot_pool, address, stream).await;
            Err(error)
        }
        Err(ExchangeError::Transport(error)) => Err(error),
    }
}

async fn dot_query(
    address: SocketAddr,
    encrypted: &Encrypted,
    tls_name: ServerName<'static>,
    query: &[u8],
    record_type: RecordType,
) -> io::Result<(Vec<IpAddr>, u32)> {
    dot_query_inner(address, &encrypted.dot_pool, query, record_type, || async {
        let stream = TcpStream::connect(address).await?;
        stream.set_nodelay(true)?;
        TlsConnector::from(encrypted.tls.clone())
            .connect(tls_name, stream)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DNS TLS 握手失败"))
    })
    .await
}

async fn doh_exchange(
    client: &mut h2::client::SendRequest<bytes::Bytes>,
    uri: &str,
    query: &[u8],
    record_type: RecordType,
) -> Result<(Vec<IpAddr>, u32), ExchangeError> {
    let mut ready = client.clone().ready().await.map_err(|_| {
        ExchangeError::Transport(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "DNS HTTP/2 连接不可用",
        ))
    })?;
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::ACCEPT, "application/dns-message")
        .body(())
        .map_err(|_| {
            ExchangeError::Protocol(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS HTTPS 请求无效",
            ))
        })?;
    let (response, mut send) = ready.send_request(request, false).map_err(|_| {
        ExchangeError::Transport(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS HTTPS 请求发送失败",
        ))
    })?;
    send.send_data(bytes::Bytes::copy_from_slice(query), true)
        .map_err(|_| {
            ExchangeError::Transport(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS HTTPS 请求体发送失败",
            ))
        })?;
    let response = response.await.map_err(|_| {
        ExchangeError::Transport(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS HTTPS 响应失败",
        ))
    })?;
    if response.status() != http::StatusCode::OK {
        return Err(ExchangeError::Protocol(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS HTTPS 响应状态非 200",
        )));
    }
    if let Some(content_type) = response.headers().get(http::header::CONTENT_TYPE)
        && !content_type
            .to_str()
            .is_ok_and(|value| value.starts_with("application/dns-message"))
    {
        return Err(ExchangeError::Protocol(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS HTTPS 响应内容类型无效",
        )));
    }
    let mut body = response.into_body();
    let mut bytes = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|_| {
            ExchangeError::Transport(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS HTTPS 响应体读取失败",
            ))
        })?;
        let _ = body.flow_control().release_capacity(chunk.len());
        if bytes.len() + chunk.len() > u16::MAX as usize {
            return Err(ExchangeError::Transport(io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS HTTPS 响应过大",
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    parse_response(&bytes, record_type)
}

async fn doh_connect(
    address: SocketAddr,
    encrypted: &Encrypted,
    tls_name: ServerName<'static>,
) -> io::Result<h2::client::SendRequest<bytes::Bytes>> {
    let stream = TcpStream::connect(address).await?;
    stream.set_nodelay(true)?;
    let stream = TlsConnector::from(encrypted.tls_h2.clone())
        .connect(tls_name, stream)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DNS HTTPS 握手失败"))?;
    let (client, connection) = h2::client::handshake(stream)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DNS HTTP/2 握手失败"))?;
    // 当所有 `SendRequest` 释放（池被淘汰或 `Dns` 析构）时，`connection` 自动结束退出。
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

async fn doh_query(
    address: SocketAddr,
    path: &str,
    encrypted: &Encrypted,
    tls_name: ServerName<'static>,
    query: &[u8],
    record_type: RecordType,
) -> io::Result<(Vec<IpAddr>, u32)> {
    let authority = authority(encrypted, address)?;
    let uri = format!("https://{authority}{path}");
    let pooled = { encrypted.doh_pool.lock().await.get(&address).cloned() };
    if let Some((generation, mut client)) = pooled {
        match doh_exchange(&mut client, &uri, query, record_type).await {
            Ok(answer) => return Ok(answer),
            Err(ExchangeError::Protocol(error)) => return Err(error),
            Err(ExchangeError::Transport(_)) => {
                // 陈旧连接可能已被对端关闭：仅在代次仍匹配时淘汰，避免误删并发新建的连接。
                let mut pool = encrypted.doh_pool.lock().await;
                if pool
                    .get(&address)
                    .is_some_and(|(current, _)| *current == generation)
                {
                    pool.remove(&address);
                }
            }
        }
    }
    let mut client = doh_connect(address, encrypted, tls_name).await?;
    let generation = encrypted.doh_next_gen.fetch_add(1, Ordering::Relaxed);
    {
        encrypted
            .doh_pool
            .lock()
            .await
            .insert(address, (generation, client.clone()));
    }
    doh_exchange(&mut client, &uri, query, record_type)
        .await
        .map_err(|error| match error {
            ExchangeError::Protocol(err) | ExchangeError::Transport(err) => err,
        })
}

/// HTTPS 请求的 `:authority`：优先使用配置的校验名，否则使用服务器地址。
fn authority(encrypted: &Encrypted, address: SocketAddr) -> io::Result<String> {
    let host = match &encrypted.server_name {
        Some(ServerName::DnsName(name)) => name.as_ref().to_owned(),
        Some(ServerName::IpAddress(ip)) => std::net::IpAddr::from(*ip).to_string(),
        _ => address.ip().to_string(),
    };
    if host.contains(':') && !host.starts_with('[') {
        Ok(format!("[{host}]:{}", address.port()))
    } else {
        Ok(format!("{host}:{}", address.port()))
    }
}

fn parse_response(
    bytes: &[u8],
    record_type: RecordType,
) -> Result<(Vec<IpAddr>, u32), ExchangeError> {
    let message = Message::from_vec(bytes).map_err(|_| {
        ExchangeError::Transport(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS 响应解析失败",
        ))
    })?;
    if message.metadata.truncation {
        return Err(ExchangeError::Transport(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS 响应被截断",
        )));
    }
    if message.metadata.response_code != ResponseCode::NoError {
        return Err(ExchangeError::Protocol(io::Error::new(
            io::ErrorKind::NotFound,
            "DNS 响应码非成功",
        )));
    }
    let mut addresses = Vec::new();
    let mut ttl = u32::MAX;
    for record in &message.answers {
        match (record_type, &record.data) {
            (RecordType::A, RData::A(address)) => {
                addresses.push(IpAddr::V4(address.0));
                ttl = ttl.min(record.ttl);
            }
            (RecordType::AAAA, RData::AAAA(address)) => {
                addresses.push(IpAddr::V6(address.0));
                ttl = ttl.min(record.ttl);
            }
            _ => {}
        }
    }
    Ok((addresses, ttl))
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use hickory_resolver::{
        config::ResolveHosts,
        proto::{
            op::MessageType,
            rr::{Record, rdata::A},
        },
    };
    use tokio::net::UdpSocket;

    use super::*;

    async fn spawn_mock_dns(
        answer_ip: Ipv4Addr,
        delay: Duration,
    ) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = queries.clone();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..len]) else {
                    continue;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let mut resp =
                    Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
                resp.metadata.recursion_desired = req.metadata.recursion_desired;
                resp.metadata.recursion_available = true;
                resp.metadata.response_code = ResponseCode::NoError;
                for query in &req.queries {
                    resp.add_query(query.clone());
                    if query.query_type() == RecordType::A {
                        resp.add_answer(Record::from_rdata(
                            query.name().clone(),
                            60,
                            RData::A(A(answer_ip)),
                        ));
                    }
                }
                if let Ok(wire) = resp.to_vec() {
                    let _ = socket.send_to(&wire, peer).await;
                }
            }
        });
        (addr, queries, handle)
    }

    #[tokio::test]
    async fn optimistic_cache_returns_stale_immediately_and_deduplicates_background_refresh() {
        let fresh_ip = Ipv4Addr::new(198, 51, 100, 42);
        let stale_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let (dns_addr, query_count, server) =
            spawn_mock_dns(fresh_ip, Duration::from_millis(80)).await;

        let mut opts = ResolverOpts::default();
        opts.ip_strategy = LookupIpStrategy::Ipv4Only;
        opts.use_hosts_file = ResolveHosts::Never;
        opts.attempts = 1;
        let mut dns = Dns::new(
            udp_resolver(dns_addr, opts).unwrap(),
            16,
            Duration::from_secs(2),
        );
        dns.optimistic_timeout = Some(Duration::from_secs(300));

        // 注入一条 TTL 已过期但仍在宽限窗口内的旧缓存条目。
        let now = Instant::now();
        dns.cache.write().unwrap().entry(0).or_default().insert(
            "opt.example".to_owned(),
            CacheEntry {
                expires: now - Duration::from_secs(5),
                stale_until: now + Duration::from_secs(60),
                addresses: Arc::from([stale_ip]),
            },
        );

        let target = Target {
            host: Host::Domain("opt.example".into()),
            port: 443,
        };
        // 8 个并发查询全部应立即拿到旧地址（不等待 80ms 上游延迟），且只触发 1 次后台刷新。
        let started = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let dns = dns.clone();
            let target = target.clone();
            handles.push(tokio::spawn(async move { dns.resolve(&target).await }));
        }
        for handle in handles {
            let addrs = handle.await.unwrap().unwrap();
            assert_eq!(addrs, vec![SocketAddr::new(stale_ip, 443)]);
        }
        assert!(
            started.elapsed() < Duration::from_millis(60),
            "乐观缓存陈旧命中必须立即返回，实际耗时 {:?}",
            started.elapsed()
        );

        // 等待后台刷新完成后，缓存应更新为新地址，且上游仅收到 1 次查询。
        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(
            query_count.load(Ordering::SeqCst),
            1,
            "并发陈旧命中必须去重为单次后台刷新"
        );
        let refreshed = dns.resolve(&target).await.unwrap();
        assert_eq!(refreshed, vec![SocketAddr::new(IpAddr::V4(fresh_ip), 443)]);
        assert_eq!(query_count.load(Ordering::SeqCst), 1, "新鲜缓存应直接命中");

        // 超过 stale_until 后必须视为 miss 并前台同步解析。
        let expired = Instant::now() - Duration::from_secs(1);
        dns.cache.write().unwrap().entry(0).or_default().insert(
            "expired.example".to_owned(),
            CacheEntry {
                expires: expired - Duration::from_secs(10),
                stale_until: expired,
                addresses: Arc::from([stale_ip]),
            },
        );
        let expired_target = Target {
            host: Host::Domain("expired.example".into()),
            port: 80,
        };
        let resolved = dns.resolve(&expired_target).await.unwrap();
        assert_eq!(resolved, vec![SocketAddr::new(IpAddr::V4(fresh_ip), 80)]);

        server.abort();
    }

    #[tokio::test]
    async fn foreground_singleflight_coalesces_concurrent_cold_misses() {
        let answer_ip = Ipv4Addr::new(198, 51, 100, 77);
        let (upstream_addr, query_count, server) =
            spawn_mock_dns(answer_ip, Duration::from_millis(60)).await;

        let mut opts = default_options();
        opts.ip_strategy = LookupIpStrategy::Ipv4Only;
        opts.use_hosts_file = ResolveHosts::Never;
        let resolver = udp_resolver(upstream_addr, opts).unwrap();
        let dns = Dns::new(resolver, 16, Duration::from_secs(2));
        let target = Target {
            host: Host::Domain("sf.example".into()),
            port: 443,
        };
        let mut handles = Vec::new();
        for _ in 0..8 {
            let dns = dns.clone();
            let target = target.clone();
            handles.push(tokio::spawn(async move { dns.resolve(&target).await }));
        }
        for handle in handles {
            let addrs = handle.await.unwrap().unwrap();
            assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(answer_ip), 443)]);
        }
        assert_eq!(
            query_count.load(Ordering::SeqCst),
            1,
            "8 个并发冷缓存查询必须由 Singleflight 合并为 1 次上游查询"
        );
        server.abort();
    }

    fn build_dns_response(
        request: &Message,
        code: ResponseCode,
        answer_ip: Option<Ipv4Addr>,
    ) -> Vec<u8> {
        let mut resp = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        resp.metadata.recursion_desired = request.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.metadata.response_code = code;
        for query in &request.queries {
            resp.add_query(query.clone());
            if let Some(ip) = answer_ip
                && query.query_type() == RecordType::A
            {
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(A(ip)),
                ));
            }
        }
        resp.to_vec().unwrap()
    }

    #[test]
    fn cache_put_evicts_earliest_expiring_entry_when_full() {
        let mut opts = default_options();
        opts.use_hosts_file = ResolveHosts::Never;
        let resolver = empty_resolver(opts).unwrap();
        let dns = Dns::new(resolver, 8, Duration::from_secs(2));
        let now = Instant::now();
        let addr_a: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
        let addr_new: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))]);

        {
            let mut cache = dns.cache.write().unwrap();
            for i in 0..CACHE_ENTRIES {
                let group = i % 2;
                let expires = now + Duration::from_secs(10 + i as u64);
                cache.entry(group).or_default().insert(
                    format!("host-{i}.example"),
                    CacheEntry {
                        expires,
                        stale_until: expires,
                        addresses: Arc::clone(&addr_a),
                    },
                );
            }
        }

        // 覆盖已存在键时不驱逐其它条目。
        dns.cache_put(0, "host-2.example".to_owned(), &addr_new, 300);
        assert!(matches!(
            dns.cache_get(0, "host-0.example"),
            CacheLookup::Fresh(_)
        ));
        assert!(matches!(
            dns.cache_get(0, "host-2.example"),
            CacheLookup::Fresh(addrs) if addrs.as_ref() == addr_new.as_ref()
        ));

        // 满 1024 条未过期记录时插入新域名：必须驱逐 expires 最早的 host-0.example 并命中新域名。
        dns.cache_put(1, "hot-new.example".to_owned(), &addr_new, 300);
        assert!(matches!(
            dns.cache_get(0, "host-0.example"),
            CacheLookup::Miss
        ));
        assert!(matches!(
            dns.cache_get(1, "host-1.example"),
            CacheLookup::Fresh(_)
        ));
        assert!(matches!(
            dns.cache_get(1, "hot-new.example"),
            CacheLookup::Fresh(addrs) if addrs.as_ref() == addr_new.as_ref()
        ));
        let total: usize = dns.cache.read().unwrap().values().map(HashMap::len).sum();
        assert_eq!(total, CACHE_ENTRIES);
    }

    #[tokio::test]
    async fn dot_query_reuses_healthy_stream_on_protocol_error_and_retries_on_transport_error() {
        let server_addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
        let name = Name::from_ascii("nx.example.").unwrap();
        let query = build_query(&name, RecordType::A).unwrap();
        let answer_ip = Ipv4Addr::new(198, 51, 100, 12);

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let requests = Arc::new(AtomicUsize::new(0));
        let req_count = requests.clone();
        let server = tokio::spawn(async move {
            // 第 1 次：返回 NXDOMAIN（协议错误，保持连接）。
            let mut len = [0u8; 2];
            server_io.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
            server_io.read_exact(&mut body).await.unwrap();
            req_count.fetch_add(1, Ordering::SeqCst);
            let req = Message::from_vec(&body).unwrap();
            let wire = build_dns_response(&req, ResponseCode::NXDomain, None);
            server_io
                .write_all(&(wire.len() as u16).to_be_bytes())
                .await
                .unwrap();
            server_io.write_all(&wire).await.unwrap();
            server_io.flush().await.unwrap();

            // 第 2 次：同一连接复用成功。
            server_io.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
            server_io.read_exact(&mut body).await.unwrap();
            req_count.fetch_add(1, Ordering::SeqCst);
            let req = Message::from_vec(&body).unwrap();
            let wire = build_dns_response(&req, ResponseCode::NoError, Some(answer_ip));
            server_io
                .write_all(&(wire.len() as u16).to_be_bytes())
                .await
                .unwrap();
            server_io.write_all(&wire).await.unwrap();
            server_io.flush().await.unwrap();

            // 第 3 次：模拟传输断流。
            let _ = server_io.read_exact(&mut len).await;
            drop(server_io);
        });

        let pool = tokio::sync::Mutex::new(HashMap::from([(server_addr, vec![client_io])]));
        let connects = Arc::new(AtomicUsize::new(0));

        // 协议错误：归还健康连接，不触发重连，只发一次请求。
        let connects_c = connects.clone();
        let err = dot_query_inner(server_addr, &pool, &query, RecordType::A, || async move {
            connects_c.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::other("unexpected reconnect"))
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(connects.load(Ordering::SeqCst), 0);
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        assert_eq!(pool.lock().await.get(&server_addr).map_or(0, Vec::len), 1);

        // 复用同一连接成功。
        let connects_c = connects.clone();
        let (addrs, _) =
            dot_query_inner(server_addr, &pool, &query, RecordType::A, || async move {
                connects_c.fetch_add(1, Ordering::SeqCst);
                Err(io::Error::other("unexpected reconnect"))
            })
            .await
            .unwrap();
        assert_eq!(addrs, vec![IpAddr::V4(answer_ip)]);
        assert_eq!(connects.load(Ordering::SeqCst), 0);
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        // 传输错误：丢弃旧连接并重连一次成功。
        let connects_c = connects.clone();
        let (addrs, _) =
            dot_query_inner(server_addr, &pool, &query, RecordType::A, || async move {
                connects_c.fetch_add(1, Ordering::SeqCst);
                let (c, mut s) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut len = [0u8; 2];
                    s.read_exact(&mut len).await.unwrap();
                    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
                    s.read_exact(&mut body).await.unwrap();
                    let req = Message::from_vec(&body).unwrap();
                    let wire = build_dns_response(&req, ResponseCode::NoError, Some(answer_ip));
                    s.write_all(&(wire.len() as u16).to_be_bytes())
                        .await
                        .unwrap();
                    s.write_all(&wire).await.unwrap();
                    s.flush().await.unwrap();
                });
                Ok(c)
            })
            .await
            .unwrap();
        assert_eq!(addrs, vec![IpAddr::V4(answer_ip)]);
        assert_eq!(connects.load(Ordering::SeqCst), 1);

        server.await.unwrap();
    }

    async fn h2_pair() -> (
        h2::client::SendRequest<bytes::Bytes>,
        h2::server::Connection<tokio::io::DuplexStream, bytes::Bytes>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (client, client_conn) = h2::client::handshake(client_io).await.unwrap();
        let server_conn = h2::server::handshake(server_io).await.unwrap();
        tokio::spawn(async move {
            let _ = client_conn.await;
        });
        (client, server_conn)
    }

    #[tokio::test]
    async fn doh_query_keeps_pool_on_protocol_error_and_checks_generation_on_transport_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener); // 确保任何意外重连都立即失败，不挂起。

        let crypto = rustls::crypto::aws_lc_rs::default_provider();
        let tls = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(crypto))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let encrypted = Encrypted::new(vec![], tls, None);
        let tls_name = ServerName::IpAddress(closed_addr.ip().into());
        let query = build_query(&Name::from_ascii("nx.example.").unwrap(), RecordType::A).unwrap();

        // 1. 协议错误（NXDOMAIN / 非 200 / Content-Type 不符）不得淘汰池中代次 1 连接。
        let (client_v1, mut server_v1) = h2_pair().await;
        encrypted
            .doh_pool
            .lock()
            .await
            .insert(closed_addr, (1, client_v1));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(async move {
            // (a) NXDOMAIN
            let (req, mut respond) = server_v1.accept().await.unwrap().unwrap();
            let mut body = req.into_body();
            let mut data = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                let _ = body.flow_control().release_capacity(chunk.len());
                data.extend_from_slice(&chunk);
            }
            let wire = build_dns_response(
                &Message::from_vec(&data).unwrap(),
                ResponseCode::NXDomain,
                None,
            );
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .body(())
                .unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            send.send_data(bytes::Bytes::from(wire), true).unwrap();

            // (b) HTTP 500
            let (_req, mut respond) = server_v1.accept().await.unwrap().unwrap();
            let resp = http::Response::builder()
                .status(http::StatusCode::INTERNAL_SERVER_ERROR)
                .body(())
                .unwrap();
            respond.send_response(resp, true).unwrap();

            // (c) Content-Type 不符
            let (_req, mut respond) = server_v1.accept().await.unwrap().unwrap();
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .body(())
                .unwrap();
            respond.send_response(resp, true).unwrap();

            // (d) 模拟传输失败：先通知测试替换代次 2，再 reset 流。
            let (_req, mut respond) = server_v1.accept().await.unwrap().unwrap();
            let _ = started_tx.send(());
            let _ = drop_rx.await;
            respond.send_reset(h2::Reason::CANCEL);
            drop(server_v1);
        });

        for expected in [
            io::ErrorKind::NotFound,
            io::ErrorKind::InvalidData,
            io::ErrorKind::InvalidData,
        ] {
            let err = doh_query(
                closed_addr,
                "/dns-query",
                &encrypted,
                tls_name.clone(),
                &query,
                RecordType::A,
            )
            .await
            .unwrap_err();
            assert_eq!(err.kind(), expected);
            assert_eq!(
                encrypted
                    .doh_pool
                    .lock()
                    .await
                    .get(&closed_addr)
                    .map(|e| e.0),
                Some(1),
                "协议错误不得淘汰共享 H2 连接"
            );
        }

        // 2. 并发替换代次后，旧代次 1 的传输错误不得误删代次 2。
        let (client_v2, server_v2) = h2_pair().await;
        let query_task = {
            let encrypted = encrypted.clone();
            let tls_name = tls_name.clone();
            let query = query.clone();
            tokio::spawn(async move {
                doh_query(
                    closed_addr,
                    "/dns-query",
                    &encrypted,
                    tls_name,
                    &query,
                    RecordType::A,
                )
                .await
            })
        };
        started_rx.await.unwrap();
        encrypted
            .doh_pool
            .lock()
            .await
            .insert(closed_addr, (2, client_v2));
        let _ = drop_tx.send(());
        assert!(query_task.await.unwrap().is_err());
        assert_eq!(
            encrypted
                .doh_pool
                .lock()
                .await
                .get(&closed_addr)
                .map(|e| e.0),
            Some(2),
            "旧代次传输错误不得误删新代次连接"
        );
        drop(server_v2);
        server_task.abort();
    }
}
