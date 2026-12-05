#[cfg(feature = "wireguard")]
use std::pin::Pin;
use std::{collections::HashMap, future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
#[cfg(feature = "wireguard")]
use ipnet::IpNet;
use tokio::{
    io::AsyncReadExt as _,
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
#[cfg(feature = "transport-kcp")]
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

#[cfg(any(feature = "vless", feature = "vmess"))]
use crate::forward::Lease;
#[cfg(feature = "shadowsocks")]
use crate::protocol::shadowsocks;
#[cfg(feature = "snell")]
use crate::protocol::snell;
#[cfg(feature = "trojan")]
use crate::protocol::trojan;
#[cfg(feature = "vless")]
use crate::protocol::vless;
#[cfg(feature = "vmess")]
use crate::protocol::vmess;
#[cfg(any(feature = "vless", feature = "vmess"))]
use crate::session::{Host, Network, Target};
use crate::{
    config::{Config, Inbound, InboundSpec, InboundTransport},
    forward::{self, Context},
    plugin::InboundInstance as _,
    protocol::{http, socks5},
    session::Command,
    telemetry::{Gauge, Stats},
    tls, transport, udp,
};

mod accept;

/// 该 NW3 入口是否应改走内部 relay，返回其地址字符串。
///
/// 只有 `out=direct` 才改写：`egress` 与用户显式配置的 SOCKS 上游必须保持
/// 原样，否则同进程里的 Egress Portal 会被指向回环，出口语义被改。
#[cfg(feature = "nw3")]
fn nw3_relay_for(
    out: &crate::config::Nw3Out,
    tag: &str,
    addresses: &HashMap<String, SocketAddr>,
    auth: &HashMap<String, (String, String)>,
) -> Option<String> {
    if !matches!(out, crate::config::Nw3Out::Direct) {
        return None;
    }
    let key = format!("{NW3_RELAY_PREFIX}{tag}");
    let address = addresses.get(&key)?;
    // 内部 relay 只供本进程使用：带随机凭据，避免同机其它进程直接借用。
    let (user, password) = auth.get(&key)?;
    Some(format!("{user}:{password}@{address}"))
}

/// 生成内部 relay 的随机凭据；十六进制，无需 URL 转义。
#[cfg(feature = "nw3")]
fn relay_credential(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    aws_lc_rs::rand::fill(&mut buffer).expect("系统随机源不可用");
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 为 NW3 注入的内部入口 tag。它不会出现在配置、导出或热重载指纹里。
/// 内部 relay 的监听地址表键前缀。真实 tag 沿用它所属 NW3 入口的 tag，
/// 否则 `route.rules[].inbounds: ["nw3-in"]` 匹配不到经 relay 的流量。
pub(crate) const NW3_RELAY_PREFIX: &str = "__nw3_relay:";

pub(crate) use accept::{ACCEPT_BACKOFF, recoverable_accept_error};
mod inbounds;
mod listener;
mod reload;
mod serve;
mod services;
#[cfg(feature = "wireguard")]
mod wireguard;
use accept::*;
use inbounds::*;
use listener::*;
pub use reload::HotReloadHandle;
pub(crate) use serve::*;
#[cfg(feature = "wireguard")]
use wireguard::*;

#[cfg(all(
    test,
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "shadowsocks",
    feature = "transport-http"
))]
#[path = "runtime_tests.rs"]
mod tests;

#[cfg(all(
    test,
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
#[path = "runtime_reality_tests.rs"]
mod reality_tests;

#[cfg(all(
    test,
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "shadowsocks",
    feature = "transport-http"
))]
#[path = "runtime_websocket_tests.rs"]
mod websocket_tests;

/// 构造 VMess 协议状态；非 VMess 入站返回 `None`。
#[cfg(feature = "vmess")]
fn prepare_vmess(
    inbound: &Inbound,
    replay: Arc<vmess::replay::ReplayPool>,
) -> Result<Option<Arc<vmess::Prepared>>> {
    let InboundSpec::Vmess(vmess) = &inbound.spec else {
        return Ok(None);
    };
    let is_quic = matches!(inbound.transport, Some(InboundTransport::Quic(_)));
    Ok(Some(Arc::new(vmess::Prepared::new(
        &vmess.users,
        replay,
        vmess::Policy {
            xudp: vmess.xudp,
            packetaddr: vmess.packetaddr,
            allow_insecure_body: !is_quic && vmess.allow_insecure_body,
            allow_authenticated_length: vmess.allow_authenticated_length,
        },
    )?)))
}

pub struct Server {
    /// 全部已绑定入站实例（TCP / UDP / QUIC / KCP / WireGuard / NW3 Portal）。
    inbounds: Vec<Box<dyn crate::plugin::InboundInstance>>,
    /// 顶层后台服务（如 `nw3_egress`、`reverse_bridge`），统一通过 `ServiceInstance` 驱动。
    services: Vec<Box<dyn crate::plugin::ServiceInstance>>,
    /// 管理/统计 API 监听；与代理业务监听分开计量。
    api: Option<(TcpListener, crate::config::ApiConfig)>,
    api_address: Option<SocketAddr>,
    context: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    probe_stop: Arc<std::sync::Mutex<CancellationToken>>,
    /// 探测任务的实例级根令牌：每一代用 `child_token()`，停机取消根。
    probe_root: CancellationToken,
    addresses: HashMap<String, SocketAddr>,
    cert_reloads: tls::ReloadHandle,
    reload_fingerprint: Option<serde_json::Value>,
    blocks_hot_reload: bool,
    /// 配置应用状态；只由 CLI 重载协调器写入。库调用者默认 `None`，
    /// 此时 `/status` 返回 `503 apply_status_unavailable`，不给假版本号。
    apply: Option<Arc<crate::apply::ApplyState>>,
}

/// 仅影响监听器生命周期的配置子集；用于判断能否热替换 `Context`。
fn reload_fingerprint(config: &Config) -> Option<serde_json::Value> {
    serde_json::to_value((
        &config.inbounds,
        &config.limits,
        &config.api,
        &config.services,
    ))
    .ok()
}

impl Server {
    pub fn check(config: &Config) -> Result<()> {
        Self::check_without_router(config)?;
        // 地理数据集引用（`geosite:` 等）在路由编译期展开；`check` 必须
        // 走到这里，否则配置写错要等到真正启动才暴露。
        crate::route::Router::new(config)?;
        Ok(())
    }

    /// 除 `Router::new` 外的所有启动前静态/资源校验；用于 `bind` 与热重载，
    /// 避免同一份配置连续编译 2–3 遍路由表与地理数据库。
    pub fn check_without_router(config: &Config) -> Result<()> {
        config.validate()?;
        if let Some(api) = &config.api {
            // 在绑定管理端口前读取并校验 token 文件，避免带错误权限启动。
            api.load_token()?;
        }
        crate::route::check_outbounds(config)?;
        for inbound in &config.inbounds {
            #[cfg(not(feature = "vless"))]
            if matches!(inbound.spec, InboundSpec::Vless(_)) {
                anyhow::bail!(
                    "入口 {} 需要 vless 功能（编译时需启用 --features vless）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "vmess"))]
            if matches!(inbound.spec, InboundSpec::Vmess(_)) {
                anyhow::bail!(
                    "入口 {} 需要 vmess 功能（编译时需启用 --features vmess）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "trojan"))]
            if matches!(inbound.spec, InboundSpec::Trojan(_)) {
                anyhow::bail!(
                    "入口 {} 需要 trojan 功能（编译时需启用 --features trojan）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "shadowsocks"))]
            if matches!(inbound.spec, InboundSpec::Shadowsocks(_)) {
                anyhow::bail!(
                    "入口 {} 需要 shadowsocks 功能（编译时需启用 --features shadowsocks）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "hysteria2"))]
            if matches!(inbound.spec, InboundSpec::Hysteria2(_)) {
                anyhow::bail!(
                    "入口 {} 需要 hysteria2 功能（编译时需启用 --features hysteria2）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "tuic"))]
            if matches!(inbound.spec, InboundSpec::Tuic(_)) {
                anyhow::bail!(
                    "入口 {} 需要 tuic 功能（编译时需启用 --features tuic）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "anytls"))]
            if matches!(inbound.spec, InboundSpec::AnyTls(_)) {
                anyhow::bail!(
                    "入口 {} 需要 anytls 功能（编译时需启用 --features anytls）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "snell"))]
            if matches!(inbound.spec, InboundSpec::Snell(_)) {
                anyhow::bail!(
                    "入口 {} 需要 snell 功能（编译时需启用 --features snell）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "naive"))]
            if matches!(inbound.spec, InboundSpec::Naive(_)) {
                anyhow::bail!(
                    "入口 {} 需要 naive 功能（编译时需启用 --features naive）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "shadowtls"))]
            if matches!(inbound.spec, InboundSpec::ShadowTls(_)) {
                anyhow::bail!(
                    "入口 {} 需要 shadowtls 功能（编译时需启用 --features shadowtls）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "transport-http"))]
            if matches!(
                inbound.transport,
                Some(
                    InboundTransport::Ws(_)
                        | InboundTransport::Grpc(_)
                        | InboundTransport::HttpUpgrade(_)
                        | InboundTransport::Xhttp(_)
                        | InboundTransport::Http(_)
                )
            ) {
                anyhow::bail!(
                    "入口 {} 需要 transport-http 功能（编译时需启用 --features transport-http）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "nw3"))]
            if matches!(inbound.spec, InboundSpec::Nw3(_)) {
                anyhow::bail!(
                    "入口 {} 需要 nw3 功能（编译时需启用 --features nw3）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "wireguard"))]
            if matches!(inbound.spec, InboundSpec::Wireguard(_)) {
                anyhow::bail!(
                    "入口 {} 需要 wireguard 功能（编译时需启用 --features wireguard）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "transport-kcp"))]
            if matches!(inbound.transport, Some(InboundTransport::Kcp(_))) {
                anyhow::bail!(
                    "入口 {} 需要 transport-kcp 功能（编译时需启用 --features transport-kcp）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "transport-quic"))]
            if matches!(inbound.transport, Some(InboundTransport::Quic(_))) {
                anyhow::bail!(
                    "入口 {} 需要 transport-quic 功能（编译时需启用 --features transport-quic）",
                    inbound.tag
                );
            }
            if let Some((certificate, private_key)) = inbound.tls_paths() {
                tls::load(certificate, private_key)?;
            }
            if let Some(reality) = inbound.reality() {
                tls::reality::check(reality)?;
            }
        }
        services::check_services(config)?;
        Ok(())
    }
    pub async fn bind(config: Config) -> Result<Self> {
        Self::bind_with_udp_probe(config, udp::dual_stack_socket).await
    }

    async fn bind_with_udp_probe(
        config: Config,
        #[cfg_attr(not(feature = "shadowsocks"), allow(unused_variables))] probe: fn()
            -> io::Result<
            UdpSocket,
        >,
    ) -> Result<Self> {
        Self::check_without_router(&config)?;
        let context = Arc::new(Context::new(&config)?);
        // 共享槽在 run 启动时初始化；bind 到 run 之间库调用方仍可通过
        // `Arc::get_mut` 注入 DNS 等测试依赖。
        let shared = crate::forward::SharedContext::new();
        let probe_root = CancellationToken::new();
        let probe_stop = Arc::new(std::sync::Mutex::new(probe_root.child_token()));
        #[cfg(feature = "shadowsocks")]
        let replay = Arc::new(shadowsocks::replay::ReplayPool::new(
            config.limits.max_replay_entries,
        ));
        #[cfg(feature = "vmess")]
        let vmess_replay = Arc::new(vmess::replay::ReplayPool::new(
            config.limits.max_vmess_replay_entries,
        ));
        #[cfg_attr(
            not(any(
                feature = "vless",
                feature = "vmess",
                feature = "trojan",
                feature = "transport-http"
            )),
            allow(unused_variables)
        )]
        let reality_replay = Arc::new(tls::reality::replay::ReplayPool::new(
            config.limits.max_reality_replay_entries,
        )?);
        #[cfg_attr(
            not(any(
                feature = "vless",
                feature = "vmess",
                feature = "trojan",
                feature = "transport-http"
            )),
            allow(dead_code)
        )]
        struct RealityPending {
            socket: TcpListener,
            address: SocketAddr,
            config: Arc<Inbound>,
            handshakes: Arc<Semaphore>,
            #[cfg(feature = "vmess")]
            vmess: Option<Arc<vmess::Prepared>>,
            #[cfg(feature = "transport-http")]
            xhttp: Option<Arc<crate::transport::xhttp::Pool>>,
            reality: crate::config::Reality,
            imported: crate::config::PreparedReality,
        }
        #[cfg(feature = "shadowtls")]
        struct ShadowTlsPending {
            socket: TcpListener,
            address: SocketAddr,
            tag: String,
            handshakes: Arc<Semaphore>,
            prepared: Arc<crate::transport::shadowtls::Prepared>,
            detour_tag: String,
        }
        let mut reality_pending: Vec<RealityPending> = Vec::new();
        #[cfg(feature = "shadowtls")]
        let mut shadowtls_pending: Vec<ShadowTlsPending> = Vec::new();
        let mut reality_windows = HashMap::<[u8; 32], u64>::new();
        let mut instances: Vec<Box<dyn crate::plugin::InboundInstance>> = Vec::new();
        let mut detours: HashMap<String, Arc<dyn crate::plugin::StreamHandler>> = HashMap::new();
        let mut cert_reloads = Vec::new();
        #[cfg_attr(
            not(any(feature = "quic", feature = "transport-kcp")),
            allow(unused_mut)
        )]
        let mut cert_slots = Vec::new();
        let mut addresses = HashMap::new();
        // 所有监听准备成功后才会进入 run；失败时局部对象析构关闭套接字。
        // NW3 的 `out` 为 `direct`（默认）时，注入一个**仅供本进程使用**的
        // loopback SOCKS5 入口，并把 Portal 的 `out` 指向它。这样 NW3 流量
        // 走本内核的 route/limits/stats，而不是让 vendored Portal 自己直连。
        //
        // 不用「改 vendor 注入 dialer」的理由：`Outlet`/`OutboundDialer` 都是
        // `pub(crate)`，注入要在 GPL 代码里维护分叉；而 `out=` 是 Nowhere 的
        // 公开契约。代价是多一次回环往返（实测 SOCKS5 转发延迟 +0.235ms）。
        #[cfg_attr(not(feature = "nw3"), allow(unused_mut))]
        let mut inbounds = config.inbounds.clone();
        #[cfg(feature = "nw3")]
        let mut relay_auth: HashMap<String, (String, String)> = HashMap::new();
        #[cfg(feature = "nw3")]
        {
            // 每个 `out=direct` 的 NW3 入口各配一个内部 SOCKS5，tag 为
            // `__nw3_relay:<原 tag>`。逐一配而不是共用一个，是因为共用会让所有
            // Portal 的出站指向同一地址（`out=egress` 也被改写），且丢失入口身份。
            let relays: Vec<(String, String)> = inbounds
                .iter()
                .filter_map(|inbound| match &inbound.spec {
                    InboundSpec::Nw3(nw3) if matches!(nw3.out, crate::config::Nw3Out::Direct) => {
                        Some((
                            inbound.tag.clone(),
                            format!("{NW3_RELAY_PREFIX}{}", inbound.tag),
                        ))
                    }
                    _ => None,
                })
                .collect();
            for (_, relay_tag) in relays.iter().rev() {
                // 放在最前：NW3 分支要能查到它实际绑定的端口（listen 端口为 0）。
                // 随机凭据只存在于本进程内存，构造的 `out` URL 不会写日志。
                let user = relay_credential(16);
                let password = relay_credential(24);
                relay_auth.insert(relay_tag.clone(), (user.clone(), password.clone()));
                inbounds.insert(
                    0,
                    Inbound {
                        tag: relay_tag.clone(),
                        listen: "127.0.0.1:0".parse().expect("静态回环地址"),
                        transport: None,
                        security: None,
                        spec: InboundSpec::Socks5(crate::config::Socks5Inbound {
                            users: vec![crate::config::User {
                                name: user,
                                password,
                            }],
                            allow_insecure: false,
                        }),
                    },
                );
            }
        }
        #[cfg_attr(not(feature = "wireguard"), allow(unused_variables))]
        for (index, inbound) in inbounds.iter().enumerate() {
            // WireGuard 只监听 UDP，握手与会话由 boringtun 驱动；隧道内 TCP/UDP
            // 经 route/direct 拨号，不创建 TUN。
            #[cfg(feature = "wireguard")]
            if let InboundSpec::Wireguard(wg) = &inbound.spec {
                let tag = &inbound.tag;
                let listen = inbound.listen;
                // 将新增入口的准备状态放到堆上，不扩大所有入口共用的 bind future。
                let (bound, server) = Box::pin(async {
                    let prepared = wireguard_server_config(
                        index,
                        &wg.private_key,
                        &wg.address,
                        &wg.peers,
                        wg.mtu,
                        wg.max_peers,
                        wg.max_tcp_connections,
                        wg.max_udp_associations,
                        wg.max_queued_datagrams,
                        wg.max_handshake_inits_per_sec,
                        wg.peer_idle_timeout_secs,
                    )?;
                    let socket = UdpSocket::bind(listen).await.map_err(|error| {
                        anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
                    })?;
                    let bound = socket.local_addr()?;
                    let server = Arc::new(
                        crate::transport::wireguard_server::WireguardServer::new(
                            Arc::new(socket),
                            prepared,
                            Arc::new(WireguardRouteDialer {
                                context: context.clone(),
                                shared: shared.clone(),
                                inbound: tag.clone(),
                            }),
                        )
                        .map_err(|error| {
                            anyhow::anyhow!("入口 {} WireGuard 初始化失败: {error}", inbound.tag())
                        })?,
                    );
                    Ok::<_, anyhow::Error>((bound, server))
                })
                .await?;
                addresses.insert(tag.clone(), bound);
                instances.push(Box::new(WireguardInbound {
                    tag: tag.clone(),
                    address: bound,
                    server,
                }));
                continue;
            }
            // Hysteria2/TUIC 只监听 UDP，不能通过通用 TCP 监听路径。
            #[cfg(feature = "hysteria2")]
            if let InboundSpec::Hysteria2(hy2) = &inbound.spec {
                let tag = &inbound.tag;
                let (certificate, private_key) = inbound
                    .tls_paths()
                    .ok_or_else(|| anyhow::anyhow!("入口 {} Hysteria2 缺少 TLS 证书", tag))?;
                let (mut loaded, slot) = tls::load_reloadable(certificate, private_key)?;
                Arc::make_mut(&mut loaded).alpn_protocols = vec![b"h3".to_vec()];
                cert_slots.push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
                let obfs_mode = hy2.obfs.as_ref().map(|obfs| {
                    let password = obfs.password.0.clone().into_bytes();
                    match obfs.kind {
                        crate::config::Hysteria2ObfsType::Salamander => {
                            crate::transport::hysteria2::ObfsMode::Salamander(password)
                        }
                        crate::config::Hysteria2ObfsType::Gecko => {
                            crate::transport::hysteria2::ObfsMode::Gecko {
                                password,
                                min_packet_size: obfs.min_packet_size.unwrap_or(512) as usize,
                                max_packet_size: obfs.max_packet_size.unwrap_or(1200) as usize,
                            }
                        }
                    }
                });
                let masquerade = match hy2.masquerade.as_ref() {
                    None => None,
                    Some(masquerade) => Some(match masquerade.kind {
                        crate::config::Hysteria2MasqueradeType::String => {
                            crate::transport::hysteria2::Masquerade::String {
                                status: masquerade.status_code.unwrap_or(200),
                                content: bytes::Bytes::from(
                                    masquerade.content.clone().unwrap_or_default().into_bytes(),
                                ),
                            }
                        }
                        crate::config::Hysteria2MasqueradeType::File => {
                            crate::transport::hysteria2::Masquerade::File {
                                directory: std::path::PathBuf::from(
                                    masquerade.directory.clone().unwrap_or_default(),
                                ),
                            }
                        }
                        crate::config::Hysteria2MasqueradeType::Proxy => {
                            let parsed = crate::config::parse_masquerade_proxy_url(
                                masquerade.url.as_deref().unwrap_or(""),
                            )
                            .map_err(|error| {
                                anyhow::anyhow!(
                                    "入口 {} Hysteria2 masquerade.proxy 无效: {error}",
                                    inbound.tag()
                                )
                            })?;
                            let tls = if parsed.tls {
                                let client_config = if masquerade.insecure {
                                    crate::tls::client_config_insecure_with_alpn(&[b"http/1.1"])?
                                } else {
                                    let ca = masquerade.ca_file.as_deref().ok_or_else(|| {
                                        anyhow::anyhow!(
                                            "入口 {} Hysteria2 https masquerade 缺少 ca_file",
                                            inbound.tag()
                                        )
                                    })?;
                                    crate::tls::client_config_with_alpn(
                                        std::path::Path::new(ca),
                                        &[b"http/1.1"],
                                    )?
                                };
                                let server_name = crate::tls::parse_server_name(&parsed.host)?;
                                Some((tokio_rustls::TlsConnector::from(client_config), server_name))
                            } else {
                                None
                            };
                            crate::transport::hysteria2::Masquerade::Proxy(Arc::new(
                                crate::transport::hysteria2::ProxyBackend {
                                    url: parsed,
                                    rewrite_host: masquerade.rewrite_host,
                                    tls,
                                    permits: Arc::new(tokio::sync::Semaphore::new(
                                        crate::transport::hysteria2::MAX_MASQUERADE_UPSTREAM_CONCURRENCY,
                                    )),
                                    api_listen: config.api.as_ref().map(|api| api.listen),
                                },
                            ))
                        }
                    }),
                };
                let bandwidth =
                    crate::transport::hysteria2::Bandwidth::from_mbps(hy2.up_mbps, hy2.down_mbps)
                        .map_err(|error| {
                        anyhow::anyhow!("入口 {} Hysteria2 带宽配置无效: {error}", inbound.tag())
                    })?;
                let congestion_control =
                    crate::transport::hysteria2::FallbackCongestion::parse_with_profile(
                        hy2.congestion_control.as_deref(),
                        hy2.bbr_profile.as_deref(),
                    )
                    .map_err(|error| {
                        anyhow::anyhow!("入口 {} Hysteria2 拥塞控制无效: {error}", inbound.tag())
                    })?;
                let options = crate::transport::hysteria2::Options::with_bandwidth(
                    tag.clone(),
                    &hy2.users,
                    obfs_mode,
                    masquerade,
                    hy2.udp,
                    bandwidth,
                    hy2.ignore_client_bandwidth,
                    Duration::from_millis(hy2.idle_timeout_ms.unwrap_or(30_000)),
                )
                .map_err(|error| {
                    anyhow::anyhow!("入口 {} Hysteria2 配置无效: {error}", inbound.tag())
                })?
                .with_congestion(congestion_control, hy2.disable_loss_compensation);
                let socket = UdpSocket::bind(inbound.listen).await.map_err(|error| {
                    anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
                })?;
                let address = socket.local_addr()?;
                addresses.insert(tag.clone(), address);
                instances.push(Box::new(Hysteria2Inbound {
                    tag: tag.clone(),
                    address,
                    socket,
                    tls: loaded,
                    options,
                }));
                continue;
            }
            #[cfg(feature = "tuic")]
            if let InboundSpec::Tuic(tuic) = &inbound.spec {
                let tag = &inbound.tag;
                let (certificate, private_key) = inbound
                    .tls_paths()
                    .ok_or_else(|| anyhow::anyhow!("入口 {} TUIC 缺少 TLS 证书", tag))?;
                let credentials = tuic
                    .users
                    .iter()
                    .map(|user| {
                        crate::transport::tuic::Credential::parse(
                            user.name.clone(),
                            &user.uuid,
                            user.password.0.clone(),
                        )
                    })
                    .collect::<io::Result<Vec<_>>>()?;
                let mut options = crate::transport::tuic::Options::from_limits(
                    tag.clone(),
                    credentials,
                    &config.limits,
                );
                if let Some(ms) = tuic.auth_timeout_ms {
                    options.auth_timeout = Duration::from_millis(ms);
                }
                if let Some(ms) = tuic.heartbeat_ms {
                    options.heartbeat = Duration::from_millis(ms);
                }
                if let Some(ms) = tuic.idle_timeout_ms {
                    options.idle_timeout = Duration::from_millis(ms);
                }
                if let Some(value) = tuic.max_streams {
                    options.max_streams = value;
                }
                if let Some(value) = &tuic.congestion_control {
                    options
                        .set_congestion_control_with_profile(value, tuic.bbr_profile.as_deref())
                        .map_err(|error| {
                            anyhow::anyhow!("入口 {} TUIC 拥塞控制配置无效: {error}", inbound.tag())
                        })?;
                }
                options.set_zero_rtt(tuic.zero_rtt_handshake.unwrap_or(false));
                options.alpn = tuic
                    .alpn
                    .iter()
                    .map(|value| value.as_bytes().to_vec())
                    .collect();
                let (loaded, slot) = tls::load_reloadable(certificate, private_key)?;
                cert_slots.push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
                let prepared = crate::transport::tuic::prepare(options, loaded)?;
                let socket = UdpSocket::bind(inbound.listen).await.map_err(|error| {
                    anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
                })?;
                let address = socket.local_addr()?;
                let socket = socket.into_std()?;
                addresses.insert(tag.clone(), address);
                instances.push(Box::new(TuicInbound {
                    tag: tag.clone(),
                    address,
                    socket,
                    prepared,
                }));
                continue;
            }
            // NW3 由 Nowhere Portal 在 run 阶段自行绑定同端口的 TCP（TLS 1.3）与 QUIC。
            #[cfg(feature = "nw3")]
            if let InboundSpec::Nw3(nw3) = &inbound.spec {
                let tag = &inbound.tag;
                // 只有 `out=direct` 的 Portal 才走内部 relay。`egress` 与用户
                // 显式配置的 SOCKS 上游必须保持原样——早期实现无条件覆盖，
                // 导致同进程里的 Egress Portal 也被指向回环，出口语义被改。
                let relay = nw3_relay_for(&nw3.out, tag, &addresses, &relay_auth);
                let portal = transport::nw3::prepare_with_out(inbound, relay.as_deref())?;
                addresses.insert(tag.clone(), inbound.listen);
                instances.push(Box::new(Nw3PortalInbound {
                    tag: tag.clone(),
                    address: inbound.listen,
                    portal,
                }));
                continue;
            }
            // XHTTP/3 只监听 UDP；QUIC 端点取代 TCP 监听路径。
            #[cfg(all(feature = "transport-http", feature = "quic"))]
            if let Some(InboundTransport::Xhttp(xhttp)) = &inbound.transport
                && xhttp.h3
            {
                let (certificate, private_key) = inbound.tls_paths().ok_or_else(|| {
                    anyhow::anyhow!("入口 {} XHTTP/3 缺少 TLS 证书", inbound.tag())
                })?;
                let (mut loaded, slot) = tls::load_reloadable(certificate, private_key)?;
                Arc::make_mut(&mut loaded).alpn_protocols = vec![b"h3".to_vec()];
                cert_slots.push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
                let vmess = prepare_vmess(inbound, vmess_replay.clone())?;
                let pool = transport::xhttp::Pool::new_with_lifecycle(
                    xhttp,
                    &config.limits,
                    context.budget(
                        forward::XHTTP_BYTES_BUDGET,
                        config.limits.xhttp_buffer_bytes,
                    ),
                    context.stats.clone(),
                    context.shutdown.clone(),
                    Some(context.children.clone()),
                );
                let socket = UdpSocket::bind(inbound.listen()).await.map_err(|error| {
                    anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
                })?;
                let address = socket.local_addr()?;
                addresses.insert(inbound.tag().to_owned(), address);
                instances.push(Box::new(XhttpH3Inbound {
                    tag: inbound.tag().to_owned(),
                    address,
                    socket,
                    tls: loaded,
                    config: Arc::new(inbound.clone()),
                    vmess,
                    pool,
                }));
                continue;
            }
            // 纯 UDP 的 dokodemo-door 直接绑定 UDP；tcp,udp 在 TCP 绑定后复用同一端口。
            if let InboundSpec::DokodemoDoor(dokodemo) = &inbound.spec
                && crate::config::dokodemo_networks(&dokodemo.network)
                    .is_some_and(|(tcp, udp)| udp && !tcp)
            {
                let socket = UdpSocket::bind(inbound.listen).await.map_err(|error| {
                    anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag, error.kind())
                })?;
                let address = socket.local_addr()?;
                addresses.insert(inbound.tag.clone(), address);
                instances.push(Box::new(DokodemoUdpInbound {
                    tag: inbound.tag.clone(),
                    address,
                    socket,
                    config: Arc::new(inbound.clone()),
                }));
                continue;
            }
            // V2Ray QUIC 只占用 UDP；TLS 1.3 与 h3 ALPN 由 QUIC 端点强制。
            #[cfg(feature = "transport-quic")]
            if matches!(inbound.transport, Some(InboundTransport::Quic(_))) {
                let (certificate, private_key) = inbound.tls_paths().ok_or_else(|| {
                    anyhow::anyhow!("入口 {} V2Ray QUIC 缺少 TLS 证书", inbound.tag())
                })?;
                let (mut loaded, slot) = tls::load_reloadable(certificate, private_key)?;
                Arc::make_mut(&mut loaded).alpn_protocols = vec![b"h3".to_vec()];
                cert_slots.push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
                let vmess = prepare_vmess(inbound, vmess_replay.clone())?;
                let socket = UdpSocket::bind(inbound.listen()).await.map_err(|error| {
                    anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
                })?;
                let address = socket.local_addr()?;
                addresses.insert(inbound.tag().to_owned(), address);
                instances.push(Box::new(V2rayQuicInbound {
                    tag: inbound.tag().to_owned(),
                    address,
                    socket,
                    tls: loaded,
                    config: Arc::new(inbound.clone()),
                    vmess,
                }));
                continue;
            }
            // mKCP 只占用 UDP：KCP 会话之上再按需套 TLS，随后复用协议入站处理。
            #[cfg(feature = "transport-kcp")]
            if let Some(InboundTransport::Kcp(kcp)) = &inbound.transport {
                let prepared = transport::kcp::prepare(kcp)?;
                let tls = match inbound.tls_paths() {
                    Some((certificate, private_key)) => {
                        let (loaded, slot) = tls::load_reloadable(certificate, private_key)?;
                        cert_slots.push((
                            certificate.to_path_buf(),
                            private_key.to_path_buf(),
                            slot,
                        ));
                        Some(TlsAcceptor::from(loaded))
                    }
                    None => None,
                };
                let vmess = prepare_vmess(inbound, vmess_replay.clone())?;
                let socket = UdpSocket::bind(inbound.listen()).await.map_err(|error| {
                    anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
                })?;
                let address = socket.local_addr()?;
                addresses.insert(inbound.tag().to_owned(), address);
                instances.push(Box::new(KcpInbound {
                    tag: inbound.tag().to_owned(),
                    address,
                    socket,
                    prepared,
                    tls,
                    config: Arc::new(inbound.clone()),
                    vmess,
                }));
                continue;
            }
            let tls = if let Some(tls_cfg) = inbound.tls_server() {
                let (certificate, private_key) =
                    (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
                let alpn = match (&inbound.spec, &inbound.transport) {
                    (_, Some(InboundTransport::Ws(_) | InboundTransport::HttpUpgrade(_))) => {
                        vec![b"http/1.1".to_vec()]
                    }
                    (_, Some(InboundTransport::Grpc(_))) => vec![b"h2".to_vec()],
                    (_, Some(InboundTransport::Xhttp(_) | InboundTransport::Http(_)))
                    | (InboundSpec::Http(_) | InboundSpec::Naive(_), _) => {
                        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
                    }
                    _ => Vec::new(),
                };
                let ktls = tls::KtlsOptions {
                    kernel_tx: tls_cfg.kernel_tx,
                    kernel_rx: tls_cfg.kernel_rx,
                };
                let server_tls =
                    tls::ServerTls::new_with_ktls(tls::load(certificate, private_key)?, alpn, ktls);
                cert_reloads.push((
                    certificate.to_path_buf(),
                    private_key.to_path_buf(),
                    server_tls.clone(),
                ));
                Some(server_tls)
            } else {
                None
            };
            let paired_udp = matches!(inbound.spec, InboundSpec::Shadowsocks(_))
                || matches!(&inbound.spec, InboundSpec::Naive(naive) if naive.h3)
                || matches!(
                    &inbound.spec,
                    InboundSpec::DokodemoDoor(dokodemo)
                        if crate::config::dokodemo_networks(&dokodemo.network)
                            .is_some_and(|(_, udp)| udp)
                );
            let (socket, mut bound_udp) = if paired_udp {
                let (tcp, udp) = bind_tcp_udp(inbound.listen()).await.map_err(|error| {
                    anyhow::anyhow!(
                        "入口 {} TCP/UDP联合绑定失败: {:?}",
                        inbound.tag(),
                        error.kind()
                    )
                })?;
                (tcp, Some(udp))
            } else {
                (
                    TcpListener::bind(inbound.listen()).await.map_err(|error| {
                        anyhow::anyhow!("入口 {} 绑定失败: {:?}", inbound.tag(), error.kind())
                    })?,
                    None,
                )
            };
            let address = socket.local_addr()?;
            // 同一 Naive 入口的 TCP/TLS 与 QUIC 共用握手预算。
            let handshakes = Arc::new(Semaphore::new(config.limits.max_handshakes));
            #[cfg(feature = "naive")]
            if let InboundSpec::Naive(naive) = &inbound.spec
                && naive.h3
            {
                let (certificate, private_key) = inbound.tls_paths().ok_or_else(|| {
                    anyhow::anyhow!("入口 {} Naive H3 缺少 TLS 证书", inbound.tag)
                })?;
                let (loaded_h3, slot) = tls::load_reloadable(certificate, private_key)?;
                cert_slots.push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
                let udp = bound_udp
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("Naive H3 UDP未联合准备"))?;
                instances.push(Box::new(NaiveH3Inbound {
                    tag: inbound.tag.clone(),
                    address,
                    socket: udp,
                    tls: loaded_h3,
                    config: Arc::new(inbound.clone()),
                    handshakes: handshakes.clone(),
                }));
            }
            #[cfg(feature = "shadowsocks")]
            let shadowsocks = if let InboundSpec::Shadowsocks(ss) = &inbound.spec {
                let keys = crate::config::prepare_shadowsocks(
                    ss.method,
                    &ss.password,
                    ss.users.as_deref(),
                    index,
                )?;
                if ss.method.is_2022() {
                    let probe = probe().map_err(|error| {
                        anyhow::anyhow!(
                            "入口 {} 双栈UDP能力不可用: {:?}",
                            inbound.tag(),
                            error.kind()
                        )
                    })?;
                    drop(probe);
                }
                let udp = bound_udp
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("Shadowsocks UDP未联合准备"))?;
                crate::util::prepare_udp_buffers(&udp).map_err(|error| {
                    anyhow::anyhow!("入口 {} UDP缓冲准备失败: {:?}", inbound.tag(), error.kind())
                })?;
                let prepared = Arc::new(shadowsocks::Prepared {
                    keys,
                    inbound: index,
                    replay: replay.clone(),
                });
                instances.push(Box::new(ShadowsocksUdpInbound {
                    tag: inbound.tag.clone(),
                    address,
                    socket: udp,
                    prepared: prepared.clone(),
                }));
                Some(prepared)
            } else {
                None
            };
            #[cfg(feature = "vmess")]
            let vmess = prepare_vmess(inbound, vmess_replay.clone())?;
            #[cfg(feature = "transport-http")]
            let xhttp = match &inbound.transport {
                Some(InboundTransport::Xhttp(xhttp)) => {
                    Some(crate::transport::xhttp::Pool::new_with_lifecycle(
                        xhttp,
                        &config.limits,
                        context.budget(
                            forward::XHTTP_BYTES_BUDGET,
                            config.limits.xhttp_buffer_bytes,
                        ),
                        context.stats.clone(),
                        context.shutdown.clone(),
                        Some(context.children.clone()),
                    ))
                }
                _ => None,
            };
            #[cfg(feature = "vless")]
            let vless_encryption = if let Some(value) = inbound.decryption() {
                match crate::config::vless_encryption::parse(value)? {
                    Some(decryption) => Some(Arc::new(
                        crate::transport::vless_encryption::Prepared::new(
                            &decryption,
                            config.limits.max_replay_entries,
                        )
                        .map_err(|error| {
                            anyhow::anyhow!(
                                "入口 {} VLESS Encryption 配置无效: {error}",
                                inbound.tag()
                            )
                        })?,
                    )),
                    None => None,
                }
            } else {
                None
            };
            if let Some(reality) = inbound.reality() {
                let imported = reality.prepare()?;
                reality_windows
                    .entry(imported.public_key)
                    .and_modify(|window| *window = (*window).max(reality.max_time_diff_ms))
                    .or_insert(reality.max_time_diff_ms);
                addresses.insert(inbound.tag().to_owned(), address);
                reality_pending.push(RealityPending {
                    socket,
                    address,
                    config: Arc::new(inbound.clone()),
                    handshakes,
                    #[cfg(feature = "vmess")]
                    vmess,
                    #[cfg(feature = "transport-http")]
                    xhttp,
                    reality: reality.clone(),
                    imported,
                });
                continue;
            }
            #[cfg(feature = "shadowtls")]
            if let InboundSpec::ShadowTls(stls) = &inbound.spec {
                let mut server_targets = Vec::with_capacity(stls.handshake_for_server_name.len());
                for (name, target) in &stls.handshake_for_server_name {
                    server_targets.push((name.clone(), target.target()?));
                }
                let wildcard = match stls.wildcard_sni {
                    None => crate::transport::shadowtls::WildcardSni::Off,
                    Some(crate::config::ShadowTlsWildcardSni::Authed) => {
                        crate::transport::shadowtls::WildcardSni::Authed
                    }
                    Some(crate::config::ShadowTlsWildcardSni::All) => {
                        crate::transport::shadowtls::WildcardSni::All
                    }
                };
                let prepared = Arc::new(
                    crate::transport::shadowtls::Prepared::new(
                        inbound.tag.clone(),
                        &stls.users,
                        stls.handshake.target()?,
                        server_targets,
                        stls.strict_mode,
                        wildcard,
                    )
                    .map_err(|error| {
                        anyhow::anyhow!("入口 {} ShadowTLS 配置无效: {error}", inbound.tag())
                    })?,
                );
                addresses.insert(inbound.tag().to_owned(), address);
                shadowtls_pending.push(ShadowTlsPending {
                    socket,
                    address,
                    tag: inbound.tag.clone(),
                    handshakes,
                    prepared,
                    detour_tag: stls.detour.clone(),
                });
                continue;
            }
            if let InboundSpec::DokodemoDoor(dokodemo) = &inbound.spec
                && crate::config::dokodemo_networks(&dokodemo.network).is_some_and(|(_, udp)| udp)
            {
                let socket = bound_udp
                    .take()
                    .ok_or_else(|| anyhow::anyhow!("Dokodemo UDP未联合准备"))?;
                instances.push(Box::new(DokodemoUdpInbound {
                    tag: inbound.tag.clone(),
                    address,
                    socket,
                    config: Arc::new(inbound.clone()),
                }));
            }
            #[cfg(feature = "snell")]
            let snell = if let InboundSpec::Snell(snell) = &inbound.spec {
                let snell_mode = if snell.version == 6 {
                    match snell.mode.as_deref() {
                        None | Some("default") => crate::protocol::snell::Mode::Default,
                        Some("unshaped") => crate::protocol::snell::Mode::Unshaped,
                        Some("unsafe-raw") => crate::protocol::snell::Mode::UnsafeRaw,
                        _ => return Err(anyhow::anyhow!("Snell v6 mode 无效")),
                    }
                } else {
                    crate::protocol::snell::Mode::Shaped
                };
                Some(Arc::new(
                    crate::protocol::snell::Prepared::new(
                        snell.psk.0.clone().into_bytes(),
                        snell
                            .users
                            .iter()
                            .map(|user| crate::protocol::snell::SnellUser {
                                name: user.name.clone(),
                                user_key: user.userkey.0.clone().into_bytes(),
                            })
                            .collect(),
                        snell.version,
                        snell_mode,
                        config.limits.max_replay_entries,
                    )
                    .and_then(|prepared| prepared.with_obfs(snell.obfs_mode.as_deref()))
                    .map_err(|error| {
                        anyhow::anyhow!("入口 {} Snell 配置无效: {error}", inbound.tag())
                    })?,
                ))
            } else {
                None
            };
            let inbound_arc = Arc::new(inbound.clone());
            #[cfg(feature = "transport-http")]
            let security = tls
                .as_ref()
                .filter(|_| uses_security(inbound))
                .map(|tls| tls::InboundSecurity::Tls(tls.clone()));
            let detour: Option<Arc<dyn crate::plugin::StreamHandler>> =
                if inbound.transport.is_none() {
                    match &inbound.spec {
                        #[cfg(feature = "shadowsocks")]
                        InboundSpec::Shadowsocks(_) => shadowsocks.as_ref().map(|prepared| {
                            Arc::new(ShadowsocksStreamHandler {
                                tag: inbound.tag.clone(),
                                prepared: prepared.clone(),
                            }) as Arc<dyn crate::plugin::StreamHandler>
                        }),
                        #[cfg(feature = "snell")]
                        InboundSpec::Snell(_) => snell.as_ref().map(|prepared| {
                            Arc::new(SnellStreamHandler {
                                tag: inbound.tag.clone(),
                                prepared: prepared.clone(),
                            }) as Arc<dyn crate::plugin::StreamHandler>
                        }),
                        InboundSpec::Socks5(v) => Some(Arc::new(Socks5StreamHandler {
                            tag: inbound.tag.clone(),
                            users: v.users.clone(),
                        })),
                        InboundSpec::Http(v) => Some(Arc::new(HttpStreamHandler {
                            tag: inbound.tag.clone(),
                            users: v.users.clone(),
                        })),
                        InboundSpec::Mixed(v) => Some(Arc::new(MixedStreamHandler {
                            tag: inbound.tag.clone(),
                            users: v.users.clone(),
                        })),
                        #[cfg(feature = "vmess")]
                        InboundSpec::Vmess(_) if tls.is_none() => vmess.as_ref().map(|prepared| {
                            Arc::new(PlainVmessStreamHandler {
                                tag: inbound.tag.clone(),
                                prepared: prepared.clone(),
                            }) as Arc<dyn crate::plugin::StreamHandler>
                        }),
                        _ => None,
                    }
                } else {
                    None
                };
            let handler: Arc<dyn crate::plugin::TcpHandler> =
                match (&inbound.spec, &inbound.transport) {
                    #[cfg(feature = "transport-http")]
                    (_, Some(InboundTransport::Grpc(_))) => Arc::new(GrpcTcpHandler {
                        config: inbound_arc.clone(),
                        security,
                        vmess,
                    }),
                    #[cfg(feature = "naive")]
                    (InboundSpec::Naive(_), _) => Arc::new(NaiveTcpHandler {
                        config: inbound_arc.clone(),
                        tls,
                    }),
                    #[cfg(feature = "anytls")]
                    (InboundSpec::AnyTls(_), _) => Arc::new(AnyTlsTcpHandler {
                        prepared: Arc::new(
                            crate::transport::anytls::Prepared::from_inbound(&inbound_arc)
                                .map_err(|error| {
                                    anyhow::anyhow!(
                                        "AnyTLS 入站 {} 初始化失败: {error}",
                                        inbound.tag()
                                    )
                                })?,
                        ),
                        tls,
                    }),
                    #[cfg(feature = "transport-http")]
                    (_, Some(InboundTransport::HttpUpgrade(_))) => {
                        Arc::new(HttpUpgradeTcpHandler {
                            config: inbound_arc.clone(),
                            security,
                            vmess,
                        })
                    }
                    (InboundSpec::DokodemoDoor(_), _) => Arc::new(DokodemoTcpHandler {
                        config: inbound_arc.clone(),
                    }),
                    #[cfg(feature = "transport-http")]
                    (_, Some(InboundTransport::Http(_))) => Arc::new(V2rayHttpTcpHandler {
                        config: inbound_arc.clone(),
                        tls,
                        vmess,
                    }),
                    #[cfg(feature = "transport-http")]
                    (_, Some(InboundTransport::Xhttp(_))) => Arc::new(XhttpTcpHandler {
                        config: inbound_arc.clone(),
                        security,
                        vmess,
                        pool: xhttp.ok_or_else(|| anyhow::anyhow!("XHTTP 会话表未准备"))?,
                    }),
                    #[cfg(feature = "transport-http")]
                    (_, Some(InboundTransport::Ws(_))) => Arc::new(WsTcpHandler {
                        config: inbound_arc.clone(),
                        security,
                        vmess,
                    }),
                    #[cfg(feature = "snell")]
                    (InboundSpec::Snell(_), _) => Arc::new(SnellTcpHandler {
                        tag: inbound.tag.clone(),
                        prepared: snell.ok_or_else(|| anyhow::anyhow!("Snell 状态未准备"))?,
                    }),
                    #[cfg(feature = "vmess")]
                    (InboundSpec::Vmess(_), None) => Arc::new(VmessTcpHandler {
                        tag: inbound.tag.clone(),
                        tls,
                        vmess: vmess.ok_or_else(|| anyhow::anyhow!("VMess 状态未准备"))?,
                    }),
                    (InboundSpec::Socks5(s), None) => Arc::new(Socks5TcpHandler {
                        tag: inbound.tag.clone(),
                        users: s.users.clone(),
                    }),
                    (InboundSpec::Http(h), None) => Arc::new(HttpTcpHandler {
                        tag: inbound.tag.clone(),
                        users: h.users.clone(),
                        tls,
                    }),
                    (InboundSpec::Mixed(m), None) => Arc::new(MixedTcpHandler {
                        tag: inbound.tag.clone(),
                        users: m.users.clone(),
                        tls,
                    }),
                    #[cfg(feature = "shadowsocks")]
                    (InboundSpec::Shadowsocks(_), None) => Arc::new(ShadowsocksTcpHandler {
                        tag: inbound.tag.clone(),
                        prepared: shadowsocks
                            .ok_or_else(|| anyhow::anyhow!("Shadowsocks 状态未准备"))?,
                    }),
                    #[cfg(feature = "trojan")]
                    (InboundSpec::Trojan(t), None) => Arc::new(TrojanTcpHandler {
                        tag: inbound.tag.clone(),
                        users: Arc::new(crate::protocol::trojan::PreparedUsers::new(&t.users)),
                        fallbacks: t.fallbacks.clone(),
                        tls: tls.ok_or_else(|| anyhow::anyhow!("Trojan 缺少 TLS 配置"))?,
                    }),
                    #[cfg(feature = "vless")]
                    (InboundSpec::Vless(v), None) => Arc::new(VlessTcpHandler {
                        tag: inbound.tag.clone(),
                        users: Arc::new(crate::protocol::vless::PreparedUsers::new(&v.users)),
                        xudp: v.xudp,
                        fallbacks: v.fallbacks.clone(),
                        tls,
                        vless_encryption,
                    }),
                    _ => anyhow::bail!("入站 {} 缺少受支持的 TCP 处理器", inbound.tag()),
                };
            addresses.insert(inbound.tag().to_owned(), address);
            let instance = TcpInbound {
                tag: inbound.tag.clone(),
                address,
                socket,
                handshakes,
                per_ip_handshakes: config.limits.per_ip_handshakes,
                max_handshakes: config.limits.max_handshakes,
                route_classified: is_route_classified(inbound),
                handler,
                detour,
            };
            if let Some(detour) = instance.as_detour() {
                detours.insert(instance.tag().to_owned(), detour);
            }
            instances.push(Box::new(instance));
        }
        #[cfg(not(any(
            feature = "vless",
            feature = "vmess",
            feature = "trojan",
            feature = "transport-http"
        )))]
        if let Some(pending) = reality_pending.into_iter().next() {
            anyhow::bail!(
                "REALITY 入站 {} 缺少受支持的 TCP 处理器",
                pending.config.tag()
            );
        }
        #[cfg(any(
            feature = "vless",
            feature = "vmess",
            feature = "trojan",
            feature = "transport-http"
        ))]
        {
            let bound: Arc<[SocketAddr]> = addresses.values().copied().collect::<Vec<_>>().into();
            for pending in reality_pending {
                let window = reality_windows[&pending.imported.public_key];
                let prepared = Arc::new(tls::reality::Prepared::new(
                    pending.reality,
                    pending.imported,
                    reality_replay.clone(),
                    Duration::from_millis(2 * window + 1000),
                    bound.clone(),
                    reality_alpn(&pending.config),
                )?);
                #[cfg(feature = "transport-http")]
                let security = uses_security(&pending.config)
                    .then(|| tls::InboundSecurity::Reality(prepared.clone()));
                let handler: Arc<dyn crate::plugin::TcpHandler> =
                    match (&pending.config.spec, &pending.config.transport) {
                        #[cfg(feature = "transport-http")]
                        (_, Some(InboundTransport::Grpc(_))) => Arc::new(GrpcTcpHandler {
                            config: pending.config.clone(),
                            security,
                            vmess: pending.vmess,
                        }),
                        #[cfg(feature = "transport-http")]
                        (_, Some(InboundTransport::HttpUpgrade(_))) => {
                            Arc::new(HttpUpgradeTcpHandler {
                                config: pending.config.clone(),
                                security,
                                vmess: pending.vmess,
                            })
                        }
                        #[cfg(feature = "transport-http")]
                        (_, Some(InboundTransport::Xhttp(_))) => Arc::new(XhttpTcpHandler {
                            config: pending.config.clone(),
                            security,
                            vmess: pending.vmess,
                            pool: pending
                                .xhttp
                                .ok_or_else(|| anyhow::anyhow!("XHTTP 会话表未准备"))?,
                        }),
                        #[cfg(feature = "transport-http")]
                        (_, Some(InboundTransport::Ws(_))) => Arc::new(WsTcpHandler {
                            config: pending.config.clone(),
                            security,
                            vmess: pending.vmess,
                        }),
                        #[cfg(feature = "vmess")]
                        (InboundSpec::Vmess(_), None) => Arc::new(VmessRealityTcpHandler {
                            tag: pending.config.tag.clone(),
                            vmess: pending
                                .vmess
                                .ok_or_else(|| anyhow::anyhow!("VMess 状态未准备"))?,
                            reality: prepared,
                        }),
                        #[cfg(feature = "trojan")]
                        (InboundSpec::Trojan(t), None) => Arc::new(TrojanRealityTcpHandler {
                            tag: pending.config.tag.clone(),
                            users: Arc::new(crate::protocol::trojan::PreparedUsers::new(&t.users)),
                            reality: prepared,
                        }),
                        #[cfg(feature = "vless")]
                        (InboundSpec::Vless(v), None) => Arc::new(VlessRealityTcpHandler {
                            tag: pending.config.tag.clone(),
                            users: Arc::new(crate::protocol::vless::PreparedUsers::new(&v.users)),
                            xudp: v.xudp,
                            reality: prepared,
                        }),
                        _ => anyhow::bail!(
                            "REALITY 入站 {} 缺少受支持的 TCP 处理器",
                            pending.config.tag()
                        ),
                    };
                instances.push(Box::new(TcpInbound {
                    tag: pending.config.tag.clone(),
                    address: pending.address,
                    socket: pending.socket,
                    handshakes: pending.handshakes,
                    per_ip_handshakes: config.limits.per_ip_handshakes,
                    max_handshakes: config.limits.max_handshakes,
                    route_classified: is_route_classified(&pending.config),
                    handler,
                    detour: None,
                }));
            }
        }
        // ShadowTLS 的 detour 目标在同一次绑定完成后解析，避免入口顺序依赖。
        #[cfg(feature = "shadowtls")]
        for pending in shadowtls_pending {
            let detour = detours.get(&pending.detour_tag).cloned().ok_or_else(|| {
                anyhow::anyhow!(
                    "ShadowTLS detour 目标 {} 不是受支持的明文入站",
                    pending.detour_tag
                )
            })?;
            instances.push(Box::new(TcpInbound {
                tag: pending.tag,
                address: pending.address,
                socket: pending.socket,
                handshakes: pending.handshakes,
                per_ip_handshakes: config.limits.per_ip_handshakes,
                max_handshakes: config.limits.max_handshakes,
                route_classified: true,
                handler: Arc::new(ShadowTlsTcpHandler {
                    prepared: pending.prepared,
                    detour,
                }),
                detour: None,
            }));
        }
        let services = services::prepare_services(&config, &context)?;
        let (api, api_address) = match &config.api {
            Some(api) => {
                let listener = TcpListener::bind(api.listen)
                    .await
                    .map_err(|error| anyhow::anyhow!("API 绑定失败: {:?}", error.kind()))?;
                let address = listener.local_addr()?;
                (Some((listener, api.clone())), Some(address))
            }
            None => (None, None),
        };
        let blocks_hot_reload = instances
            .iter()
            .any(|instance| instance.blocks_hot_reload())
            || services.iter().any(|service| !service.allows_hot_reload());
        Ok(Self {
            inbounds: instances,
            services,
            api,
            api_address,
            context,
            shared,
            probe_stop,
            probe_root,
            addresses,
            cert_reloads: tls::ReloadHandle::with_slots(cert_reloads, cert_slots),
            reload_fingerprint: reload_fingerprint(&config),
            blocks_hot_reload,
            apply: None,
        })
    }
    /// 证书轮换句柄；`run` 会消费 `Server`，因此必须在启动前取得。
    ///
    /// 仅覆盖 TCP/TLS 入口；QUIC、mKCP、REALITY 与 ShadowTLS 的证书仍需
    /// 通过完整重启更新。
    pub fn reload_handle(&self) -> tls::ReloadHandle {
        self.cert_reloads.clone()
    }

    /// 零停机热重载句柄；仅在入口、limits、API 与后台服务配置未变化且不含
    /// 不可热重载的入站/服务（如 NW3 Portal / Dokodemo UDP）时生效，否则返回
    /// `false` 由调用方走完整重启。
    pub fn hot_reload_handle(&self) -> HotReloadHandle {
        HotReloadHandle {
            shared: self.shared.clone(),
            probe_stop: self.probe_stop.clone(),
            probe_root: self.probe_root.clone(),
            fingerprint: self.reload_fingerprint.clone(),
            blocks_hot_reload: self.blocks_hot_reload,
        }
    }
    /// 附加配置应用状态句柄。只由 CLI 重载协调器调用；重建与回退都必须
    /// 复用同一个 `Arc`，否则面板会看到 `instance_id` 变化而无法确认。
    pub fn with_apply_state(mut self, apply: Arc<crate::apply::ApplyState>) -> Self {
        self.apply = Some(apply);
        self
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn handshakes(&self, index: usize) -> Arc<Semaphore> {
        self.inbounds[index]
            .handshakes()
            .expect("测试入口应为 TCP 入站")
    }

    pub fn local_addr(&self, tag: &str) -> Option<SocketAddr> {
        self.addresses.get(tag).copied()
    }
    /// 管理/统计 API 的实际监听地址；未配置时为 `None`。
    pub fn api_addr(&self) -> Option<SocketAddr> {
        self.api_address
    }
    pub fn stats(&self) -> Arc<Stats> {
        self.context.stats.clone()
    }
    pub async fn run(self, stop: CancellationToken) -> Result<()> {
        // 不让新增监听器 driver 扩大调用方（例如 join!）的内联状态机。
        Box::pin(self.run_with_tasks(stop, JoinSet::new())).await
    }

    async fn run_with_tasks(
        self,
        stop: CancellationToken,
        mut tasks: JoinSet<io::Result<()>>,
    ) -> Result<()> {
        self.shared.replace(self.context.clone());
        let slots = Arc::new(Semaphore::new(self.context.limits.max_connections));
        let grpc_slots = Arc::new(Semaphore::new(self.context.limits.max_grpc_streams));
        let force = CancellationToken::new();
        let probe_token = crate::sync::locked(&self.probe_stop).clone();
        self.context.spawn_urltest_probes(probe_token.clone());
        let run_ctx = crate::plugin::InboundRunContext {
            context: self.context.clone(),
            shared: self.shared.clone(),
            slots,
            grpc_slots,
            stop: stop.clone(),
            force: force.clone(),
        };
        for service in self.services {
            tracing::debug!(event = "service_starting", service = service.tag());
            tasks.spawn(service.run(self.context.clone(), stop.clone(), force.clone()));
        }
        if let Some((listener, api)) = self.api {
            tasks.spawn(crate::admin::serve(
                listener,
                api,
                self.context.stats.clone(),
                self.context.connections.clone(),
                self.apply.clone(),
                stop.clone(),
                force.clone(),
            ));
        }
        for inbound in self.inbounds {
            tracing::debug!(
                event = "inbound_starting",
                inbound = inbound.tag(),
                address = ?inbound.local_addr()
            );
            tasks.spawn(inbound.run(run_ctx.clone()));
        }
        tracing::info!(event = "ready", listeners = self.addresses.len());
        // 启动就绪才提交待定终态：把「取得 socket」报成「已启动」会让面板
        // 在真正可用之前就确认成功。
        if let Some(apply) = &self.apply {
            apply.commit_pending();
        }
        let mut tick =
            tokio::time::interval(Duration::from_millis(self.context.limits.stats_interval_ms));
        let mut failure = None;
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                result = tasks.join_next(), if !tasks.is_empty() => {
                    match result {
                        Some(Ok(Ok(()))) => {},
                        Some(Ok(Err(error))) => failure = Some(anyhow::anyhow!("监听任务失败: {:?}", error.kind())),
                        Some(Err(_)) => failure = Some(anyhow::anyhow!("监听任务异常退出")),
                        None => {},
                    }
                    stop.cancel();
                    break;
                }
                _ = tick.tick() => {
                    let snapshot = self.context.stats.snapshot();
                    tracing::info!(event="stats", connections=snapshot.connections,tcp_flows=snapshot.tcp_flows,udp_associations=snapshot.udp_associations,grpc_streams=snapshot.grpc_streams,xhttp_sessions=snapshot.xhttp_sessions,uplink=snapshot.uplink,downlink=snapshot.downlink,dropped=snapshot.dropped,rejected=snapshot.rejected);
                }
            }
        }
        stop.cancel();
        let drained = timeout(
            Duration::from_millis(self.context.limits.shutdown_timeout_ms),
            async {
                while let Some(result) = tasks.join_next().await {
                    if !matches!(result, Ok(Ok(()))) {
                        // 只在没有更早的错误时记录：否则真正的根因（例如
                        // `accept()` 的 EMFILE）会被这条笼统信息覆盖掉。
                        failure.get_or_insert_with(|| anyhow::anyhow!("停止监听任务失败"));
                    }
                }
            },
        )
        .await
        .is_ok();
        let forced = if drained {
            0
        } else {
            self.context.stats.snapshot().connections
        };
        force.cancel();
        // 取消根令牌：热重载可能已经换过几代，启动时那份不是当前任务。
        self.probe_root.cancel();
        while let Some(result) = tasks.join_next().await {
            if !matches!(result, Ok(Ok(()))) {
                failure.get_or_insert_with(|| anyhow::anyhow!("停止监听任务失败"));
            }
        }
        // GlobalID 宽限期关联属于本实例，停机时必须主动释放，否则其映射
        // 任务会阻塞下面的子任务等待，最长可达宽限期。
        #[cfg(any(feature = "vless", feature = "vmess"))]
        crate::mux::release_instance(&self.context);
        // 关闭当前及热重载后的出站池与驱动（WireGuard/QUIC/Hysteria2/TUIC 等），
        // 并清空 `self.shared`，避免热重载引用悬挂导致停机后出站驱动无法退出。
        if let Some(current) = self.shared.take() {
            current.router.close_outbound_pools();
            current.outbound_stop.cancel();
        }
        self.context.router.close_outbound_pools();
        self.context.outbound_stop.cancel();
        // 反向 Portal 的载体任务不依赖出站池：单独唤醒它们，否则 Bridge
        // 仍在线时读任务会一直等下一帧，停机挂在这里。
        self.context.shutdown.cancel();
        // 父任务取消会触发 UDP JoinSet 析构；等待追踪器确认子任务真正释放资源。
        self.context.children.close();
        self.context.children.wait().await;
        tracing::info!(event = "stopped", forced_connections = forced);
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[cfg(all(test, feature = "nw3"))]
mod nw3_relay_tests {
    use super::*;
    use crate::config::Nw3Out;

    fn addresses(tag: &str) -> HashMap<String, SocketAddr> {
        let mut map = HashMap::new();
        map.insert(
            format!("{NW3_RELAY_PREFIX}{tag}"),
            "127.0.0.1:12345".parse().unwrap(),
        );
        map
    }

    fn auth(tag: &str) -> HashMap<String, (String, String)> {
        HashMap::from([(
            format!("{NW3_RELAY_PREFIX}{tag}"),
            ("user".to_owned(), "pass".to_owned()),
        )])
    }

    /// `out=direct` 必须改走内部 relay：否则 NW3 流量绕过 route/limits/stats。
    #[test]
    fn direct_uses_the_internal_relay() {
        let relay = nw3_relay_for(
            &Nw3Out::Direct,
            "nw3-in",
            &addresses("nw3-in"),
            &auth("nw3-in"),
        );
        // 内部 relay 带随机凭据，地址相同但必须带 user:pass。
        assert_eq!(relay.as_deref(), Some("user:pass@127.0.0.1:12345"));
    }

    /// `out=egress` 与显式 SOCKS 上游**不得**被改写。
    ///
    /// 早期实现无条件覆盖，同进程里两种 Portal 并存时，`egress` 那个也会被
    /// 指向回环 SOCKS——出口语义被改，且所有 Portal 共用同一地址。
    #[test]
    fn egress_and_explicit_socks_keep_their_out() {
        let all = addresses("nw3-in");
        let auth = auth("nw3-in");
        assert!(nw3_relay_for(&Nw3Out::Egress, "nw3-in", &all, &auth).is_none());
        assert!(
            nw3_relay_for(
                &Nw3Out::Socks("10.0.0.1:1080".into()),
                "nw3-in",
                &all,
                &auth
            )
            .is_none()
        );
    }

    /// relay 只按自己的 tag 取地址：两个 direct Portal 不互相串用。
    #[test]
    fn relays_are_per_inbound_tag() {
        let mut all = addresses("first");
        all.insert(
            format!("{NW3_RELAY_PREFIX}second"),
            "127.0.0.1:23456".parse().unwrap(),
        );
        let auth = HashMap::from([
            (
                format!("{NW3_RELAY_PREFIX}first"),
                ("u1".to_owned(), "p1".to_owned()),
            ),
            (
                format!("{NW3_RELAY_PREFIX}second"),
                ("u2".to_owned(), "p2".to_owned()),
            ),
        ]);
        assert_eq!(
            nw3_relay_for(&Nw3Out::Direct, "first", &all, &auth).as_deref(),
            Some("u1:p1@127.0.0.1:12345")
        );
        assert_eq!(
            nw3_relay_for(&Nw3Out::Direct, "second", &all, &auth).as_deref(),
            Some("u2:p2@127.0.0.1:23456")
        );
        // 没有对应 relay 的 tag 返回 None，而不是借用别人的地址。
        assert!(nw3_relay_for(&Nw3Out::Direct, "third", &all, &auth).is_none());
    }
}
