//! 运行时监听器与后台服务绑定编排。

use super::*;

#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "trojan",
        feature = "transport-http"
    )),
    allow(dead_code)
)]
pub(super) struct RealityPending {
    pub(super) socket: TcpListener,
    pub(super) address: SocketAddr,
    pub(super) config: Arc<Inbound>,
    pub(super) handshakes: Arc<Semaphore>,
    #[cfg(feature = "vmess")]
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
    #[cfg(feature = "transport-http")]
    pub(super) xhttp: Option<Arc<crate::transport::xhttp::Pool>>,
    pub(super) reality: crate::config::Reality,
    pub(super) imported: crate::config::PreparedReality,
}

#[cfg(feature = "shadowtls")]
pub(super) struct ShadowTlsPending {
    pub(super) socket: TcpListener,
    pub(super) address: SocketAddr,
    pub(super) tag: String,
    pub(super) handshakes: Arc<Semaphore>,
    pub(super) proxy_protocol: Option<Arc<proxy_protocol::TrustedProxies>>,
    pub(super) prepared: Arc<crate::transport::shadowtls::Prepared>,
    pub(super) detour_tag: String,
}

pub(super) struct BindState<'a> {
    pub(super) config: &'a Config,
    #[cfg_attr(
        not(any(feature = "wireguard", feature = "transport-http")),
        allow(dead_code)
    )]
    pub(super) context: &'a Arc<Context>,
    #[cfg_attr(not(feature = "wireguard"), allow(dead_code))]
    pub(super) shared: &'a Arc<crate::forward::SharedContext>,
    #[cfg(feature = "shadowsocks")]
    pub(super) replay: Arc<shadowsocks::replay::ReplayPool>,
    #[cfg(feature = "vmess")]
    pub(super) vmess_replay: Arc<vmess::replay::ReplayPool>,
    #[cfg_attr(
        not(any(
            feature = "vless",
            feature = "vmess",
            feature = "trojan",
            feature = "transport-http"
        )),
        allow(dead_code)
    )]
    pub(super) reality_replay: Arc<tls::reality::replay::ReplayPool>,
    pub(super) reality_pending: Vec<RealityPending>,
    #[cfg(feature = "shadowtls")]
    pub(super) shadowtls_pending: Vec<ShadowTlsPending>,
    pub(super) reality_windows: HashMap<[u8; 32], u64>,
    pub(super) instances: Vec<Box<dyn crate::plugin::InboundInstance>>,
    pub(super) detours: HashMap<String, Arc<dyn crate::plugin::StreamHandler>>,
    pub(super) cert_reloads: Vec<(std::path::PathBuf, std::path::PathBuf, tls::ServerTls)>,
    pub(super) cert_slots: Vec<(std::path::PathBuf, std::path::PathBuf, tls::CertSlot)>,
    pub(super) ech_slots: Vec<(String, Arc<rustls::server::ech::ServerEchConfig>)>,
    pub(super) addresses: HashMap<String, SocketAddr>,
    #[cfg(feature = "nw3")]
    pub(super) relay_auth: HashMap<String, (String, String)>,
    pub(super) reuse_port: bool,
}

impl Server {
    pub async fn bind(config: Config) -> Result<Self> {
        Self::bind_with_options(config, false, true, None, udp::dual_stack_socket).await
    }

    /// 带可选 Linux `SO_REUSEPORT` 标记的绑定入口（供测试与自定义协调器使用）。
    pub async fn bind_with_reuse_port(config: Config, reuse_port: bool) -> Result<Self> {
        Self::bind_with_options(config, reuse_port, true, None, udp::dual_stack_socket).await
    }

    /// 跳过内部 `api` 监听绑定（由外部 [`crate::PersistentAdmin`] 跨 Rebind 持久持有）。
    pub async fn bind_without_api(config: Config, reuse_port: bool) -> Result<Self> {
        Self::bind_without_api_with_stats(config, reuse_port, None).await
    }

    /// 跳过内部 `api` 监听绑定，并可选复用既有的 `Arc<Stats>`（供重叠重绑保留排空期流量与软配额）。
    pub async fn bind_without_api_with_stats(
        config: Config,
        reuse_port: bool,
        shared_stats: Option<Arc<crate::telemetry::Stats>>,
    ) -> Result<Self> {
        Self::bind_with_options(
            config,
            reuse_port,
            false,
            shared_stats,
            udp::dual_stack_socket,
        )
        .await
    }

    #[allow(dead_code)]
    pub(super) async fn bind_with_udp_probe(
        config: Config,
        probe: fn() -> io::Result<UdpSocket>,
    ) -> Result<Self> {
        Self::bind_with_options(config, false, true, None, probe).await
    }

    async fn bind_with_options(
        config: Config,
        reuse_port: bool,
        bind_api: bool,
        shared_stats: Option<Arc<crate::telemetry::Stats>>,
        #[cfg_attr(not(feature = "shadowsocks"), allow(unused_variables))] probe: fn()
            -> io::Result<
            UdpSocket,
        >,
    ) -> Result<Self> {
        Self::check_without_router(&config)?;
        let context = Arc::new(match shared_stats {
            Some(stats) => Context::new_with_stats(&config, stats)?,
            None => Context::new(&config)?,
        });
        // 共享槽在 run 启动时初始化；bind 到 run 之间库调用方仍可通过
        // `Arc::get_mut` 注入 DNS 等测试依赖。
        let shared = crate::forward::SharedContext::new();
        let probe_root = CancellationToken::new();
        let probe_stop = Arc::new(std::sync::Mutex::new(probe_root.child_token()));
        #[cfg(feature = "shadowsocks")]
        let replay = context
            .auth
            .snapshot()
            .shadowsocks_replay()
            .unwrap_or_else(|| {
                Arc::new(shadowsocks::replay::ReplayPool::new(
                    config.limits.max_replay_entries,
                ))
            });
        #[cfg(feature = "vmess")]
        let vmess_replay = context.auth.snapshot().vmess_replay().unwrap_or_else(|| {
            Arc::new(vmess::replay::ReplayPool::new(
                config.limits.max_vmess_replay_entries,
            ))
        });
        let reality_replay = Arc::new(tls::reality::replay::ReplayPool::new(
            config.limits.max_reality_replay_entries,
        )?);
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
                        proxy_protocol: None,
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
        let mut state = BindState {
            config: &config,
            context: &context,
            shared: &shared,
            #[cfg(feature = "shadowsocks")]
            replay,
            #[cfg(feature = "vmess")]
            vmess_replay,
            reality_replay,
            reality_pending: Vec::new(),
            #[cfg(feature = "shadowtls")]
            shadowtls_pending: Vec::new(),
            reality_windows: HashMap::new(),
            instances: Vec::new(),
            detours: HashMap::new(),
            cert_reloads: Vec::new(),
            cert_slots: Vec::new(),
            ech_slots: Vec::new(),
            addresses: HashMap::new(),
            #[cfg(feature = "nw3")]
            relay_auth,
            reuse_port,
        };
        for (index, inbound) in inbounds.iter().enumerate() {
            if bind_udp::try_bind_udp_inbound(&mut state, index, inbound).await? {
                continue;
            }
            bind_tcp::bind_tcp_inbound(&mut state, index, inbound, probe).await?;
        }
        bind_tcp::finalize_reality(&mut state)?;
        #[cfg(feature = "shadowtls")]
        bind_tcp::finalize_shadowtls(&mut state)?;
        let services = services::prepare_services(&config, &context)?;
        let (api, api_address) = if bind_api {
            match &config.api {
                Some(api) => {
                    let listener = bind_tcp_listener(api.listen, reuse_port)
                        .map_err(|error| anyhow::anyhow!("API 绑定失败: {:?}", error.kind()))?;
                    let address = listener.local_addr()?;
                    (Some((listener, api.clone())), Some(address))
                }
                None => (None, None),
            }
        } else {
            (None, None)
        };
        let BindState {
            instances,
            addresses,
            cert_reloads,
            cert_slots,
            ech_slots,
            ..
        } = state;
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
            ech_slots: Arc::new(ech_slots),
            reload_fingerprint: reload_fingerprint(&config),
            blocks_hot_reload,
            apply: None,
            ready: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_socks_config(idle_ms: u64, uplink_only_ms: u64, downlink_only_ms: u64) -> Config {
        let json = serde_json::json!({
            "version": 2,
            "inbounds": [
                {"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"},
            "limits": {
                "idle_timeout_ms": idle_ms,
                "uplink_only_ms": uplink_only_ms,
                "downlink_only_ms": downlink_only_ms
            }
        });
        Config::from_json(&json.to_string()).expect("测试配置应有效")
    }

    #[tokio::test]
    async fn bind_without_api_with_stats_shares_stats_without_mutating_timeouts() {
        let shared = Arc::new(Stats::with_timeouts(1_111, 2_222, 3_333));
        let cfg1 = minimal_socks_config(1_111, 2_222, 3_333);
        let cfg2 = minimal_socks_config(4_444, 5_555, 6_666);

        let s1 = Server::bind_without_api_with_stats(cfg1, false, Some(shared.clone()))
            .await
            .expect("首个实例绑定应成功");
        let s2 = Server::bind_without_api_with_stats(cfg2, false, Some(shared.clone()))
            .await
            .expect("第二个实例绑定应成功");

        assert!(Arc::ptr_eq(&s1.stats(), &s2.stats()));
        assert!(Arc::ptr_eq(&s1.stats(), &shared));
        // 构造候选实例时不得提前修改共享 Stats 的超时配置。
        assert_eq!(
            s1.stats().idle_timeout(),
            Some(Duration::from_millis(1_111))
        );
        assert_eq!(
            s1.stats().uplink_only_timeout(),
            Some(Duration::from_millis(2_222))
        );
        assert_eq!(
            s1.stats().downlink_only_timeout(),
            Some(Duration::from_millis(3_333))
        );

        let counter = s1.stats().user_counter("socks", "alice");
        counter.add(true, 128);
        counter.add(false, 256);

        let users = s2.stats().user_snapshots();
        let alice = users
            .iter()
            .find(|entry| entry.inbound == "socks" && entry.user == "alice")
            .expect("新实例应立即可见旧实例的用户计数");
        assert_eq!(alice.uplink, 128);
        assert_eq!(alice.downlink, 256);
    }
}
