//! TCP 入站、联合 TCP/UDP 入站及 REALITY / ShadowTLS 延迟定型绑定。

#[cfg(feature = "shadowtls")]
use super::bind::ShadowTlsPending;
use super::bind::{BindState, RealityPending};
use super::*;

pub(super) fn load_tls_ech(
    tls_cfg: &crate::config::TlsServer,
    tag: &str,
) -> Result<Option<Arc<rustls::server::ech::ServerEchConfig>>> {
    let Some(ech) = &tls_cfg.ech else {
        return Ok(None);
    };
    let prev: Vec<(&str, &str)> = ech
        .previous_keys
        .iter()
        .map(|k| (k.config.as_str(), k.private_key.as_str()))
        .collect();
    let cfg = tls::ech::load_server_ech_with_previous(&ech.config, &ech.private_key, &prev)
        .map_err(|error| anyhow::anyhow!("入口 {tag} ECH 配置无效: {error}"))?;
    Ok(Some(cfg))
}

pub(super) fn load_and_register_ech(
    state: &mut BindState<'_>,
    tls_cfg: &crate::config::TlsServer,
    tag: &str,
) -> Result<Option<Arc<rustls::server::ech::ServerEchConfig>>> {
    let Some(ech) = load_tls_ech(tls_cfg, tag)? else {
        return Ok(None);
    };
    state.ech_slots.push((tag.to_owned(), ech.clone()));
    Ok(Some(ech))
}

fn prepare_tcp_tls(
    state: &mut BindState<'_>,
    inbound: &Inbound,
) -> Result<(
    Option<tls::ServerTls>,
    Option<Arc<rustls::server::ech::ServerEchConfig>>,
)> {
    let Some(tls_cfg) = inbound.tls_server() else {
        return Ok((None, None));
    };
    let (certificate, private_key) = (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
    let alpn = match (&inbound.spec, &inbound.transport) {
        (_, Some(InboundTransport::Ws(_) | InboundTransport::HttpUpgrade(_)))
        | (InboundSpec::Sudoku(_), _) => vec![b"http/1.1".to_vec()],
        (_, Some(InboundTransport::Grpc(_))) | (InboundSpec::TrustTunnel(_), _) => {
            vec![b"h2".to_vec()]
        }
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
    let ech = load_and_register_ech(state, tls_cfg, inbound.tag())?;
    let server_tls = tls::ServerTls::new_with_options(
        tls::load(certificate, private_key)?,
        alpn,
        ktls,
        ech.clone(),
    );
    state.cert_reloads.push((
        certificate.to_path_buf(),
        private_key.to_path_buf(),
        server_tls.clone(),
    ));
    Ok((Some(server_tls), ech))
}

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
fn prepare_h3_setup(
    state: &mut BindState<'_>,
    inbound: &Inbound,
    tcp_ech: Option<&Arc<rustls::server::ech::ServerEchConfig>>,
    bound_udp: &mut Option<UdpSocket>,
    label: &str,
    missing_udp_msg: &str,
) -> Result<(UdpSocket, Arc<rustls::ServerConfig>)> {
    let tls_cfg = inbound
        .tls_server()
        .ok_or_else(|| anyhow::anyhow!("入口 {} {label} H3 缺少 TLS 证书", inbound.tag))?;
    let (certificate, private_key) = (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
    let (mut loaded_h3, slot) = tls::load_reloadable(certificate, private_key)?;
    if let Some(ech) = tcp_ech.cloned() {
        Arc::make_mut(&mut loaded_h3).ech = Some(ech);
    }
    state
        .cert_slots
        .push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
    let udp = bound_udp
        .take()
        .ok_or_else(|| anyhow::anyhow!("{missing_udp_msg}"))?;
    Ok((udp, loaded_h3))
}

fn trusted_proxies(inbound: &Inbound) -> Option<Arc<proxy_protocol::TrustedProxies>> {
    inbound
        .proxy_protocol
        .as_ref()
        .map(|pp| Arc::new(proxy_protocol::TrustedProxies::new(&pp.trusted_proxies)))
}

struct TcpInboundParams {
    tag: String,
    address: SocketAddr,
    socket: TcpListener,
    handshakes: Arc<Semaphore>,
    route_classified: bool,
    proxy_protocol: Option<Arc<proxy_protocol::TrustedProxies>>,
    handler: Arc<dyn crate::plugin::TcpHandler>,
    detour: Option<Arc<dyn crate::plugin::StreamHandler>>,
}

fn push_tcp_inbound(state: &mut BindState<'_>, params: TcpInboundParams) {
    let instance = TcpInbound {
        tag: params.tag,
        address: params.address,
        socket: params.socket,
        handshakes: params.handshakes,
        per_ip_handshakes: state.config.limits.per_ip_handshakes,
        max_handshakes: state.config.limits.max_handshakes,
        route_classified: params.route_classified,
        proxy_protocol: params.proxy_protocol,
        handler: params.handler,
        detour: params.detour,
    };
    if let Some(detour) = instance.as_detour() {
        state.detours.insert(instance.tag().to_owned(), detour);
    }
    state.instances.push(Box::new(instance));
}

#[cfg(feature = "transport-http")]
fn build_http_transport_handler(
    config: &Arc<Inbound>,
    security: Option<tls::InboundSecurity>,
    vmess: Option<Arc<vmess::Prepared>>,
    xhttp: Option<Arc<crate::transport::xhttp::Pool>>,
) -> Result<Option<Arc<dyn crate::plugin::TcpHandler>>> {
    let handler: Arc<dyn crate::plugin::TcpHandler> = match &config.transport {
        Some(InboundTransport::Grpc(_)) => Arc::new(GrpcTcpHandler {
            config: config.clone(),
            security,
            vmess,
        }),
        Some(InboundTransport::HttpUpgrade(_)) => Arc::new(HttpUpgradeTcpHandler {
            config: config.clone(),
            security,
            vmess,
        }),
        Some(InboundTransport::Xhttp(_)) => Arc::new(XhttpTcpHandler {
            config: config.clone(),
            security,
            vmess,
            pool: xhttp.ok_or_else(|| anyhow::anyhow!("XHTTP 会话表未准备"))?,
        }),
        Some(InboundTransport::Ws(_)) => Arc::new(WsTcpHandler {
            config: config.clone(),
            security,
            vmess,
        }),
        _ => return Ok(None),
    };
    Ok(Some(handler))
}

fn build_detour(
    inbound: &Inbound,
    tls: Option<&tls::ServerTls>,
    #[cfg(feature = "shadowsocks")] shadowsocks: Option<&Arc<shadowsocks::Prepared>>,
    #[cfg(feature = "snell")] snell: Option<&Arc<crate::protocol::snell::Prepared>>,
    #[cfg(feature = "vmess")] vmess: Option<&Arc<vmess::Prepared>>,
) -> Option<Arc<dyn crate::plugin::StreamHandler>> {
    if inbound.transport.is_some() {
        return None;
    }
    match &inbound.spec {
        #[cfg(feature = "shadowsocks")]
        InboundSpec::Shadowsocks(_) => shadowsocks.map(|prepared| {
            Arc::new(ShadowsocksStreamHandler {
                tag: inbound.tag.clone(),
                prepared: prepared.clone(),
            }) as Arc<dyn crate::plugin::StreamHandler>
        }),
        #[cfg(feature = "snell")]
        InboundSpec::Snell(_) => snell.map(|prepared| {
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
        InboundSpec::Vmess(_) if tls.is_none() => vmess.map(|prepared| {
            Arc::new(PlainVmessStreamHandler {
                tag: inbound.tag.clone(),
                prepared: prepared.clone(),
            }) as Arc<dyn crate::plugin::StreamHandler>
        }),
        _ => {
            let _ = tls;
            None
        }
    }
}

#[cfg(feature = "snell")]
fn prepare_snell_inbound(
    state: &BindState<'_>,
    inbound: &Inbound,
) -> Result<Option<Arc<crate::protocol::snell::Prepared>>> {
    let InboundSpec::Snell(snell) = &inbound.spec else {
        return Ok(None);
    };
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
    let prepared = crate::protocol::snell::Prepared::new(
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
        state.config.limits.max_replay_entries,
    )
    .and_then(|prepared| prepared.with_obfs(snell.obfs_mode.as_deref()))
    .map_err(|error| anyhow::anyhow!("入口 {} Snell 配置无效: {error}", inbound.tag()))?;
    Ok(Some(Arc::new(prepared)))
}

#[cfg(feature = "shadowtls")]
fn push_shadowtls_pending(
    state: &mut BindState<'_>,
    inbound: &Inbound,
    stls: &crate::config::ShadowTlsInbound,
    socket: TcpListener,
    address: SocketAddr,
    handshakes: Arc<Semaphore>,
) -> Result<()> {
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
        .map_err(|error| anyhow::anyhow!("入口 {} ShadowTLS 配置无效: {error}", inbound.tag()))?,
    );
    state.addresses.insert(inbound.tag().to_owned(), address);
    state.shadowtls_pending.push(ShadowTlsPending {
        socket,
        address,
        tag: inbound.tag.clone(),
        handshakes,
        proxy_protocol: trusted_proxies(inbound),
        prepared,
        detour_tag: stls.detour.clone(),
    });
    Ok(())
}

pub(super) async fn bind_tcp_inbound(
    state: &mut BindState<'_>,
    #[cfg_attr(not(feature = "shadowsocks"), allow(unused_variables))] index: usize,
    inbound: &Inbound,
    #[cfg_attr(not(feature = "shadowsocks"), allow(unused_variables))] probe: fn() -> io::Result<
        UdpSocket,
    >,
) -> Result<()> {
    #[cfg_attr(
        not(any(feature = "naive", feature = "trusttunnel")),
        allow(unused_variables)
    )]
    let (tls, tcp_ech) = prepare_tcp_tls(state, inbound)?;
    let paired_udp = matches!(inbound.spec, InboundSpec::Shadowsocks(_))
        || matches!(&inbound.spec, InboundSpec::Naive(naive) if naive.h3)
        || matches!(&inbound.spec, InboundSpec::TrustTunnel(tt) if tt.h3)
        || matches!(
            &inbound.spec,
            InboundSpec::DokodemoDoor(dokodemo)
                if crate::config::dokodemo_networks(&dokodemo.network)
                    .is_some_and(|(_, udp)| udp)
        );
    let (socket, mut bound_udp) = if paired_udp {
        let (tcp, udp) = bind_tcp_udp(inbound.listen(), state.reuse_port)
            .await
            .map_err(|error| {
                anyhow::anyhow!(
                    "入口 {} TCP/UDP联合绑定失败: {:?}",
                    inbound.tag(),
                    error.kind()
                )
            })?;
        (tcp, Some(udp))
    } else {
        (
            bind_tcp_listener(inbound.listen(), state.reuse_port).map_err(|error| {
                anyhow::anyhow!("入口 {} 绑定失败: {:?}", inbound.tag(), error.kind())
            })?,
            None,
        )
    };
    let address = socket.local_addr()?;
    // 同一 Naive 入口的 TCP/TLS 与 QUIC 共用握手预算。
    let handshakes = Arc::new(Semaphore::new(state.config.limits.max_handshakes));
    #[cfg(feature = "naive")]
    if let InboundSpec::Naive(naive) = &inbound.spec
        && naive.h3
    {
        let (udp, loaded_h3) = prepare_h3_setup(
            state,
            inbound,
            tcp_ech.as_ref(),
            &mut bound_udp,
            "Naive",
            "Naive H3 UDP未联合准备",
        )?;
        state.instances.push(Box::new(NaiveH3Inbound {
            tag: inbound.tag.clone(),
            address,
            socket: udp,
            tls: loaded_h3,
            config: Arc::new(inbound.clone()),
            handshakes: handshakes.clone(),
        }));
    }
    #[cfg(feature = "trusttunnel")]
    if let InboundSpec::TrustTunnel(tt) = &inbound.spec
        && tt.h3
    {
        let (udp, loaded_h3) = prepare_h3_setup(
            state,
            inbound,
            tcp_ech.as_ref(),
            &mut bound_udp,
            "TrustTunnel",
            "TrustTunnel H3 UDP 未联合准备",
        )?;
        state.instances.push(Box::new(TrustTunnelH3Inbound {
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
            drop(probe().map_err(|error| {
                anyhow::anyhow!(
                    "入口 {} 双栈UDP能力不可用: {:?}",
                    inbound.tag(),
                    error.kind()
                )
            })?);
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
            replay: state.replay.clone(),
        });
        state.instances.push(Box::new(ShadowsocksUdpInbound {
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
    let vmess = prepare_vmess(inbound, state.vmess_replay.clone())?;
    #[cfg(feature = "transport-http")]
    let xhttp = match &inbound.transport {
        Some(InboundTransport::Xhttp(xhttp)) => {
            Some(crate::transport::xhttp::Pool::new_with_lifecycle(
                xhttp,
                &state.config.limits,
                state.context.budget(
                    forward::XHTTP_BYTES_BUDGET,
                    state.config.limits.xhttp_buffer_bytes,
                ),
                state.context.stats.clone(),
                state.context.shutdown.clone(),
                Some(state.context.children.clone()),
            ))
        }
        _ => None,
    };
    #[cfg(feature = "vless")]
    let vless_encryption = match inbound.decryption() {
        Some(value) => match crate::config::vless_encryption::parse(value)? {
            Some(decryption) => Some(Arc::new(
                crate::transport::vless_encryption::Prepared::new(
                    &decryption,
                    state.config.limits.max_replay_entries,
                )
                .map_err(|error| {
                    anyhow::anyhow!("入口 {} VLESS Encryption 配置无效: {error}", inbound.tag())
                })?,
            )),
            None => None,
        },
        None => None,
    };
    if let Some(reality) = inbound.reality() {
        let imported = reality.prepare()?;
        state
            .reality_windows
            .entry(imported.public_key)
            .and_modify(|window| *window = (*window).max(reality.max_time_diff_ms))
            .or_insert(reality.max_time_diff_ms);
        state.addresses.insert(inbound.tag().to_owned(), address);
        state.reality_pending.push(RealityPending {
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
        return Ok(());
    }
    #[cfg(feature = "shadowtls")]
    if let InboundSpec::ShadowTls(stls) = &inbound.spec {
        return push_shadowtls_pending(state, inbound, stls, socket, address, handshakes);
    }
    if let InboundSpec::DokodemoDoor(dokodemo) = &inbound.spec
        && crate::config::dokodemo_networks(&dokodemo.network).is_some_and(|(_, udp)| udp)
    {
        let socket = bound_udp
            .take()
            .ok_or_else(|| anyhow::anyhow!("Dokodemo UDP未联合准备"))?;
        state.instances.push(Box::new(DokodemoUdpInbound {
            tag: inbound.tag.clone(),
            address,
            socket,
            config: Arc::new(inbound.clone()),
        }));
    }
    #[cfg(feature = "snell")]
    let snell = prepare_snell_inbound(state, inbound)?;
    let inbound_arc = Arc::new(inbound.clone());
    let detour = build_detour(
        inbound,
        tls.as_ref(),
        #[cfg(feature = "shadowsocks")]
        shadowsocks.as_ref(),
        #[cfg(feature = "snell")]
        snell.as_ref(),
        #[cfg(feature = "vmess")]
        vmess.as_ref(),
    );
    #[cfg(feature = "transport-http")]
    let security = tls
        .as_ref()
        .filter(|_| uses_security(inbound))
        .map(|tls| tls::InboundSecurity::Tls(tls.clone()));
    #[cfg(feature = "transport-http")]
    let transport_handler =
        build_http_transport_handler(&inbound_arc, security, vmess.clone(), xhttp)?;
    #[cfg(not(feature = "transport-http"))]
    let transport_handler: Option<Arc<dyn crate::plugin::TcpHandler>> = None;
    let handler: Arc<dyn crate::plugin::TcpHandler> = match transport_handler {
        Some(handler) => handler,
        None => match (&inbound.spec, &inbound.transport) {
            #[cfg(feature = "naive")]
            (InboundSpec::Naive(_), _) => Arc::new(NaiveTcpHandler {
                config: inbound_arc.clone(),
                tls,
            }),
            #[cfg(feature = "trusttunnel")]
            (InboundSpec::TrustTunnel(_), _) => Arc::new(TrustTunnelTcpHandler {
                config: inbound_arc.clone(),
                tls,
            }),
            #[cfg(feature = "sudoku")]
            (InboundSpec::Sudoku(sudoku_cfg), _) => Arc::new(SudokuTcpHandler {
                prepared: Arc::new(
                    crate::protocol::sudoku::PreparedInbound::from_config_with_lifecycle(
                        &inbound.tag,
                        sudoku_cfg,
                        state.context.shutdown.clone(),
                        Some(state.context.children.clone()),
                    )
                    .map_err(|error| {
                        anyhow::anyhow!("Sudoku 入站 {} 初始化失败: {error}", inbound.tag())
                    })?,
                ),
                tls,
            }),
            #[cfg(feature = "anytls")]
            (InboundSpec::AnyTls(_), _) => Arc::new(AnyTlsTcpHandler {
                prepared: Arc::new(
                    crate::transport::anytls::Prepared::from_inbound(&inbound_arc).map_err(
                        |error| {
                            anyhow::anyhow!("AnyTLS 入站 {} 初始化失败: {error}", inbound.tag())
                        },
                    )?,
                ),
                tls,
            }),
            (InboundSpec::DokodemoDoor(_), _) => Arc::new(DokodemoTcpHandler {
                config: inbound_arc.clone(),
            }),
            #[cfg(feature = "transport-http")]
            (_, Some(InboundTransport::Http(_))) => Arc::new(V2rayHttpTcpHandler {
                config: inbound_arc.clone(),
                tls,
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
                prepared: shadowsocks.ok_or_else(|| anyhow::anyhow!("Shadowsocks 状态未准备"))?,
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
        },
    };
    state.addresses.insert(inbound.tag().to_owned(), address);
    push_tcp_inbound(
        state,
        TcpInboundParams {
            tag: inbound.tag.clone(),
            address,
            socket,
            handshakes,
            route_classified: is_route_classified(inbound),
            proxy_protocol: trusted_proxies(inbound),
            handler,
            detour,
        },
    );
    Ok(())
}

pub(super) fn finalize_reality(state: &mut BindState<'_>) -> Result<()> {
    let reality_pending = std::mem::take(&mut state.reality_pending);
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
        let bound: Arc<[SocketAddr]> = state.addresses.values().copied().collect::<Vec<_>>().into();
        for pending in reality_pending {
            let window = state.reality_windows[&pending.imported.public_key];
            let prepared = Arc::new(tls::reality::Prepared::new(
                pending.reality,
                pending.imported,
                state.reality_replay.clone(),
                Duration::from_millis(2 * window + 1000),
                bound.clone(),
                reality_alpn(&pending.config),
            )?);
            #[cfg(feature = "transport-http")]
            let security = uses_security(&pending.config)
                .then(|| tls::InboundSecurity::Reality(prepared.clone()));
            #[cfg(feature = "transport-http")]
            let transport_handler = build_http_transport_handler(
                &pending.config,
                security,
                pending.vmess.clone(),
                pending.xhttp,
            )?;
            #[cfg(not(feature = "transport-http"))]
            let transport_handler: Option<Arc<dyn crate::plugin::TcpHandler>> = None;
            let handler: Arc<dyn crate::plugin::TcpHandler> = match transport_handler {
                Some(handler) => handler,
                None => match (&pending.config.spec, &pending.config.transport) {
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
                },
            };
            push_tcp_inbound(
                state,
                TcpInboundParams {
                    tag: pending.config.tag.clone(),
                    address: pending.address,
                    socket: pending.socket,
                    handshakes: pending.handshakes,
                    route_classified: is_route_classified(&pending.config),
                    proxy_protocol: trusted_proxies(&pending.config),
                    handler,
                    detour: None,
                },
            );
        }
    }
    Ok(())
}

// ShadowTLS 的 detour 目标在同一次绑定完成后解析，避免入口顺序依赖。
#[cfg(feature = "shadowtls")]
pub(super) fn finalize_shadowtls(state: &mut BindState<'_>) -> Result<()> {
    for pending in std::mem::take(&mut state.shadowtls_pending) {
        let detour = state
            .detours
            .get(&pending.detour_tag)
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "ShadowTLS detour 目标 {} 不是受支持的明文入站",
                    pending.detour_tag
                )
            })?;
        push_tcp_inbound(
            state,
            TcpInboundParams {
                tag: pending.tag,
                address: pending.address,
                socket: pending.socket,
                handshakes: pending.handshakes,
                route_classified: true,
                proxy_protocol: pending.proxy_protocol,
                handler: Arc::new(ShadowTlsTcpHandler {
                    prepared: pending.prepared,
                    detour,
                }),
                detour: None,
            },
        );
    }
    Ok(())
}
