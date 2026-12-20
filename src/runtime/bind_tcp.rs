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
    let (tls, tcp_ech) = if let Some(tls_cfg) = inbound.tls_server() {
        let (certificate, private_key) =
            (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
        let alpn = match (&inbound.spec, &inbound.transport) {
            (_, Some(InboundTransport::Ws(_) | InboundTransport::HttpUpgrade(_)))
            | (InboundSpec::Sudoku(_), _) => {
                vec![b"http/1.1".to_vec()]
            }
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
        (Some(server_tls), ech)
    } else {
        (None, None)
    };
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
        let tls_cfg = inbound
            .tls_server()
            .ok_or_else(|| anyhow::anyhow!("入口 {} Naive H3 缺少 TLS 证书", inbound.tag))?;
        let (certificate, private_key) =
            (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
        let (mut loaded_h3, slot) = tls::load_reloadable(certificate, private_key)?;
        if let Some(ech) = tcp_ech.clone() {
            Arc::make_mut(&mut loaded_h3).ech = Some(ech);
        }
        state
            .cert_slots
            .push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
        let udp = bound_udp
            .take()
            .ok_or_else(|| anyhow::anyhow!("Naive H3 UDP未联合准备"))?;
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
        let tls_cfg = inbound
            .tls_server()
            .ok_or_else(|| anyhow::anyhow!("入口 {} TrustTunnel H3 缺少 TLS 证书", inbound.tag))?;
        let (certificate, private_key) =
            (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
        let (mut loaded_h3, slot) = tls::load_reloadable(certificate, private_key)?;
        if let Some(ech) = tcp_ech.clone() {
            Arc::make_mut(&mut loaded_h3).ech = Some(ech);
        }
        state
            .cert_slots
            .push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
        let udp = bound_udp
            .take()
            .ok_or_else(|| anyhow::anyhow!("TrustTunnel H3 UDP 未联合准备"))?;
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
    let vless_encryption = if let Some(value) = inbound.decryption() {
        match crate::config::vless_encryption::parse(value)? {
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
        }
    } else {
        None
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
        state.addresses.insert(inbound.tag().to_owned(), address);
        state.shadowtls_pending.push(ShadowTlsPending {
            socket,
            address,
            tag: inbound.tag.clone(),
            handshakes,
            proxy_protocol: inbound
                .proxy_protocol
                .as_ref()
                .map(|pp| Arc::new(proxy_protocol::TrustedProxies::new(&pp.trusted_proxies))),
            prepared,
            detour_tag: stls.detour.clone(),
        });
        return Ok(());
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
                state.config.limits.max_replay_entries,
            )
            .and_then(|prepared| prepared.with_obfs(snell.obfs_mode.as_deref()))
            .map_err(|error| anyhow::anyhow!("入口 {} Snell 配置无效: {error}", inbound.tag()))?,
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
    let detour: Option<Arc<dyn crate::plugin::StreamHandler>> = if inbound.transport.is_none() {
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
    let handler: Arc<dyn crate::plugin::TcpHandler> = match (&inbound.spec, &inbound.transport) {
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
                    |error| anyhow::anyhow!("AnyTLS 入站 {} 初始化失败: {error}", inbound.tag()),
                )?,
            ),
            tls,
        }),
        #[cfg(feature = "transport-http")]
        (_, Some(InboundTransport::HttpUpgrade(_))) => Arc::new(HttpUpgradeTcpHandler {
            config: inbound_arc.clone(),
            security,
            vmess,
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
    };
    state.addresses.insert(inbound.tag().to_owned(), address);
    let instance = TcpInbound {
        tag: inbound.tag.clone(),
        address,
        socket,
        handshakes,
        per_ip_handshakes: state.config.limits.per_ip_handshakes,
        max_handshakes: state.config.limits.max_handshakes,
        route_classified: is_route_classified(inbound),
        proxy_protocol: inbound
            .proxy_protocol
            .as_ref()
            .map(|pp| Arc::new(proxy_protocol::TrustedProxies::new(&pp.trusted_proxies))),
        handler,
        detour,
    };
    if let Some(detour) = instance.as_detour() {
        state.detours.insert(instance.tag().to_owned(), detour);
    }
    state.instances.push(Box::new(instance));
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
            state.instances.push(Box::new(TcpInbound {
                tag: pending.config.tag.clone(),
                address: pending.address,
                socket: pending.socket,
                handshakes: pending.handshakes,
                per_ip_handshakes: state.config.limits.per_ip_handshakes,
                max_handshakes: state.config.limits.max_handshakes,
                route_classified: is_route_classified(&pending.config),
                proxy_protocol: pending
                    .config
                    .proxy_protocol
                    .as_ref()
                    .map(|pp| Arc::new(proxy_protocol::TrustedProxies::new(&pp.trusted_proxies))),
                handler,
                detour: None,
            }));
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
        state.instances.push(Box::new(TcpInbound {
            tag: pending.tag,
            address: pending.address,
            socket: pending.socket,
            handshakes: pending.handshakes,
            per_ip_handshakes: state.config.limits.per_ip_handshakes,
            max_handshakes: state.config.limits.max_handshakes,
            route_classified: true,
            proxy_protocol: pending.proxy_protocol,
            handler: Arc::new(ShadowTlsTcpHandler {
                prepared: pending.prepared,
                detour,
            }),
            detour: None,
        }));
    }
    Ok(())
}
