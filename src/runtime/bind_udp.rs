//! 非 TCP / UDP / QUIC / KCP / WireGuard / NW3 入站绑定。

use super::bind::BindState;
use super::*;

pub(super) async fn try_bind_udp_inbound(
    state: &mut BindState<'_>,
    #[cfg_attr(not(feature = "wireguard"), allow(unused_variables))] index: usize,
    inbound: &Inbound,
) -> Result<bool> {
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
            let socket = bind_udp_socket(listen, state.reuse_port).map_err(|error| {
                anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
            })?;
            let bound = socket.local_addr()?;
            let server = Arc::new(
                crate::transport::wireguard_server::WireguardServer::new(
                    Arc::new(socket),
                    prepared,
                    Arc::new(WireguardRouteDialer {
                        context: state.context.clone(),
                        shared: state.shared.clone(),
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
        state.addresses.insert(tag.clone(), bound);
        state.instances.push(Box::new(WireguardInbound {
            tag: tag.clone(),
            address: bound,
            server,
        }));
        return Ok(true);
    }
    // Hysteria2/TUIC 只监听 UDP，不能通过通用 TCP 监听路径。
    #[cfg(feature = "hysteria2")]
    if let InboundSpec::Hysteria2(hy2) = &inbound.spec {
        let tag = &inbound.tag;
        let tls_cfg = inbound
            .tls_server()
            .ok_or_else(|| anyhow::anyhow!("入口 {} Hysteria2 缺少 TLS 证书", tag))?;
        let (certificate, private_key) =
            (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
        let (mut loaded, slot) = tls::load_reloadable(certificate, private_key)?;
        Arc::make_mut(&mut loaded).alpn_protocols = vec![b"h3".to_vec()];
        if let Some(ech) = &tls_cfg.ech {
            Arc::make_mut(&mut loaded).ech = Some(
                tls::ech::load_server_ech(&ech.config, &ech.private_key)
                    .map_err(|error| anyhow::anyhow!("入口 {} ECH 配置无效: {error}", tag))?,
            );
        }
        state
            .cert_slots
            .push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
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
                            api_listen: state.config.api.as_ref().map(|api| api.listen),
                        },
                    ))
                }
            }),
        };
        let bandwidth =
            crate::transport::hysteria2::Bandwidth::from_mbps(hy2.up_mbps, hy2.down_mbps).map_err(
                |error| anyhow::anyhow!("入口 {} Hysteria2 带宽配置无效: {error}", inbound.tag()),
            )?;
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
        .map_err(|error| anyhow::anyhow!("入口 {} Hysteria2 配置无效: {error}", inbound.tag()))?
        .with_congestion(congestion_control, hy2.disable_loss_compensation);
        let socket = bind_udp_socket(inbound.listen, state.reuse_port).map_err(|error| {
            anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
        })?;
        let address = socket.local_addr()?;
        state.addresses.insert(tag.clone(), address);
        state.instances.push(Box::new(Hysteria2Inbound {
            tag: tag.clone(),
            address,
            socket,
            tls: loaded,
            options,
        }));
        return Ok(true);
    }
    #[cfg(feature = "tuic")]
    if let InboundSpec::Tuic(tuic) = &inbound.spec {
        let tag = &inbound.tag;
        let tls_cfg = inbound
            .tls_server()
            .ok_or_else(|| anyhow::anyhow!("入口 {} TUIC 缺少 TLS 证书", tag))?;
        let (certificate, private_key) =
            (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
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
            &state.config.limits,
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
        let (mut loaded, slot) = tls::load_reloadable(certificate, private_key)?;
        if let Some(ech) = &tls_cfg.ech {
            Arc::make_mut(&mut loaded).ech = Some(
                tls::ech::load_server_ech(&ech.config, &ech.private_key)
                    .map_err(|error| anyhow::anyhow!("入口 {} ECH 配置无效: {error}", tag))?,
            );
        }
        state
            .cert_slots
            .push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
        let prepared = crate::transport::tuic::prepare(options, loaded)?;
        let socket = bind_udp_socket(inbound.listen, state.reuse_port).map_err(|error| {
            anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
        })?;
        let address = socket.local_addr()?;
        let socket = socket.into_std()?;
        state.addresses.insert(tag.clone(), address);
        state.instances.push(Box::new(TuicInbound {
            tag: tag.clone(),
            address,
            socket,
            prepared,
        }));
        return Ok(true);
    }
    // NW3 由 Nowhere Portal 在 run 阶段自行绑定同端口的 TCP（TLS 1.3）与 QUIC。
    #[cfg(feature = "nw3")]
    if let InboundSpec::Nw3(nw3) = &inbound.spec {
        let tag = &inbound.tag;
        // 只有 `out=direct` 的 Portal 才走内部 relay。`egress` 与用户
        // 显式配置的 SOCKS 上游必须保持原样——早期实现无条件覆盖，
        // 导致同进程里的 Egress Portal 也被指向回环，出口语义被改。
        let relay = nw3_relay_for(&nw3.out, tag, &state.addresses, &state.relay_auth);
        let portal = transport::nw3::prepare_with_out(inbound, relay.as_deref())?;
        state.addresses.insert(tag.clone(), inbound.listen);
        state.instances.push(Box::new(Nw3PortalInbound {
            tag: tag.clone(),
            address: inbound.listen,
            portal,
        }));
        return Ok(true);
    }
    // XHTTP/3 只监听 UDP；QUIC 端点取代 TCP 监听路径。
    #[cfg(all(feature = "transport-http", feature = "quic"))]
    if let Some(InboundTransport::Xhttp(xhttp)) = &inbound.transport
        && xhttp.h3
    {
        let tls_cfg = inbound
            .tls_server()
            .ok_or_else(|| anyhow::anyhow!("入口 {} XHTTP/3 缺少 TLS 证书", inbound.tag()))?;
        let (certificate, private_key) =
            (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
        let (mut loaded, slot) = tls::load_reloadable(certificate, private_key)?;
        Arc::make_mut(&mut loaded).alpn_protocols = vec![b"h3".to_vec()];
        if let Some(ech) = &tls_cfg.ech {
            Arc::make_mut(&mut loaded).ech = Some(
                tls::ech::load_server_ech(&ech.config, &ech.private_key).map_err(|error| {
                    anyhow::anyhow!("入口 {} ECH 配置无效: {error}", inbound.tag())
                })?,
            );
        }
        state
            .cert_slots
            .push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
        let vmess = prepare_vmess(inbound, state.vmess_replay.clone())?;
        let pool = transport::xhttp::Pool::new_with_lifecycle(
            xhttp,
            &state.config.limits,
            state.context.budget(
                forward::XHTTP_BYTES_BUDGET,
                state.config.limits.xhttp_buffer_bytes,
            ),
            state.context.stats.clone(),
            state.context.shutdown.clone(),
            Some(state.context.children.clone()),
        );
        let socket = bind_udp_socket(inbound.listen(), state.reuse_port).map_err(|error| {
            anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
        })?;
        let address = socket.local_addr()?;
        state.addresses.insert(inbound.tag().to_owned(), address);
        state.instances.push(Box::new(XhttpH3Inbound {
            tag: inbound.tag().to_owned(),
            address,
            socket,
            tls: loaded,
            config: Arc::new(inbound.clone()),
            vmess,
            pool,
        }));
        return Ok(true);
    }
    // 纯 UDP 的 dokodemo-door 直接绑定 UDP；tcp,udp 在 TCP 绑定后复用同一端口。
    if let InboundSpec::DokodemoDoor(dokodemo) = &inbound.spec
        && crate::config::dokodemo_networks(&dokodemo.network).is_some_and(|(tcp, udp)| udp && !tcp)
    {
        let socket = bind_udp_socket(inbound.listen, state.reuse_port).map_err(|error| {
            anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag, error.kind())
        })?;
        let address = socket.local_addr()?;
        state.addresses.insert(inbound.tag.clone(), address);
        state.instances.push(Box::new(DokodemoUdpInbound {
            tag: inbound.tag.clone(),
            address,
            socket,
            config: Arc::new(inbound.clone()),
        }));
        return Ok(true);
    }
    // V2Ray QUIC 只占用 UDP；TLS 1.3 与 h3 ALPN 由 QUIC 端点强制。
    #[cfg(feature = "transport-quic")]
    if matches!(inbound.transport, Some(InboundTransport::Quic(_))) {
        let tls_cfg = inbound
            .tls_server()
            .ok_or_else(|| anyhow::anyhow!("入口 {} V2Ray QUIC 缺少 TLS 证书", inbound.tag()))?;
        let (certificate, private_key) =
            (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
        let (mut loaded, slot) = tls::load_reloadable(certificate, private_key)?;
        Arc::make_mut(&mut loaded).alpn_protocols = vec![b"h3".to_vec()];
        if let Some(ech) = &tls_cfg.ech {
            Arc::make_mut(&mut loaded).ech = Some(
                tls::ech::load_server_ech(&ech.config, &ech.private_key).map_err(|error| {
                    anyhow::anyhow!("入口 {} ECH 配置无效: {error}", inbound.tag())
                })?,
            );
        }
        state
            .cert_slots
            .push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
        let vmess = prepare_vmess(inbound, state.vmess_replay.clone())?;
        let socket = bind_udp_socket(inbound.listen(), state.reuse_port).map_err(|error| {
            anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
        })?;
        let address = socket.local_addr()?;
        state.addresses.insert(inbound.tag().to_owned(), address);
        state.instances.push(Box::new(V2rayQuicInbound {
            tag: inbound.tag().to_owned(),
            address,
            socket,
            tls: loaded,
            config: Arc::new(inbound.clone()),
            vmess,
        }));
        return Ok(true);
    }
    // mKCP 只占用 UDP：KCP 会话之上再按需套 TLS，随后复用协议入站处理。
    #[cfg(feature = "transport-kcp")]
    if let Some(InboundTransport::Kcp(kcp)) = &inbound.transport {
        let prepared = transport::kcp::prepare(kcp)?;
        let tls = match inbound.tls_server() {
            Some(tls_cfg) => {
                let (certificate, private_key) =
                    (tls_cfg.certificate.as_path(), tls_cfg.private_key.as_path());
                let (mut loaded, slot) = tls::load_reloadable(certificate, private_key)?;
                if let Some(ech) = &tls_cfg.ech {
                    Arc::make_mut(&mut loaded).ech = Some(
                        tls::ech::load_server_ech(&ech.config, &ech.private_key).map_err(
                            |error| anyhow::anyhow!("入口 {} ECH 配置无效: {error}", inbound.tag()),
                        )?,
                    );
                }
                state
                    .cert_slots
                    .push((certificate.to_path_buf(), private_key.to_path_buf(), slot));
                Some(TlsAcceptor::from(loaded))
            }
            None => None,
        };
        let vmess = prepare_vmess(inbound, state.vmess_replay.clone())?;
        let socket = bind_udp_socket(inbound.listen(), state.reuse_port).map_err(|error| {
            anyhow::anyhow!("入口 {} UDP绑定失败: {:?}", inbound.tag(), error.kind())
        })?;
        let address = socket.local_addr()?;
        state.addresses.insert(inbound.tag().to_owned(), address);
        state.instances.push(Box::new(KcpInbound {
            tag: inbound.tag().to_owned(),
            address,
            socket,
            prepared,
            tls,
            config: Arc::new(inbound.clone()),
            vmess,
        }));
        return Ok(true);
    }
    Ok(false)
}
