//! 入站静态校验（协议、承载、安全层、端口冲突与用户凭据）。

use super::*;

impl Config {
    pub(super) fn validate_inbounds(&self) -> Result<HashSet<&str>> {
        let mut inbound_tags = HashSet::new();
        for (index, inbound) in self.inbounds.iter().enumerate() {
            ensure!(valid_tag(inbound.tag()), "inbounds[{index}].tag 格式无效");
            ensure!(
                inbound_tags.insert(inbound.tag()),
                "inbounds[{index}].tag 重复"
            );
            if let Some(pp) = &inbound.proxy_protocol {
                let (has_tcp, _) = inbound.networks();
                ensure!(
                    has_tcp && !matches!(inbound.spec, InboundSpec::Nw3(_)),
                    "inbounds[{index}].proxy_protocol 仅支持标准 TCP 入站"
                );
                ensure!(
                    !pp.trusted_proxies.is_empty(),
                    "inbounds[{index}].proxy_protocol.trusted_proxies 不得为空"
                );
            }
            // 允许端口 0，供嵌入库及测试申请临时端口；监听冲突留到实际绑定阶段。
            match &inbound.spec {
                InboundSpec::Socks5(socks5) => {
                    reject_transport_and_security(inbound, index)?;
                    validate_users(&socks5.users, true, index)?;
                    ensure!(
                        !socks5.users.is_empty()
                            || inbound.listen.ip().is_loopback()
                            || socks5.allow_insecure,
                        "inbounds[{index}] 非回环无认证 SOCKS5 必须显式设置 allow_insecure"
                    );
                }
                InboundSpec::Http(http) => {
                    reject_transport(inbound, index)?;
                    reject_reality(inbound, index)?;
                    validate_users(&http.users, false, index)?;
                    ensure!(
                        !http.users.is_empty()
                            || inbound.listen.ip().is_loopback()
                            || http.allow_insecure,
                        "inbounds[{index}] 非回环无认证 HTTP/Mixed 必须显式设置 allow_insecure"
                    );
                }
                InboundSpec::Mixed(mixed) => {
                    reject_transport(inbound, index)?;
                    reject_reality(inbound, index)?;
                    validate_users(&mixed.users, false, index)?;
                    ensure!(
                        !mixed.users.is_empty()
                            || inbound.listen.ip().is_loopback()
                            || mixed.allow_insecure,
                        "inbounds[{index}] 非回环无认证 HTTP/Mixed 必须显式设置 allow_insecure"
                    );
                }
                InboundSpec::Naive(naive) => {
                    reject_transport(inbound, index)?;
                    require_tls(inbound, index)?;
                    ensure!(!naive.users.is_empty(), "inbounds[{index}].users 不得为空");
                    validate_users(&naive.users, false, index)?;
                }
                InboundSpec::TrustTunnel(tt) => {
                    reject_transport(inbound, index)?;
                    require_tls(inbound, index)?;
                    ensure!(!tt.users.is_empty(), "inbounds[{index}].users 不得为空");
                    validate_users(&tt.users, false, index)?;
                    for (user_index, user) in tt.users.iter().enumerate() {
                        ensure!(
                            !user.name.contains(':'),
                            "inbounds[{index}].users[{user_index}].name 不得包含 ':'"
                        );
                    }
                    ensure!(
                        tt.udp_idle_timeout_secs != Some(0),
                        "inbounds[{index}].udp_idle_timeout_secs 不得为 0"
                    );
                }
                InboundSpec::Sudoku(sudoku) => {
                    reject_transport(inbound, index)?;
                    reject_reality(inbound, index)?;
                    crate::sudoku::validate_sudoku_common(
                        &format!("inbounds[{index}]"),
                        &sudoku.key.0,
                        &sudoku.aead_method,
                        sudoku.padding_min,
                        sudoku.padding_max,
                        &sudoku.table_type,
                        sudoku.custom_table.as_deref(),
                        &sudoku.custom_tables,
                        sudoku.httpmask.as_ref(),
                    )?;
                    ensure!(
                        sudoku.handshake_timeout_secs != Some(0),
                        "inbounds[{index}].handshake_timeout_secs 不得为 0"
                    );
                    if !sudoku.users.is_empty() {
                        validate_users(&sudoku.users, false, index)?;
                    }
                    fallback::validate(
                        &sudoku.fallbacks,
                        index,
                        inbound.listen,
                        self.api.as_ref().map(|api| api.listen),
                    )?;
                }
                InboundSpec::AnyTls(anytls) => {
                    reject_transport(inbound, index)?;
                    require_tls(inbound, index)?;
                    ensure!(!anytls.users.is_empty(), "inbounds[{index}].users 不得为空");
                    validate_users(&anytls.users, false, index)?;
                    fallback::validate(
                        &anytls.fallbacks,
                        index,
                        inbound.listen,
                        self.api.as_ref().map(|api| api.listen),
                    )?;
                    if let Some(idle_ms) = anytls.idle_session_timeout_ms {
                        ensure!(
                            (100..=86_400_000).contains(&idle_ms),
                            "inbounds[{index}].idle_session_timeout_ms 必须在 100-86400000 之间"
                        );
                    }
                    if let Some(raw) = &anytls.padding_scheme {
                        crate::anytls_padding::validate_scheme(raw).map_err(|_| {
                            anyhow!("inbounds[{index}].padding_scheme无效或超出资源上限")
                        })?;
                    }
                }
                InboundSpec::Trojan(trojan) => {
                    ensure!(!trojan.users.is_empty(), "inbounds[{index}].users 不得为空");
                    if inbound.transport.is_some() {
                        websocket::validate_user_count(trojan.users.len(), index)?;
                        ensure!(
                            trojan.fallbacks.is_empty(),
                            "inbounds[{index}] 非 RAW 传输不支持 fallbacks"
                        );
                    } else {
                        ensure!(
                            !trojan.allow_insecure_transport,
                            "inbounds[{index}] RAW Trojan 不支持 allow_insecure_transport"
                        );
                        if inbound.reality().is_some() {
                            ensure!(
                                trojan.fallbacks.is_empty(),
                                "inbounds[{index}] REALITY 不支持 fallbacks"
                            );
                        }
                    }
                    validate_users(&trojan.users, false, index)?;
                    fallback::validate(
                        &trojan.fallbacks,
                        index,
                        inbound.listen,
                        self.api.as_ref().map(|api| api.listen),
                    )?;
                    validate_v2ray_transport_and_security(
                        inbound,
                        index,
                        trojan.allow_insecure_transport,
                        false,
                        false,
                        false,
                    )?;
                }
                InboundSpec::Vless(vless) => {
                    ensure!(!vless.users.is_empty(), "inbounds[{index}].users 不得为空");
                    if inbound.transport.is_some() || inbound.reality().is_some() {
                        websocket::validate_user_count(vless.users.len(), index)?;
                    }
                    validate_vless_users(&vless.users, index)?;
                    fallback::validate(
                        &vless.fallbacks,
                        index,
                        inbound.listen,
                        self.api.as_ref().map(|api| api.listen),
                    )?;
                    if inbound.transport.is_some() {
                        ensure!(
                            vless.users.iter().all(|user| user.flow == VlessFlow::None),
                            "inbounds[{index}].users 的非 RAW VLESS flow 必须为空"
                        );
                        ensure!(
                            vless.fallbacks.is_empty(),
                            "inbounds[{index}] 非 RAW 传输不支持 fallbacks"
                        );
                    } else {
                        ensure!(
                            !vless.allow_insecure_transport,
                            "inbounds[{index}] RAW VLESS 不支持 allow_insecure_transport"
                        );
                        if inbound.security.is_none() {
                            // 明文 VLESS 没有 TLS 层，依赖 TLS 的选项必须失败关闭。
                            ensure!(
                                vless.fallbacks.is_empty(),
                                "inbounds[{index}] 明文 VLESS 不支持 fallbacks"
                            );
                            ensure!(
                                vless.users.iter().all(|user| user.flow == VlessFlow::None),
                                "inbounds[{index}] 明文 VLESS 不支持 Vision flow"
                            );
                        } else if inbound.reality().is_some() {
                            ensure!(
                                vless.fallbacks.is_empty(),
                                "inbounds[{index}] REALITY 不支持 fallbacks"
                            );
                        }
                        ensure!(
                            vless.fallbacks.is_empty()
                                || vless.users.iter().all(|user| user.flow == VlessFlow::None),
                            "inbounds[{index}] fallback 不能与 Vision flow 并存"
                        );
                    }
                    if let Some(value) = &vless.decryption
                        && vless_encryption::parse(value)?.is_some()
                    {
                        ensure!(
                            vless.fallbacks.is_empty(),
                            "inbounds[{index}] decryption 不能与 fallbacks 并存"
                        );
                    }
                    validate_v2ray_transport_and_security(
                        inbound,
                        index,
                        vless.allow_insecure_transport,
                        true,
                        false,
                        false,
                    )?;
                }
                InboundSpec::Vmess(vmess) => {
                    vmess::validate_users(&vmess.users, index)?;
                    if matches!(inbound.transport, Some(InboundTransport::Quic(_))) {
                        ensure!(
                            !vmess.allow_insecure_body,
                            "inbounds[{index}] VMess QUIC 传输不支持 allow_insecure_body"
                        );
                    }
                    validate_v2ray_transport_and_security(
                        inbound, index, false, true, true, false,
                    )?;
                }
                #[cfg_attr(not(feature = "shadowsocks"), allow(unused_variables))]
                InboundSpec::Shadowsocks(ss) => {
                    reject_transport_and_security(inbound, index)?;
                    #[cfg(feature = "shadowsocks")]
                    shadowsocks::prepare(ss.method, &ss.password, ss.users.as_deref(), index)?;
                }
                InboundSpec::DokodemoDoor(dokodemo) => {
                    reject_transport_and_security(inbound, index)?;
                    DokodemoDoor {
                        address: dokodemo.address.clone(),
                        port: dokodemo.port,
                        network: dokodemo.network.clone(),
                        sniffing: dokodemo.sniffing.clone(),
                    }
                    .validate(index)?;
                }
                InboundSpec::Wireguard(wg) => {
                    reject_transport_and_security(inbound, index)?;
                    validate_wireguard_server(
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
                    if let Some(awg) = &wg.amnezia {
                        ensure!(awg.jc <= 128, "inbounds[{index}].amnezia.jc 不能超过 128");
                        ensure!(
                            awg.jmax <= 1280 && awg.jmin <= awg.jmax,
                            "inbounds[{index}].amnezia.jmin/jmax 必须满足 jmin <= jmax <= 1280"
                        );
                        ensure!(awg.s1 <= 1132, "inbounds[{index}].amnezia.s1 不能超过 1132");
                        ensure!(awg.s2 <= 1188, "inbounds[{index}].amnezia.s2 不能超过 1188");
                        ensure!(awg.s3 <= 1216, "inbounds[{index}].amnezia.s3 不能超过 1216");
                        ensure!(awg.s4 <= 64, "inbounds[{index}].amnezia.s4 不能超过 64");
                        let l1 = 148usize + usize::from(awg.s1);
                        let l2 = 92usize + usize::from(awg.s2);
                        let l3 = 64usize + usize::from(awg.s3);
                        ensure!(
                            l1 != l2 && l1 != l3 && l2 != l3,
                            "inbounds[{index}].amnezia 148+s1、92+s2、64+s3 必须两两互不相等"
                        );
                        let hs = [
                            awg.h1.parse_range()?,
                            awg.h2.parse_range()?,
                            awg.h3.parse_range()?,
                            awg.h4.parse_range()?,
                        ];
                        for i in 0..hs.len() {
                            for j in (i + 1)..hs.len() {
                                ensure!(
                                    hs[i].1 < hs[j].0 || hs[j].1 < hs[i].0,
                                    "inbounds[{index}].amnezia h1..h4 魔数区间必须两两互不相交"
                                );
                            }
                        }
                        for (name, val) in [
                            ("i1", &awg.i1),
                            ("i2", &awg.i2),
                            ("i3", &awg.i3),
                            ("i4", &awg.i4),
                            ("i5", &awg.i5),
                        ] {
                            if let Some(s) = val {
                                ensure!(
                                    s.len() <= 4096,
                                    "inbounds[{index}].amnezia.{name} 长度不得超过 4096"
                                );
                            }
                        }
                    }
                }
                InboundSpec::Snell(snell) => {
                    reject_transport_and_security(inbound, index)?;
                    ensure!(
                        matches!(snell.version, 4..=6),
                        "inbounds[{index}].version 仅支持 4、5 或 6"
                    );
                    if snell.version == 6 {
                        ensure!(
                            (12..=255).contains(&snell.psk.0.len()),
                            "inbounds[{index}].psk 长度必须在12到255字节之间（v6）"
                        );
                        ensure!(
                            snell.mode.as_deref().is_none_or(|mode| matches!(
                                mode,
                                "default" | "unshaped" | "unsafe-raw"
                            )),
                            "inbounds[{index}].mode 在 v6 下仅支持 default、unshaped 或 unsafe-raw"
                        );
                    } else {
                        ensure!(
                            (1..=4096).contains(&snell.psk.0.len()),
                            "inbounds[{index}].psk 长度必须在1到4096字节之间"
                        );
                        ensure!(snell.mode.is_none(), "inbounds[{index}].mode 仅适用于 v6");
                    }
                    ensure!(
                        snell.users.len() <= 1024,
                        "inbounds[{index}].users 数量不得超过1024"
                    );
                    crate::snell_obfs::validate(
                        snell.version,
                        snell.obfs_mode.as_deref(),
                        None,
                        None,
                    )
                    .map_err(|_| {
                        anyhow!("inbounds[{index}].obfs_mode无效，v4/v5可用none/http/tls，v6仅none")
                    })?;
                    let mut userkeys = HashSet::new();
                    for (user_index, user) in snell.users.iter().enumerate() {
                        ensure!(
                            (1..=255).contains(&user.userkey.0.len()),
                            "inbounds[{index}].users[{user_index}].userkey 长度必须在1到255字节之间"
                        );
                        ensure!(
                            userkeys.insert(user.userkey.0.as_str()),
                            "inbounds[{index}].users[{user_index}].userkey 重复"
                        );
                    }
                }
                InboundSpec::Hysteria2(hy2) => {
                    reject_transport(inbound, index)?;
                    require_tls(inbound, index)?;
                    for (name, value) in [("up_mbps", hy2.up_mbps), ("down_mbps", hy2.down_mbps)] {
                        if let Some(mbps) = value {
                            let bps = mbps.checked_mul(1_000_000).ok_or_else(|| {
                                anyhow::anyhow!("inbounds[{index}].{name} 超出可表示范围")
                            })?;
                            ensure!(
                                bps == 0 || bps >= 524_288,
                                "inbounds[{index}].{name} 必须为0或至少0.524288 Mbps"
                            );
                        }
                    }
                    ensure!(!hy2.users.is_empty(), "inbounds[{index}].users 不得为空");
                    validate_users(&hy2.users, false, index)?;
                    if let Some(algorithm) = hy2.congestion_control.as_deref() {
                        ensure!(
                            matches!(algorithm, "cubic" | "new_reno" | "new-reno" | "bbr"),
                            "inbounds[{index}].congestion_control 仅支持cubic/new_reno/bbr"
                        );
                    }
                    if let Some(profile) = hy2.bbr_profile.as_deref() {
                        ensure!(
                            hy2.congestion_control.as_deref() == Some("bbr"),
                            "inbounds[{index}].bbr_profile 仅在 congestion_control=bbr 时生效"
                        );
                        ensure!(
                            matches!(profile, "conservative" | "standard" | "aggressive"),
                            "inbounds[{index}].bbr_profile 仅支持 conservative/standard/aggressive"
                        );
                    }
                    if let Some(obfs) = &hy2.obfs {
                        ensure!(
                            !obfs.password.0.is_empty(),
                            "inbounds[{index}].obfs.password 不得为空"
                        );
                        match obfs.kind {
                            Hysteria2ObfsType::Salamander => ensure!(
                                obfs.min_packet_size.is_none() && obfs.max_packet_size.is_none(),
                                "inbounds[{index}].obfs 的 min/max_packet_size 仅适用于 gecko"
                            ),
                            Hysteria2ObfsType::Gecko => {
                                // 对齐官方 `WrapPacketConnGecko`：仅要求
                                // min > 0、min <= max、max <= 2048。
                                let min = obfs.min_packet_size.unwrap_or(512);
                                let max = obfs.max_packet_size.unwrap_or(1200);
                                ensure!(
                                    min > 0 && min <= max && max <= 2048,
                                    "inbounds[{index}].obfs 的 gecko 分片长度必须满足 min>0、min<=max、max<=2048"
                                );
                            }
                        }
                    }
                    if let Some(masquerade) = &hy2.masquerade {
                        match masquerade.kind {
                            Hysteria2MasqueradeType::String => {
                                ensure!(
                                    masquerade.content.is_some()
                                        && masquerade.directory.is_none()
                                        && masquerade.url.is_none()
                                        && masquerade.ca_file.is_none()
                                        && !masquerade.rewrite_host
                                        && !masquerade.insecure,
                                    "inbounds[{index}].masquerade 的 string 类型只接受 content 与 status_code"
                                );
                                ensure!(
                                    masquerade
                                        .content
                                        .as_deref()
                                        .is_some_and(|c| c.len() <= 4 * 1024 * 1024),
                                    "inbounds[{index}].masquerade.content 不得超过 4 MiB"
                                );
                                ensure!(
                                    masquerade
                                        .status_code
                                        .is_none_or(|status| (100..=599).contains(&status)),
                                    "inbounds[{index}].masquerade.status_code 必须在 100-599 之间"
                                );
                            }
                            Hysteria2MasqueradeType::File => {
                                ensure!(
                                    masquerade.directory.is_some()
                                        && masquerade.content.is_none()
                                        && masquerade.status_code.is_none()
                                        && masquerade.url.is_none()
                                        && masquerade.ca_file.is_none()
                                        && !masquerade.rewrite_host
                                        && !masquerade.insecure,
                                    "inbounds[{index}].masquerade 的 file 类型只接受 directory"
                                );
                                let directory = masquerade.directory.as_deref().unwrap_or("");
                                ensure!(
                                    !directory.is_empty() && directory.is_ascii(),
                                    "inbounds[{index}].masquerade.directory 必须是非空 ASCII 路径"
                                );
                            }
                            Hysteria2MasqueradeType::Proxy => {
                                ensure!(
                                    masquerade.url.is_some()
                                        && masquerade.content.is_none()
                                        && masquerade.status_code.is_none()
                                        && masquerade.directory.is_none(),
                                    "inbounds[{index}].masquerade 的 proxy 类型只接受 url/rewrite_host/ca_file/insecure"
                                );
                                let parsed = crate::parse_masquerade_proxy_url(
                                    masquerade.url.as_deref().unwrap_or(""),
                                )
                                .map_err(|err| {
                                    anyhow::anyhow!("inbounds[{index}].masquerade: {err}")
                                })?;
                                if parsed.tls {
                                    let has_ca = masquerade
                                        .ca_file
                                        .as_deref()
                                        .is_some_and(|p| !p.trim().is_empty());
                                    ensure!(
                                        has_ca ^ masquerade.insecure,
                                        "inbounds[{index}].masquerade 的 https 反代必须显式提供 ca_file 或设置 insecure: true（二者互斥）"
                                    );
                                    if let Some(ca) = &masquerade.ca_file {
                                        ensure!(
                                            !ca.trim().is_empty(),
                                            "inbounds[{index}].masquerade.ca_file 不得为空"
                                        );
                                    }
                                } else {
                                    ensure!(
                                        masquerade.ca_file.is_none() && !masquerade.insecure,
                                        "inbounds[{index}].masquerade 的 http 反代不得配置 ca_file 或 insecure"
                                    );
                                }
                            }
                        }
                    }
                }
                InboundSpec::Tuic(tuic) => {
                    reject_transport(inbound, index)?;
                    require_tls(inbound, index)?;
                    if let Some(value) = &tuic.congestion_control {
                        ensure!(
                            matches!(value.as_str(), "cubic" | "new_reno" | "bbr"),
                            "inbounds[{index}].congestion_control 仅支持 cubic/new_reno/bbr"
                        );
                    }
                    if let Some(profile) = tuic.bbr_profile.as_deref() {
                        ensure!(
                            tuic.congestion_control.as_deref() == Some("bbr"),
                            "inbounds[{index}].bbr_profile 仅在 congestion_control=bbr 时生效"
                        );
                        ensure!(
                            matches!(profile, "conservative" | "standard" | "aggressive"),
                            "inbounds[{index}].bbr_profile 仅支持 conservative/standard/aggressive"
                        );
                    }
                    ensure!(!tuic.users.is_empty(), "inbounds[{index}].users 不得为空");
                    ensure!(
                        tuic.users.len() <= 1024,
                        "inbounds[{index}].users 数量不得超过1024"
                    );
                    ensure!(
                        tuic.alpn
                            .iter()
                            .all(|value| !value.is_empty() && value.len() <= 255),
                        "inbounds[{index}].alpn 无效"
                    );
                    ensure!(
                        tuic.max_streams != Some(0),
                        "inbounds[{index}].max_streams 不得为 0"
                    );
                    let mut uuids = HashSet::new();
                    for (user_index, user) in tuic.users.iter().enumerate() {
                        ensure!(
                            parse_uuid(&user.uuid).is_some(),
                            "inbounds[{index}].users[{user_index}].uuid 无效"
                        );
                        ensure!(
                            (1..=4096).contains(&user.password.0.len()),
                            "inbounds[{index}].users[{user_index}].password 长度必须在1到4096字节之间"
                        );
                        ensure!(
                            uuids.insert(user.uuid.to_ascii_lowercase()),
                            "inbounds[{index}].users[{user_index}].uuid 重复"
                        );
                    }
                }
                InboundSpec::ShadowTls(stls) => {
                    reject_transport_and_security(inbound, index)?;
                    stls.handshake.target()?;
                    for (server_name, target) in &stls.handshake_for_server_name {
                        ensure!(
                            !server_name.is_empty()
                                && server_name.len() <= 253
                                && server_name.is_ascii()
                                && !server_name
                                    .chars()
                                    .any(|ch| ch.is_ascii_whitespace() || ch == '\0'),
                            "inbounds[{index}].handshake_for_server_name 的域名无效"
                        );
                        target.target()?;
                    }
                    ensure!(
                        stls.version == 3,
                        "inbounds[{index}].version 仅支持 ShadowTLS v3"
                    );
                    ensure!(!stls.users.is_empty(), "inbounds[{index}].users 不得为空");
                    ensure!(
                        stls.users.len() <= 1024,
                        "inbounds[{index}].users 数量不得超过1024"
                    );
                    // 上游允许多个用户名共享同一密码；这里只要求名称唯一且非空。
                    let mut names = HashSet::new();
                    for (user_index, user) in stls.users.iter().enumerate() {
                        ensure!(
                            !user.name.is_empty() && !user.password.is_empty(),
                            "inbounds[{index}].users[{user_index}] 用户名和密码不得为空"
                        );
                        ensure!(
                            (1..=4096).contains(&user.password.len()),
                            "inbounds[{index}].users[{user_index}].password 长度必须在1到4096字节之间"
                        );
                        ensure!(
                            names.insert(user.name.as_str()),
                            "inbounds[{index}].users[{user_index}].用户名重复"
                        );
                    }
                    stls.handshake.target()?;
                    ensure!(!stls.detour.is_empty(), "inbounds[{index}].detour 不得为空");
                }
                InboundSpec::Nw3(nw3) => {
                    reject_transport(inbound, index)?;
                    reject_reality(inbound, index)?;
                    ensure!(
                        nw3.key.len() == 32
                            && nw3
                                .key
                                .bytes()
                                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
                        "inbounds[{index}].key 必须是32个小写十六进制字符"
                    );
                    ensure!(
                        inbound.listen.port() != 0,
                        "inbounds[{index}].listen 端口不得为0"
                    );
                    let dials = [nw3.dial.is_some(), nw3.dial4.is_some(), nw3.dial6.is_some()];
                    ensure!(
                        dials.iter().filter(|present| **present).count() <= 1,
                        "inbounds[{index}].dial、dial4、dial6 互斥"
                    );
                    ensure!(
                        !matches!(nw3.out, Nw3Out::Egress) || dials.iter().all(|present| !*present),
                        "inbounds[{index}].out=egress 与 dial、dial4、dial6 互斥"
                    );
                    for (name, value) in [
                        ("dial", &nw3.dial),
                        ("dial4", &nw3.dial4),
                        ("dial6", &nw3.dial6),
                    ] {
                        if let Some(value) = value {
                            ensure!(
                                !value.is_empty()
                                    && value.is_ascii()
                                    && !value.chars().any(char::is_whitespace),
                                "inbounds[{index}].{name} 必须是非空 ASCII 且不含空白"
                            );
                        }
                    }
                }
            }
            if let Some(tls) = inbound.tls_server() {
                ensure!(
                    !tls.certificate.as_os_str().is_empty(),
                    "inbounds[{index}].security.certificate 不得为空"
                );
                ensure!(
                    !tls.private_key.as_os_str().is_empty(),
                    "inbounds[{index}].security.private_key 不得为空"
                );
                if let Some(ech) = &tls.ech {
                    ensure!(
                        !ech.config.trim().is_empty(),
                        "inbounds[{index}].security.ech.config 不得为空"
                    );
                    ensure!(
                        !ech.private_key.trim().is_empty(),
                        "inbounds[{index}].security.ech.private_key 不得为空"
                    );
                    ensure!(
                        ech.previous_keys.len() <= 8,
                        "inbounds[{index}].security.ech.previous_keys 最多保留 8 组历史密钥"
                    );
                    for (k_idx, prev) in ech.previous_keys.iter().enumerate() {
                        ensure!(
                            !prev.config.trim().is_empty() && !prev.private_key.trim().is_empty(),
                            "inbounds[{index}].security.ech.previous_keys[{k_idx}] 缺少 config 或 private_key"
                        );
                    }
                    ensure!(
                        !matches!(inbound.spec, InboundSpec::Nw3(_)),
                        "inbounds[{index}].security.ech: NW3 入站使用独立 Nowhere TLS 栈，暂不支持服务端 ECH"
                    );
                }
                ensure!(
                    tls.kernel_tx == tls.kernel_rx,
                    "inbounds[{index}].security: rustls kTLS 需同时开启 kernel_tx 与 kernel_rx"
                );
                if tls.kernel_tx && tls.kernel_rx {
                    ensure!(
                        !matches!(inbound.spec, InboundSpec::Nw3(_)),
                        "inbounds[{index}].security: NW3 入站使用独立 Nowhere TLS 栈，不支持 kernel_tx/kernel_rx"
                    );
                    let is_udp_or_quic = matches!(
                        inbound.spec,
                        InboundSpec::Hysteria2(_) | InboundSpec::Tuic(_)
                    ) || matches!(
                        &inbound.transport,
                        Some(InboundTransport::Quic(_) | InboundTransport::Kcp(_))
                    ) || matches!(
                        &inbound.transport,
                        Some(InboundTransport::Xhttp(xhttp)) if xhttp.h3
                    );
                    ensure!(
                        !is_udp_or_quic,
                        "inbounds[{index}].security: kernel_tx/kernel_rx 仅适用于 TCP/TLS 入站，不支持 QUIC/UDP 协议"
                    );
                    let is_raw_vless = matches!(inbound.spec, InboundSpec::Vless(_))
                        && inbound.transport.is_none();
                    ensure!(
                        !is_raw_vless,
                        "inbounds[{index}].security: RAW VLESS 使用受控记录层（Vision），不支持 kernel_tx/kernel_rx"
                    );
                }
            }
        }
        // ShadowTLS 认证后的明文流只能交给同配置内的明文 TCP 入站。
        for (index, inbound) in self.inbounds.iter().enumerate() {
            let InboundSpec::ShadowTls(stls) = &inbound.spec else {
                continue;
            };
            let target = self
                .inbounds
                .iter()
                .find(|candidate| candidate.tag() == stls.detour)
                .ok_or_else(|| anyhow::anyhow!("inbounds[{index}].detour 引用了不存在的入口"))?;
            ensure!(
                target.tag() != inbound.tag(),
                "inbounds[{index}].detour 不得指向自身"
            );
            ensure!(
                shadowtls_detour_allowed(target),
                "inbounds[{index}].detour 目标必须是明文 TCP 入站（shadowsocks/snell/socks5/http/mixed/无TLS的vmess）"
            );
        }

        // 监听地址冲突：两个入口抢占同一 (地址, 端口, 网络类型) 时行为不可靠。
        //
        // 两种情况都要拦：
        // - 地址完全相同 → `run` 报 `AddrInUse` 并整体退出；
        // - 一个是未指定地址（`0.0.0.0` / `::`）而另一个落在其覆盖范围内 →
        //   macOS 上靠 SO_REUSEADDR 能同时绑定成功，但连接由哪个套接字接收
        //   不确定（实测两个入口都 ready），Linux 上直接 EADDRINUSE。
        //   两种结果都不能接受，且都不是「按协议分流」。
        //
        // TCP 与 UDP 互不冲突（Hysteria2 等只占 UDP）。
        for (index, inbound) in self.inbounds.iter().enumerate() {
            let (tcp, udp) = inbound.networks();
            let address = inbound.listen();
            for earlier in self.inbounds.iter().take(index) {
                // 端口 0 由内核分配实际端口，两个入口会各得一个，不构成冲突。
                if address.port() == 0
                    || earlier.listen().port() != address.port()
                    || !overlapping(earlier.listen().ip(), address.ip())
                {
                    continue;
                }
                let (earlier_tcp, earlier_udp) = earlier.networks();
                let tcp_clash = tcp && earlier_tcp;
                let udp_clash = udp && earlier_udp;
                let same_ip = earlier.listen().ip() == address.ip();
                ensure!(
                    !tcp_clash && !udp_clash,
                    "inbounds[{index}]（{}，监听 {}）与更早的 {}（监听 {}）在端口 {} 上冲突\
                     （{}）：{}。每个 (地址, 端口, TCP/UDP) 只能由一个入口占用；\
                     需要单端口承载多协议时，用 `mixed`（SOCKS5/HTTP）或前一个入口的 `fallbacks` 回放",
                    inbound.tag(),
                    address,
                    earlier.tag(),
                    earlier.listen(),
                    address.port(),
                    match (tcp_clash, udp_clash) {
                        (true, true) => "TCP 与 UDP 均冲突",
                        (true, false) => "TCP 冲突",
                        (false, true) => "UDP 冲突",
                        (false, false) => unreachable!(),
                    },
                    if same_ip {
                        "地址相同"
                    } else {
                        "其中一个监听未指定地址（0.0.0.0 / ::），覆盖另一个"
                    }
                );
            }
        }

        Ok(inbound_tags)
    }
}

/// 两个监听 IP 是否会争用同一端口。
///
/// - 相同地址直接冲突；
/// - 同族里任一侧是未指定地址（`0.0.0.0` / `::`）时覆盖全族，与具体地址冲突；
/// - `::` 在双栈模式下还会占用 IPv4 端口（macOS 实测 `IPV6_V6ONLY=0`，
///   之后绑 `0.0.0.0:同端口` 直接 `EADDRINUSE`），因此 `::` 与任何 IPv4
///   地址也冲突。
///
/// 反过来，具体 IPv6 地址与具体 IPv4 地址不冲突。
fn overlapping(left: std::net::IpAddr, right: std::net::IpAddr) -> bool {
    use std::net::IpAddr::{V4, V6};
    if left == right {
        return true;
    }
    match (left, right) {
        (V4(a), V4(b)) => a.is_unspecified() || b.is_unspecified(),
        (V6(a), V6(b)) => a.is_unspecified() || b.is_unspecified(),
        // `::` 双栈时同时占用 IPv4。
        (V6(a), V4(_)) | (V4(_), V6(a)) => a.is_unspecified(),
    }
}

fn shadowtls_detour_allowed(inbound: &Inbound) -> bool {
    if inbound.transport.is_some() || inbound.security.is_some() {
        return false;
    }
    matches!(
        &inbound.spec,
        InboundSpec::Shadowsocks(_)
            | InboundSpec::Snell(_)
            | InboundSpec::Socks5(_)
            | InboundSpec::Http(_)
            | InboundSpec::Mixed(_)
            | InboundSpec::Vmess(_)
    )
}

fn reject_transport(inbound: &Inbound, index: usize) -> Result<()> {
    ensure!(
        inbound.transport.is_none(),
        "inbounds[{index}] {} 不支持 transport 配置",
        inbound.kind_name()
    );
    Ok(())
}

fn reject_reality(inbound: &Inbound, index: usize) -> Result<()> {
    ensure!(
        inbound.reality().is_none(),
        "inbounds[{index}] {} 不支持 REALITY 安全层",
        inbound.kind_name()
    );
    Ok(())
}

fn reject_transport_and_security(inbound: &Inbound, index: usize) -> Result<()> {
    reject_transport(inbound, index)?;
    ensure!(
        inbound.security.is_none(),
        "inbounds[{index}] {} 不支持 security 配置",
        inbound.kind_name()
    );
    Ok(())
}

fn require_tls(inbound: &Inbound, index: usize) -> Result<()> {
    ensure!(
        inbound.has_tls(),
        "inbounds[{index}] {} 必须配置 TLS 安全层（security.type=\"tls\"）",
        inbound.kind_name()
    );
    Ok(())
}

/// 统一校验 VLESS / VMess / Trojan 的正交 `transport` 与 `security` 组合。
fn validate_v2ray_transport_and_security(
    inbound: &Inbound,
    index: usize,
    allow_insecure_transport: bool,
    allow_plaintext_raw: bool,
    allow_plaintext_ws_http: bool,
    allow_plaintext_grpc_xhttp_upgrade: bool,
) -> Result<()> {
    match &inbound.security {
        Some(InboundSecurity::Reality(reality)) => {
            ensure!(
                !allow_insecure_transport,
                "inbounds[{index}] 配置 REALITY 时不得设置 allow_insecure_transport"
            );
            match &inbound.transport {
                None | Some(InboundTransport::Grpc(_)) => {}
                Some(InboundTransport::Xhttp(xhttp)) => {
                    ensure!(
                        !xhttp.h3,
                        "inbounds[{index}] REALITY 不支持 XHTTP/3（QUIC）"
                    );
                }
                Some(other) => {
                    anyhow::bail!(
                        "inbounds[{index}] REALITY 仅支持 RAW、XHTTP、gRPC 传输，不支持 {}",
                        other.kind_name()
                    );
                }
            }
            reality.prepare()?;
        }
        Some(InboundSecurity::Tls(_)) => {}
        None => match &inbound.transport {
            None => ensure!(
                allow_plaintext_raw,
                "inbounds[{index}] RAW {} 必须配置 TLS 或 REALITY 安全层",
                inbound.kind_name()
            ),
            Some(InboundTransport::Ws(_) | InboundTransport::Http(_)) => ensure!(
                allow_plaintext_ws_http || allow_insecure_transport,
                "inbounds[{index}] 无 TLS 的传输必须显式设置 allow_insecure_transport=true"
            ),
            Some(InboundTransport::Grpc(_) | InboundTransport::HttpUpgrade(_)) => ensure!(
                allow_plaintext_grpc_xhttp_upgrade || allow_insecure_transport,
                "inbounds[{index}] 无 TLS 的传输必须显式设置 allow_insecure_transport=true"
            ),
            Some(InboundTransport::Xhttp(xhttp)) => {
                ensure!(!xhttp.h3, "inbounds[{index}] XHTTP/3 必须配置 TLS 安全层");
                ensure!(
                    allow_plaintext_grpc_xhttp_upgrade || allow_insecure_transport,
                    "inbounds[{index}] 无 TLS 的 XHTTP 传输必须显式设置 allow_insecure_transport=true"
                );
            }
            Some(InboundTransport::Kcp(_)) => {}
            Some(InboundTransport::Quic(_)) => {
                anyhow::bail!("inbounds[{index}] QUIC 传输必须配置 TLS 安全层");
            }
        },
    }

    match &inbound.transport {
        None => Ok(()),
        Some(InboundTransport::Ws(ws)) => ws.validate(),
        Some(InboundTransport::Grpc(grpc)) => grpc.validate(index),
        Some(InboundTransport::Xhttp(xhttp)) => xhttp.validate(index),
        Some(InboundTransport::HttpUpgrade(upgrade)) => upgrade.validate(index),
        Some(InboundTransport::Kcp(kcp)) => kcp.validate(index),
        Some(InboundTransport::Http(http)) => http.validate(index),
        Some(InboundTransport::Quic(quic)) => quic.validate(index),
    }
}

pub(crate) fn validate_users(users: &[User], socks5: bool, inbound_index: usize) -> Result<()> {
    let mut names = HashSet::new();
    let mut passwords = HashSet::new();
    for (user_index, user) in users.iter().enumerate() {
        ensure!(
            !user.name.is_empty() && !user.password.is_empty(),
            "inbounds[{inbound_index}].users[{user_index}] 用户名和密码不得为空"
        );
        ensure!(
            names.insert(user.name.as_str()),
            "inbounds[{inbound_index}].users[{user_index}] 用户名重复"
        );
        ensure!(
            passwords.insert(user.password.as_str()),
            "inbounds[{inbound_index}].users[{user_index}] 密码重复"
        );
        // RFC 1929 的长度是字节数，不能按 Unicode 字符数计数。
        ensure!(
            !socks5 || (user.name.len() <= 255 && user.password.len() <= 255),
            "inbounds[{inbound_index}].users[{user_index}] SOCKS5 凭据不得超过 255 字节"
        );
    }
    Ok(())
}

fn validate_vless_users(users: &[VlessUser], inbound_index: usize) -> Result<()> {
    let mut names = HashSet::new();
    let mut uuids = HashSet::new();
    for (user_index, user) in users.iter().enumerate() {
        ensure!(
            !user.name.is_empty(),
            "inbounds[{inbound_index}].users[{user_index}] 用户名不得为空"
        );
        ensure!(
            names.insert(user.name.as_str()),
            "inbounds[{inbound_index}].users[{user_index}] 用户名重复"
        );
        let uuid = parse_uuid(&user.uuid).ok_or_else(|| {
            anyhow!("inbounds[{inbound_index}].users[{user_index}] UUID 必须为标准 36 字符格式")
        })?;
        ensure!(
            uuids.insert(uuid),
            "inbounds[{inbound_index}].users[{user_index}] UUID 重复"
        );
    }
    Ok(())
}
