//! 出站静态校验（端点、协议选项、via 链与出站组环检测）。

use super::*;

impl Config {
    pub(super) fn validate_outbounds(&self) -> Result<(HashSet<&str>, HashMap<&str, &Outbound>)> {
        let mut outbound_tags = HashSet::new();
        for (index, outbound) in self.outbounds.iter().enumerate() {
            ensure!(valid_tag(&outbound.tag), "outbounds[{index}].tag 格式无效");
            ensure!(
                outbound_tags.insert(outbound.tag.as_str()),
                "outbounds[{index}].tag 重复"
            );
            let kind = outbound.kind();
            if let Some(endpoint) = outbound.endpoint() {
                // 未加方括号时只允许一个冒号；否则 `::1:1080` 会被误当成域名。
                let ambiguous_ipv6 =
                    !endpoint.starts_with('[') && endpoint.matches(':').count() > 1;
                ensure!(
                    !ambiguous_ipv6 && crate::session::parse_endpoint(endpoint).is_some(),
                    "outbounds[{index}].endpoint 必须是 HOST:PORT 或 [IPv6]:PORT"
                );
            }
            if !kind.is_proxy() {
                ensure!(
                    outbound.via.is_none()
                        && outbound.transport.is_none()
                        && outbound.security.is_none(),
                    "outbounds[{index}] 的 transport/security/via 仅适用于代理出站"
                );
            }
            if let Some(transport) = &outbound.transport {
                ensure!(
                    matches!(
                        kind,
                        OutboundKind::Vless | OutboundKind::Vmess | OutboundKind::Trojan
                    ),
                    "outbounds[{index}].transport 仅适用于 vless/vmess/trojan"
                );
                transport.validate(outbound.security.is_some(), index)?;
                ensure!(
                    outbound.via.is_none() || !transport.uses_udp_socket(),
                    "outbounds[{index}] UDP 底层承载不能嵌入仅提供 TCP 的 via"
                );
                ensure!(
                    outbound.reality().is_none() || !transport.uses_udp_socket(),
                    "outbounds[{index}] REALITY 不能与 QUIC/UDP 底层承载组合"
                );
            }
            if let Some(security) = &outbound.security {
                match security {
                    OutboundSecurity::Tls(tls) => {
                        ensure!(
                            matches!(
                                kind,
                                OutboundKind::Socks5
                                    | OutboundKind::Http
                                    | OutboundKind::Vless
                                    | OutboundKind::Vmess
                                    | OutboundKind::Trojan
                                    | OutboundKind::Anytls
                                    | OutboundKind::Naive
                                    | OutboundKind::ShadowTls
                                    | OutboundKind::Hysteria2
                                    | OutboundKind::Tuic
                            ),
                            "outbounds[{index}] 不支持 security.type=tls"
                        );
                        ensure!(
                            !tls.ca_file.is_empty()
                                && tls.ca_file.is_ascii()
                                && !tls
                                    .ca_file
                                    .chars()
                                    .any(|ch| ch == '\0' || ch == '\r' || ch == '\n'),
                            "outbounds[{index}].security.ca_file 必须是非空 ASCII 路径且不含控制字符"
                        );
                        if let Some(name) = &tls.server_name {
                            ensure!(
                                !name.is_empty()
                                    && name.len() <= 253
                                    && name.is_ascii()
                                    && !name
                                        .chars()
                                        .any(|ch| ch.is_ascii_whitespace() || ch == '\0'),
                                "outbounds[{index}].security.server_name 无效"
                            );
                        }
                    }
                    OutboundSecurity::Reality(reality) => {
                        ensure!(
                            matches!(
                                kind,
                                OutboundKind::Vless | OutboundKind::Vmess | OutboundKind::Trojan
                            ),
                            "outbounds[{index}].security(reality) 仅适用于 vless/vmess/trojan"
                        );
                        ensure!(
                            outbound.transport.as_ref().is_none_or(|transport| matches!(
                                transport,
                                OutboundTransport::Grpc(_) | OutboundTransport::Xhttp(_)
                            )),
                            "outbounds[{index}] REALITY 仅支持 RAW、XHTTP、gRPC 传输"
                        );
                        let key = base64::engine::general_purpose::STANDARD
                            .decode(&reality.public_key)
                            .or_else(|_| {
                                base64::engine::general_purpose::URL_SAFE_NO_PAD
                                    .decode(&reality.public_key)
                            })
                            .ok();
                        ensure!(
                            key.is_some_and(|key| key.len() == 32),
                            "outbounds[{index}].security.public_key 必须是 32 字节 base64"
                        );
                        ensure!(
                            reality.short_id.len() <= 16
                                && reality.short_id.len().is_multiple_of(2)
                                && reality
                                    .short_id
                                    .bytes()
                                    .all(|byte| byte.is_ascii_hexdigit()),
                            "outbounds[{index}].security.short_id 必须是最多16个十六进制字符"
                        );
                        ensure!(
                            !reality.server_name.is_empty()
                                && reality.server_name.len() <= 253
                                && reality.server_name.is_ascii()
                                && reality.server_name.parse::<std::net::IpAddr>().is_err()
                                && !reality.server_name.chars().any(char::is_whitespace),
                            "outbounds[{index}].security.server_name 必须是 DNS 名"
                        );
                        if let Some(version) = &reality.version {
                            let parts: Vec<_> = version.split('.').collect();
                            ensure!(
                                parts.len() == 3
                                    && parts.iter().all(|part| {
                                        !part.is_empty()
                                            && part.len() <= 3
                                            && part.parse::<u8>().is_ok()
                                    }),
                                "outbounds[{index}].security.version 必须是三段十进制版本"
                            );
                        }
                        if let Some(value) = &reality.mldsa65_verify {
                            let decoded = base64::engine::general_purpose::STANDARD
                                .decode(value)
                                .or_else(|_| {
                                    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value)
                                })
                                .map_err(|_| {
                                    anyhow::anyhow!(
                                        "outbounds[{index}].security.mldsa65Verify 必须是 base64"
                                    )
                                })?;
                            ensure!(
                                decoded.len() == 1952,
                                "outbounds[{index}].security.mldsa65Verify 必须是1952字节 ML-DSA-65 公钥"
                            );
                        }
                    }
                }
            }

            let validate_cred = |name: &str, value: &str| -> Result<()> {
                ensure!(
                    !value.is_empty()
                        && value.len() <= 255
                        && !value
                            .chars()
                            .any(|ch| ch == '\0' || ch == '\r' || ch == '\n'),
                    "outbounds[{index}].{name} 必须非空、不超过255字节且不含控制字符"
                );
                Ok(())
            };

            match &outbound.spec {
                OutboundSpec::Direct | OutboundSpec::Reject => {}
                OutboundSpec::Socks5(s) => {
                    ensure!(
                        s.username.is_some() == s.password.is_some(),
                        "outbounds[{index}].username 和 password 必须成对配置"
                    );
                    if let Some(u) = &s.username {
                        validate_cred("username", u)?;
                    }
                    if let Some(p) = &s.password {
                        validate_cred("password", p)?;
                    }
                }
                OutboundSpec::Http(s) => {
                    ensure!(
                        s.username.is_some() == s.password.is_some(),
                        "outbounds[{index}].username 和 password 必须成对配置"
                    );
                    if let Some(u) = &s.username {
                        validate_cred("username", u)?;
                    }
                    if let Some(p) = &s.password {
                        validate_cred("password", p)?;
                    }
                }
                OutboundSpec::Trojan(s) => {
                    validate_cred("password", &s.password)?;
                    ensure!(
                        outbound.security.is_some(),
                        "trojan 出站必须配置 security（tls 或 reality）"
                    );
                }
                OutboundSpec::Vless(s) => {
                    ensure!(
                        parse_uuid(&s.uuid).is_some(),
                        "outbounds[{index}].uuid 必须是标准 UUID"
                    );
                    if let Some(encryption) = &s.encryption {
                        crate::config::vless_encryption::parse_client(encryption)?;
                    }
                    if s.flow == Some(VlessFlow::Vision) {
                        ensure!(
                            outbound.security.is_some(),
                            "xtls-rprx-vision 出站必须配置 security（tls 或 reality）"
                        );
                        ensure!(
                            outbound.transport.is_none(),
                            "xtls-rprx-vision 出站不支持 ws/grpc/httpupgrade 传输"
                        );
                    }
                }
                OutboundSpec::Vmess(s) => {
                    ensure!(
                        parse_uuid(&s.uuid).is_some(),
                        "outbounds[{index}].uuid 必须是标准 UUID"
                    );
                    ensure!(
                        matches!(s.cipher, None | Some(3) | Some(4)),
                        "vmess 出站 cipher 只支持 3 或 4"
                    );
                }
                OutboundSpec::Naive(s) => {
                    s.to_options().validate()?;
                    validate_cred("username", &s.username)?;
                    validate_cred("password", &s.password)?;
                    ensure!(
                        outbound.tls().is_some(),
                        "Naive出站需要security.type=tls信任锚"
                    );
                    ensure!(!s.username.contains(':'), "Naive Basic用户名不得含冒号");
                    ensure!(
                        s.http_version != NaiveHttpVersion::H3 || outbound.via.is_none(),
                        "Naive H3不能嵌入TCP via链"
                    );
                }
                OutboundSpec::ShadowTls(s) => {
                    ensure!(
                        (1..=4096).contains(&s.password.len()),
                        "shadowtls 出站 password 长度必须在1到4096字节之间"
                    );
                    let tls = outbound
                        .tls()
                        .ok_or_else(|| anyhow!("shadowtls 出站必须配置 security.type=tls"))?;
                    let server_name = tls
                        .server_name
                        .as_deref()
                        .ok_or_else(|| anyhow!("shadowtls 出站必须配置 security.server_name"))?;
                    ensure!(
                        matches!(
                            crate::session::Host::parse(server_name),
                            Some(crate::session::Host::Domain(_))
                        ),
                        "outbounds[{index}].security.server_name 必须是 DNS 名"
                    );
                }
                OutboundSpec::Snell(s) => {
                    s.to_options().validate()?;
                }
                OutboundSpec::Shadowsocks(s) => {
                    validate_cred("password", &s.password)?;
                }
                OutboundSpec::Hysteria2(s) => {
                    validate_cred("password", &s.password)?;
                    ensure!(
                        outbound.tls().is_some(),
                        "hysteria2 出站必须配置 security.type=tls（含 ca_file）"
                    );
                    ensure!(outbound.via.is_none(), "hysteria2 出站不得配置 via");
                    for (name, value) in [("up_mbps", s.up_mbps), ("down_mbps", s.down_mbps)] {
                        if let Some(mbps) = value {
                            let bps = mbps.checked_mul(1_000_000).ok_or_else(|| {
                                anyhow!("outbounds[{index}].{name} 超出可表示范围")
                            })?;
                            ensure!(
                                bps == 0 || bps >= 524_288,
                                "outbounds[{index}].{name} 必须为0或至少0.524288 Mbps"
                            );
                        }
                    }
                    if let Some(obfs) = &s.obfs {
                        ensure!(
                            !obfs.password.0.is_empty() && obfs.password.0.len() <= 4096,
                            "outbounds[{index}].obfs.password 长度无效"
                        );
                        match obfs.kind {
                            Hysteria2ObfsType::Salamander => ensure!(
                                obfs.min_packet_size.is_none() && obfs.max_packet_size.is_none(),
                                "outbounds[{index}].obfs 的 gecko 字段仅适用于 gecko"
                            ),
                            Hysteria2ObfsType::Gecko => {
                                let min = obfs.min_packet_size.unwrap_or(512);
                                let max = obfs.max_packet_size.unwrap_or(1200);
                                ensure!(
                                    min > 0 && min <= max && max <= 2048,
                                    "outbounds[{index}].obfs gecko 分片长度必须满足 min>0、min<=max、max<=2048"
                                );
                            }
                        }
                    }
                }
                OutboundSpec::Tuic(s) => {
                    validate_cred("password", &s.password)?;
                    ensure!(
                        parse_uuid(&s.uuid).is_some(),
                        "outbounds[{index}].uuid 必须是标准 UUID"
                    );
                    ensure!(
                        outbound.tls().is_some(),
                        "tuic 出站必须配置 security.type=tls"
                    );
                    ensure!(outbound.via.is_none(), "tuic 出站不得配置 via");
                    if let Some(algorithm) = s.congestion_control.as_deref() {
                        ensure!(
                            matches!(algorithm, "cubic" | "new_reno" | "new-reno" | "bbr"),
                            "outbounds[{index}].congestion_control 仅支持cubic/new_reno/bbr"
                        );
                    }
                }
                OutboundSpec::Nw3Vector(s) => {
                    let parsed = url::Url::parse(&s.url)
                        .map_err(|_| anyhow!("outbounds[{index}].url 不是合法 URL"))?;
                    ensure!(
                        parsed.scheme() == "vector",
                        "outbounds[{index}].url 必须是 vector:// URL"
                    );
                    ensure!(outbound.via.is_none(), "nw3-vector 出站不得配置 via");
                }
                OutboundSpec::Anytls(s) => {
                    s.to_options().validate()?;
                    validate_cred("password", &s.password)?;
                    ensure!(
                        outbound.tls().is_some(),
                        "anytls 出站必须配置 security.type=tls（含 ca_file）"
                    );
                }
                OutboundSpec::Wireguard(s) => {
                    ensure!(outbound.via.is_none(), "wireguard 出站不得配置 via");
                    ensure!(
                        parse_wireguard_key(&s.private_key).is_some(),
                        "outbounds[{index}].private_key 必须是 32 字节 base64"
                    );
                    ensure!(
                        parse_wireguard_key(&s.peer_public_key).is_some(),
                        "outbounds[{index}].peer_public_key 必须是 32 字节 base64"
                    );
                    if let Some(key) = &s.preshared_key {
                        ensure!(
                            parse_wireguard_key(key).is_some(),
                            "outbounds[{index}].preshared_key 必须是 32 字节 base64"
                        );
                    }
                    #[cfg(feature = "wireguard")]
                    let max_iface_addrs = smoltcp::config::IFACE_MAX_ADDR_COUNT;
                    #[cfg(not(feature = "wireguard"))]
                    let max_iface_addrs = 2usize;
                    ensure!(
                        !s.address.is_empty() && s.address.len() <= max_iface_addrs,
                        "outbounds[{index}].address 数量超过当前用户态接口容量"
                    );
                    for address in &s.address {
                        ensure!(
                            address.parse::<IpNet>().is_ok(),
                            "outbounds[{index}].address 必须是 CIDR"
                        );
                    }
                    if let Some(mtu) = s.mtu {
                        ensure!(
                            (576..=1500).contains(&mtu),
                            "outbounds[{index}].mtu 必须在 576-1500 之间"
                        );
                    }
                }
                OutboundSpec::Reverse(s) => {
                    ensure!(
                        !s.domain.is_empty()
                            && s.domain.len() <= 253
                            && s.domain.is_ascii()
                            && !s
                                .domain
                                .chars()
                                .any(|ch| ch.is_ascii_whitespace() || ch == '\0'),
                        "outbounds[{index}].domain 无效"
                    );
                }
                OutboundSpec::Selector(s) => {
                    ensure!(
                        !s.outbounds.is_empty() && s.outbounds.len() <= 32,
                        "outbounds[{index}].outbounds 必须有 1-32 个成员"
                    );
                    let mut members = HashSet::new();
                    for member in &s.outbounds {
                        ensure!(
                            valid_tag(member) && member != &outbound.tag,
                            "outbounds[{index}].outbounds 的成员 tag 无效或指向自身"
                        );
                        ensure!(
                            members.insert(member.as_str()),
                            "outbounds[{index}].outbounds 不得重复"
                        );
                    }
                    if let Some(default) = &s.default {
                        ensure!(
                            members.contains(default.as_str()),
                            "outbounds[{index}].default 必须是该 selector 的成员"
                        );
                    }
                }
                OutboundSpec::Urltest(s) => {
                    ensure!(
                        !s.outbounds.is_empty() && s.outbounds.len() <= 32,
                        "outbounds[{index}].outbounds 必须有 1-32 个成员"
                    );
                    let mut members = HashSet::new();
                    for member in &s.outbounds {
                        ensure!(
                            valid_tag(member) && member != &outbound.tag,
                            "outbounds[{index}].outbounds 的成员 tag 无效或指向自身"
                        );
                        ensure!(
                            members.insert(member.as_str()),
                            "outbounds[{index}].outbounds 不得重复"
                        );
                    }
                    let ambiguous_ipv6 =
                        !s.probe.starts_with('[') && s.probe.matches(':').count() > 1;
                    ensure!(
                        !ambiguous_ipv6 && crate::session::parse_endpoint(&s.probe).is_some(),
                        "outbounds[{index}].probe 必须是 HOST:PORT 或 [IPv6]:PORT"
                    );
                    if let Some(value) = s.interval_ms {
                        ensure!(
                            (1000..=86_400_000).contains(&value),
                            "outbounds[{index}].interval_ms 必须在 1000-86400000 之间"
                        );
                    }
                    if let Some(value) = s.tolerance_ms {
                        ensure!(
                            value <= 60_000,
                            "outbounds[{index}].tolerance_ms 不得超过 60000"
                        );
                    }
                    if let Some(value) = s.probe_timeout_ms {
                        ensure!(
                            (100..=60_000).contains(&value),
                            "outbounds[{index}].probe_timeout_ms 必须在 100-60000 之间"
                        );
                    }
                }
            }
        }
        let outbound_by_tag: HashMap<&str, &Outbound> = self
            .outbounds
            .iter()
            .map(|outbound| (outbound.tag.as_str(), outbound))
            .collect();
        for (index, outbound) in self.outbounds.iter().enumerate() {
            let Some(via) = &outbound.via else {
                continue;
            };
            let kind = outbound.kind();
            ensure!(kind.is_proxy(), "outbounds[{index}].via 仅适用于代理出站");
            ensure!(
                kind != OutboundKind::ShadowTls,
                "outbounds[{index}].via 不适用于 shadowtls 出站"
            );
            ensure!(via != &outbound.tag, "outbounds[{index}].via 不得自引用");
            let next = outbound_by_tag
                .get(via.as_str())
                .ok_or_else(|| anyhow!("outbounds[{index}].via 引用了不存在的出站"))?;
            let next_kind = next.kind();
            ensure!(
                next_kind.is_proxy(),
                "outbounds[{index}].via 必须引用代理出站"
            );
            ensure!(
                matches!(
                    next_kind,
                    OutboundKind::Socks5
                        | OutboundKind::Http
                        | OutboundKind::Vless
                        | OutboundKind::Vmess
                        | OutboundKind::Trojan
                        | OutboundKind::Shadowsocks
                        | OutboundKind::Anytls
                        | OutboundKind::Snell
                        | OutboundKind::Naive
                        | OutboundKind::ShadowTls
                ),
                "outbounds[{index}].via 必须引用可建立 TCP 隧道的上游出站"
            );
            if next_kind == OutboundKind::ShadowTls {
                ensure!(
                    next.via.is_none(),
                    "outbounds[{index}].via 引用的 shadowtls 出站不能再配置 via"
                );
                let outbound_endpoint = outbound
                    .endpoint()
                    .and_then(crate::session::parse_endpoint)
                    .map(|(host, port)| crate::session::Target { host, port })
                    .ok_or_else(|| anyhow!("outbounds[{index}].endpoint 无效"))?;
                let next_endpoint = next
                    .endpoint()
                    .and_then(crate::session::parse_endpoint)
                    .map(|(host, port)| crate::session::Target { host, port })
                    .ok_or_else(|| {
                        anyhow!("outbounds[{index}].via 引用的 shadowtls 出站 endpoint 无效")
                    })?;
                ensure!(
                    outbound_endpoint == next_endpoint,
                    "outbounds[{index}] 与 via 引用的 shadowtls 出站必须使用相同 endpoint"
                );
            }
            ensure!(
                !matches!(&next.spec, OutboundSpec::Naive(n) if n.http_version == NaiveHttpVersion::H3),
                "Naive H3不能作为TCP via跳"
            );
            ensure!(
                !next
                    .transport
                    .as_ref()
                    .is_some_and(|transport| transport.uses_udp_socket())
                    || next.via.is_none(),
                "outbounds[{index}].via 目标 UDP 承载必须是链首直连"
            );
            ensure!(
                matches!(
                    kind,
                    OutboundKind::Socks5
                        | OutboundKind::Http
                        | OutboundKind::Vless
                        | OutboundKind::Vmess
                        | OutboundKind::Trojan
                        | OutboundKind::Shadowsocks
                        | OutboundKind::Anytls
                        | OutboundKind::Snell
                        | OutboundKind::Naive
                ),
                "outbounds[{index}] 的 via 仅支持 TCP 上游协议"
            );
        }
        for outbound in &self.outbounds {
            let mut seen = HashSet::new();
            let mut current = outbound;
            while let Some(via) = &current.via {
                ensure!(
                    seen.insert(current.tag.as_str()),
                    "outbounds 的 via 存在循环引用"
                );
                current = outbound_by_tag[via.as_str()];
            }
        }
        let mut group_done = HashSet::new();
        for (index, outbound) in self.outbounds.iter().enumerate() {
            let members = match &outbound.spec {
                OutboundSpec::Selector(s) => &s.outbounds,
                OutboundSpec::Urltest(s) => &s.outbounds,
                _ => continue,
            };
            for member in members {
                ensure!(
                    outbound_by_tag.contains_key(member.as_str()),
                    "outbounds[{index}].outbounds 引用了不存在的出站"
                );
                let member_kind = outbound_by_tag[member.as_str()].kind();
                ensure!(
                    member_kind != OutboundKind::Reverse,
                    "outbounds[{index}].outbounds 不得包含 reverse 出站"
                );
                ensure!(
                    member_kind != OutboundKind::ShadowTls,
                    "outbounds[{index}].outbounds 不得包含 shadowtls 出站"
                );
                if matches!(outbound.spec, OutboundSpec::Urltest(_)) {
                    ensure!(
                        member_kind != OutboundKind::Urltest,
                        "outbounds[{index}].outbounds 的 urltest 成员不得再是 urltest"
                    );
                }
            }
            check_group_cycles(
                &outbound.tag,
                &outbound_by_tag,
                &mut HashSet::new(),
                &mut group_done,
            )?;
        }
        Ok((outbound_tags, outbound_by_tag))
    }
}

/// 检测 `selector`/`urltest` 的成员引用是否成环；`done` 记录已完成节点，
/// 避免共享成员误报。
fn check_group_cycles(
    tag: &str,
    by_tag: &HashMap<&str, &Outbound>,
    path: &mut HashSet<String>,
    done: &mut HashSet<String>,
) -> Result<()> {
    if done.contains(tag) {
        return Ok(());
    }
    ensure!(
        path.insert(tag.to_owned()),
        "outbounds 的 selector/urltest 存在循环引用"
    );
    if let Some(outbound) = by_tag.get(tag) {
        let members = match &outbound.spec {
            OutboundSpec::Selector(s) => Some(&s.outbounds),
            OutboundSpec::Urltest(s) => Some(&s.outbounds),
            _ => None,
        };
        if let Some(members) = members {
            for member in members {
                check_group_cycles(member, by_tag, path, done)?;
            }
        }
    }
    path.remove(tag);
    done.insert(tag.to_owned());
    Ok(())
}
