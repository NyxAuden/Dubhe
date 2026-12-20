use super::*;

/// Mihomo（Clash.Meta）客户端配置：只导 proxies，规则交给用户。
pub(super) fn export_mihomo(nodes: &[Node], report: &mut ExportReport) -> Value {
    let mut proxies = Vec::new();
    for node in nodes {
        match mihomo_proxy(node) {
            Ok(value) => proxies.push(value),
            Err(reason) => report.skip(Target::Mihomo.name(), &node.tag, &reason),
        }
    }
    let names: Vec<Value> = proxies
        .iter()
        .filter_map(|proxy| proxy.get("name").cloned())
        .collect();
    // 代理组名不能与任一代理同名，否则 Mihomo 报代理组循环。
    let group = free_name("PROXY", nodes.iter().map(|node| node.tag.as_str()));
    json!({
        "mixed-port": 7890,
        "mode": "rule",
        "log-level": "warning",
        "proxies": proxies,
        "proxy-groups": [{
            "name": group,
            "type": "select",
            "proxies": names
        }],
        "rules": [format!("MATCH,{group}")]
    })
}

pub(super) fn mihomo_proxy(node: &Node) -> std::result::Result<Value, String> {
    let mut out = Map::new();
    out.insert("name".into(), json!(node.tag));
    out.insert("server".into(), json!(node.host));
    out.insert("port".into(), json!(node.port));
    match (&node.protocol, &node.credential) {
        (Protocol::Vless, Credential::Uuid { uuid, flow, .. }) => {
            out.insert("type".into(), json!("vless"));
            out.insert("uuid".into(), json!(uuid));
            if let Some(flow) = flow {
                out.insert("flow".into(), json!(flow));
            }
            if let Some(encryption) = &node.vless_encryption {
                out.insert("encryption".into(), json!(encryption));
            }
        }
        (
            Protocol::Vmess,
            Credential::Uuid {
                uuid,
                packet_encoding,
                ..
            },
        ) => {
            out.insert("type".into(), json!("vmess"));
            out.insert("uuid".into(), json!(uuid));
            out.insert("alterId".into(), json!(0));
            out.insert("cipher".into(), json!("auto"));
            if let Some(encoding) = packet_encoding {
                out.insert("packet-encoding".into(), json!(encoding));
            }
        }
        (Protocol::Trojan, Credential::Password { password }) => {
            // Mihomo 的 trojan 实现无条件 TLS（TrojanOption 没有 tls 开关），
            // 明文 trojan 只会得到 "first record does not look like a TLS handshake"。
            if node.security == Security::None {
                return Err("Mihomo 的 trojan 强制 TLS，无法连接明文 trojan".to_owned());
            }
            out.insert("type".into(), json!("trojan"));
            out.insert("password".into(), json!(password));
        }
        (Protocol::Shadowsocks, Credential::Shadowsocks { method, password }) => {
            out.insert("type".into(), json!("ss"));
            out.insert("cipher".into(), json!(method));
            out.insert("password".into(), json!(password));
        }
        (
            Protocol::Hysteria2,
            Credential::Hysteria2 {
                password,
                obfs,
                up_mbps,
                down_mbps,
            },
        ) => {
            out.insert("type".into(), json!("hysteria2"));
            out.insert("password".into(), json!(password));
            // Mihomo 的 up/down 是带单位的字符串，未指定单位时按 Mbps。
            if let Some(up) = up_mbps {
                out.insert("up".into(), json!(format!("{up} Mbps")));
            }
            if let Some(down) = down_mbps {
                out.insert("down".into(), json!(format!("{down} Mbps")));
            }
            if let Some(obfs) = obfs {
                out.insert("obfs".into(), json!(obfs.kind));
                out.insert("obfs-password".into(), json!(obfs.password));
                if let Some(min) = obfs.min_packet_size {
                    out.insert("obfs-min-packet-size".into(), json!(min));
                }
                if let Some(max) = obfs.max_packet_size {
                    out.insert("obfs-max-packet-size".into(), json!(max));
                }
            }
        }
        (
            Protocol::Tuic,
            Credential::Tuic {
                uuid,
                password,
                congestion_control,
                ..
            },
        ) => {
            out.insert("type".into(), json!("tuic"));
            out.insert("uuid".into(), json!(uuid));
            out.insert("password".into(), json!(password));
            if let Some(control) = congestion_control {
                out.insert("congestion-controller".into(), json!(control));
            }
        }
        (Protocol::AnyTls, Credential::Password { password }) => {
            out.insert("type".into(), json!("anytls"));
            out.insert("password".into(), json!(password));
        }
        (
            Protocol::TrustTunnel,
            Credential::TrustTunnel {
                username,
                password,
                h3,
            },
        ) => {
            out.insert("type".into(), json!("trusttunnel"));
            out.insert("username".into(), json!(username));
            out.insert("password".into(), json!(password));
            out.insert("udp".into(), json!(true));
            out.insert("health-check".into(), json!(true));
            out.insert("quic".into(), json!(h3));
            out.insert("alpn".into(), json!(if *h3 { ["h3"] } else { ["h2"] }));
        }
        (
            Protocol::Sudoku,
            Credential::Sudoku {
                key,
                aead_method,
                padding_min,
                padding_max,
                table_type,
                custom_table,
                custom_tables,
                enable_pure_downlink,
                httpmask,
            },
        ) => {
            out.insert("type".into(), json!("sudoku"));
            out.insert("key".into(), json!(key));
            out.insert("aead-method".into(), json!(aead_method));
            out.insert("padding-min".into(), json!(padding_min));
            out.insert("padding-max".into(), json!(padding_max));
            out.insert("table-type".into(), json!(table_type));
            if let Some(ct) = custom_table {
                out.insert("custom-table".into(), json!(ct));
            }
            if !custom_tables.is_empty() {
                out.insert("custom-tables".into(), json!(custom_tables));
            }
            out.insert("enable-pure-downlink".into(), json!(enable_pure_downlink));
            let has_tls = !matches!(node.security, Security::None);
            let mut hm = Map::new();
            if let Some(cfg) = httpmask {
                hm.insert("disable".into(), json!(cfg.disable));
                hm.insert("mode".into(), json!(cfg.mode));
                hm.insert("tls".into(), json!(cfg.tls || has_tls));
                if let Some(host) = &cfg.host {
                    hm.insert("host".into(), json!(host));
                }
                if let Some(path_root) = &cfg.path_root {
                    hm.insert("path-root".into(), json!(path_root));
                }
                if let Some(mux) = &cfg.multiplex {
                    hm.insert("multiplex".into(), json!(mux));
                }
            } else if has_tls {
                hm.insert("disable".into(), json!(false));
                hm.insert("mode".into(), json!("legacy"));
                hm.insert("tls".into(), json!(true));
            }
            if !hm.is_empty() {
                out.insert("httpmask".into(), Value::Object(hm));
            }
        }
        (
            Protocol::Snell,
            Credential::Snell {
                psk,
                version,
                userkey,
                mode,
                obfs_mode,
            },
        ) => {
            // Mihomo v1.19.35 支持 Snell v1..v6，其中 userkey 与 mode 仅允许在 v6 下配置，
            // 且 v6 不允许搭配 simple-obfs（http/tls）。
            if *version == 0 || *version > 6 {
                return Err(format!("Mihomo 不支持 Snell v{version}（仅支持 v1–v6）"));
            }
            if *version != 6 && userkey.is_some() {
                return Err("Mihomo 仅在 Snell v6 下支持 userkey".to_owned());
            }
            if *version == 6 && obfs_mode.as_deref().is_some_and(|m| m != "none") {
                return Err("Mihomo Snell v6 不支持 simple-obfs".to_owned());
            }
            out.insert("type".into(), json!("snell"));
            out.insert("psk".into(), json!(psk));
            out.insert("version".into(), json!(version));
            if *version == 6 {
                if let Some(userkey) = userkey {
                    out.insert("userkey".into(), json!(userkey));
                }
                if let Some(mode) = mode {
                    out.insert("mode".into(), json!(mode));
                }
            } else if let Some(obfs) = obfs_mode.as_deref().filter(|m| *m != "none") {
                out.insert("obfs-opts".into(), json!({"mode": obfs}));
            }
        }
        _ => {
            return Err(format!("{:?} 不是 Mihomo 支持的协议", node.protocol));
        }
    }

    match node.transport {
        Transport::Tcp => {}
        Transport::Ws { ref path, ref host } => {
            out.insert("network".into(), json!("ws"));
            let mut opts = json!({"path": path});
            if let Some(host) = host {
                opts["headers"] = json!({"Host": host});
            }
            out.insert("ws-opts".into(), opts);
        }
        Transport::Grpc { ref path, .. } => {
            out.insert("network".into(), json!("grpc"));
            // Mihomo 对以 `/` 开头的 service name 原样作为请求路径。
            out.insert(
                "grpc-opts".into(),
                json!({"grpc-service-name": xray_grpc_name(path)?}),
            );
        }
        Transport::HttpUpgrade { ref path, ref host } => {
            // Mihomo 把 HTTPUpgrade 表达为 ws 的一个选项。
            out.insert("network".into(), json!("ws"));
            let mut opts = json!({"path": path, "v2ray-http-upgrade": true});
            if let Some(host) = host {
                opts["headers"] = json!({"Host": host});
            }
            out.insert("ws-opts".into(), opts);
        }
        Transport::Xhttp {
            ref path,
            ref host,
            ref mode,
            h3,
            ref headers,
            non_default_placements,
            ..
        } => {
            if h3 {
                return Err("Mihomo 不支持 XHTTP/3（QUIC/HTTP3）".to_owned());
            }
            if non_default_placements {
                return Err("Mihomo 不支持 XHTTP 自定义 placement 或 xPaddingObfsMode".to_owned());
            }
            out.insert("network".into(), json!("xhttp"));
            let mut opts = json!({"path": path, "mode": mode});
            if let Some(host) = host {
                opts["host"] = json!(host);
            }
            if !headers.is_empty() {
                opts["headers"] = json!(headers);
            }
            out.insert("xhttp-opts".into(), opts);
        }
        Transport::Kcp { bare, ref reason } => {
            if !bare {
                return Err(reason.clone().unwrap_or_else(|| "mKCP 无法导出".to_owned()));
            }
            out.insert("network".into(), json!("mkcp"));
        }
        Transport::Http { ref path, ref host } => {
            out.insert("network".into(), json!("http"));
            let mut opts = json!({"path": [path]});
            if let Some(host) = host {
                opts["headers"] = json!({"Host": [host]});
            }
            out.insert("http-opts".into(), opts);
        }
        Transport::Quic => {
            return Err("Mihomo 不支持 V2Ray QUIC 传输".to_owned());
        }
    }

    match &node.security {
        Security::None => {}
        Security::Tls {
            server_name,
            ech_config,
        } => {
            if !matches!(node.protocol, Protocol::TrustTunnel | Protocol::Sudoku) {
                out.insert("tls".into(), json!(true));
            }
            if let Some(name) = server_name {
                if matches!(node.protocol, Protocol::TrustTunnel) {
                    out.insert("sni".into(), json!(name));
                } else if !matches!(node.protocol, Protocol::Sudoku) {
                    out.insert("servername".into(), json!(name));
                }
            }
            if let Some(ech) = ech_config {
                out.insert(
                    "ech-opts".into(),
                    json!({
                        "enable": true,
                        "config": ech
                    }),
                );
            }
            // TUIC 服务端配了 alpn 时客户端必须匹配（Mihomo 放在顶层）。
            if let Credential::Tuic { alpn, .. } = &node.credential
                && !alpn.is_empty()
            {
                out.insert("alpn".into(), json!(alpn));
            }
        }
        Security::Reality {
            public_key,
            short_id,
            server_name,
        } => {
            out.insert("tls".into(), json!(true));
            out.insert("servername".into(), json!(server_name));
            out.insert(
                "reality-opts".into(),
                json!({
                    "public-key": public_key,
                    "short-id": short_id
                }),
            );
            out.insert("client-fingerprint".into(), json!("chrome"));
        }
    }
    Ok(Value::Object(out))
}
