use super::*;

/// sing-box 客户端配置。
pub(super) fn export_sing_box(nodes: &[Node], report: &mut ExportReport) -> Value {
    // `route.final` 决定默认出站。此前写死 `"direct"`，客户端因此绕过代理
    // ——与 Xray 侧同一个缺陷。改为指向第一个可用节点。
    let mut converted = Vec::new();
    for node in nodes {
        match sing_box_outbound(node) {
            Ok(value) => converted.push(value),
            Err(reason) => report.skip(Target::SingBox.name(), &node.tag, &reason),
        }
    }
    let final_tag = converted
        .first()
        .and_then(|value| value.get("tag"))
        .cloned()
        .unwrap_or_else(|| json!("direct"));
    let direct = free_name(
        "direct",
        nodes
            .iter()
            .map(|node| node.tag.as_str())
            .chain(std::iter::once("mixed-in")),
    );
    let mut outbounds = converted;
    outbounds.push(json!({"type": "direct", "tag": direct}));
    json!({
        "log": {"level": "warn"},
        "inbounds": [{
            "type": "mixed",
            "tag": "mixed-in",
            "listen": "127.0.0.1",
            "listen_port": 1080
        }],
        "outbounds": outbounds,
        "route": {"final": final_tag}
    })
}

pub(super) fn sing_box_outbound(node: &Node) -> std::result::Result<Value, String> {
    let mut out = Map::new();
    out.insert("tag".into(), json!(node.tag));
    out.insert("server".into(), json!(node.host));
    out.insert("server_port".into(), json!(node.port));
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
            out.insert("security".into(), json!("auto"));
            if let Some(encoding) = packet_encoding {
                out.insert("packet_encoding".into(), json!(encoding));
            }
        }
        (Protocol::Trojan, Credential::Password { password }) => {
            out.insert("type".into(), json!("trojan"));
            out.insert("password".into(), json!(password));
        }
        (Protocol::Shadowsocks, Credential::Shadowsocks { method, password }) => {
            out.insert("type".into(), json!("shadowsocks"));
            out.insert("method".into(), json!(method));
            out.insert("password".into(), json!(password));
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
            // sing-box 没有 v5 客户端；官方文档称 v5 线格式与 v4 相同，按 4 发送。
            let wire = if (4..=5).contains(version) { 4 } else { 6 };
            if wire == 4 && obfs_mode.as_deref() == Some("tls") {
                return Err("sing-box 的 Snell obfs 只有 none/http，没有 tls".to_owned());
            }
            out.insert("type".into(), json!("snell"));
            out.insert("version".into(), json!(wire));
            out.insert("psk".into(), json!(psk));
            if let Some(userkey) = userkey {
                out.insert("userkey".into(), json!(userkey));
            }
            if wire == 4 {
                if let Some(obfs) = obfs_mode {
                    out.insert("obfs_mode".into(), json!(obfs));
                }
            } else if let Some(mode) = mode {
                out.insert("mode".into(), json!(mode));
            }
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
            if let Some(obfs) = obfs {
                out.insert(
                    "obfs".into(),
                    json!({"type": obfs.kind, "password": obfs.password}),
                );
            }
            if let Some(up) = up_mbps {
                out.insert("up_mbps".into(), json!(up));
            }
            if let Some(down) = down_mbps {
                out.insert("down_mbps".into(), json!(down));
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
                out.insert("congestion_control".into(), json!(control));
            }
        }
        (Protocol::AnyTls, Credential::Password { password }) => {
            out.insert("type".into(), json!("anytls"));
            out.insert("password".into(), json!(password));
        }
        (Protocol::Naive, Credential::Naive { username, password }) => {
            out.insert("type".into(), json!("naive"));
            out.insert("username".into(), json!(username));
            out.insert("password".into(), json!(password));
        }
        _ => {
            return Err(format!("{:?} 不是 sing-box 支持的出站协议", node.protocol));
        }
    }

    // 传输层只对 vless/vmess/trojan 有意义。
    let stream = match node.transport {
        Transport::Tcp => None,
        Transport::Ws { ref path, ref host } => Some(json!({
            "type": "ws",
            "path": path,
            "headers": host.as_ref().map(|host| json!({"Host": host})).unwrap_or(Value::Null)
        })),
        Transport::Grpc { ref path, .. } => Some(json!({
            "type": "grpc",
            // sing-box 固定拼 `/<service>/Tun`；单流客户端对双路径服务同样可用。
            "service_name": sing_box_grpc_name(path)?
        })),
        Transport::HttpUpgrade { ref path, ref host } => Some(json!({
            "type": "httpupgrade",
            "path": path,
            "host": host
        })),
        Transport::Xhttp { .. } => {
            return Err("sing-box 没有 XHTTP 承载（Xray/Mihomo 才有）".to_owned());
        }
        Transport::Kcp { .. } => {
            return Err("sing-box 没有 mKCP 承载".to_owned());
        }
        Transport::Http { ref path, ref host } => Some(json!({
            "type": "http",
            "path": path,
            "host": host.as_ref().map(|host| json!([host])).unwrap_or(Value::Null)
        })),
        Transport::Quic => Some(json!({"type": "quic"})),
    };
    if let Some(mut stream) = stream {
        if stream.get("headers").is_some_and(Value::is_null) {
            stream.as_object_mut().expect("对象").remove("headers");
        }
        out.insert("transport".into(), stream);
    }

    match &node.security {
        Security::None => {}
        Security::Tls {
            server_name,
            ech_config,
        } => {
            let mut tls = json!({"enabled": true});
            if let Some(name) = server_name {
                tls["server_name"] = json!(name);
            }
            if let Some(ech) = ech_config {
                tls["ech"] = json!({
                    "enabled": true,
                    "config": [
                        "-----BEGIN ECH CONFIGS-----",
                        ech,
                        "-----END ECH CONFIGS-----"
                    ]
                });
            }
            // TUIC 服务端配了 alpn 时客户端必须匹配。
            if let Credential::Tuic { alpn, .. } = &node.credential
                && !alpn.is_empty()
            {
                tls["alpn"] = json!(alpn);
            }
            out.insert("tls".into(), tls);
        }
        Security::Reality {
            public_key,
            short_id,
            server_name,
        } => {
            out.insert(
                "tls".into(),
                json!({
                    "enabled": true,
                    "server_name": server_name,
                    "reality": {"enabled": true, "public_key": public_key, "short_id": short_id},
                    "utls": {"enabled": true, "fingerprint": "chrome"}
                }),
            );
        }
    }
    Ok(Value::Object(out))
}
