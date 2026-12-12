use super::*;

/// Anywhere 订阅（AJSON）：一个文档带全部代理，客户端整份订阅。
///
/// 比逐条 `portal://` 深链更好用：支持全部协议、TLS/REALITY/传输层，
/// 且带稳定 `id`，重命名后客户端仍能保持选中项。
pub(super) fn export_anywhere(nodes: &[Node], report: &mut ExportReport) -> Value {
    let mut proxies = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        match anywhere_proxy(node, index) {
            Ok(value) => proxies.push(value),
            Err(reason) => report.skip(Target::Anywhere.name(), &node.tag, &reason),
        }
    }
    json!({
        "anywhere": 1,
        "name": "dubhe",
        "proxies": proxies,
    })
}

pub(super) fn anywhere_proxy(node: &Node, index: usize) -> std::result::Result<Value, String> {
    let mut out = Map::new();
    out.insert("id".into(), json!(format!("n{index}")));
    out.insert("name".into(), json!(node.tag));
    out.insert("server".into(), json!(node.host));
    out.insert("port".into(), json!(node.port));

    match (&node.protocol, &node.credential) {
        (Protocol::Vless, Credential::Uuid { uuid, flow, .. }) => {
            out.insert("protocol".into(), json!("vless"));
            out.insert("uuid".into(), json!(uuid));
            if let Some(flow) = flow {
                out.insert("flow".into(), json!(flow));
            }
            if let Some(encryption) = &node.vless_encryption {
                out.insert("encryption".into(), json!(encryption));
            }
        }
        (Protocol::Trojan, Credential::Password { password }) => {
            out.insert("protocol".into(), json!("trojan"));
            out.insert("password".into(), json!(password));
        }
        (Protocol::Shadowsocks, Credential::Shadowsocks { method, password }) => {
            out.insert("protocol".into(), json!("shadowsocks"));
            out.insert("method".into(), json!(method));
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
            out.insert("protocol".into(), json!("hysteria"));
            out.insert("password".into(), json!(password));
            if let Some(up) = up_mbps {
                out.insert("upMbps".into(), json!(up));
            }
            if let Some(down) = down_mbps {
                out.insert("downMbps".into(), json!(down));
            }
            if let Some(obfs) = obfs {
                let mut opts = json!({"type": obfs.kind, "password": obfs.password});
                if let Some(min) = obfs.min_packet_size {
                    opts["minPacketSize"] = json!(min);
                }
                if let Some(max) = obfs.max_packet_size {
                    opts["maxPacketSize"] = json!(max);
                }
                out.insert("obfs".into(), opts);
            }
        }
        (Protocol::AnyTls, Credential::Password { password }) => {
            out.insert("protocol".into(), json!("anytls"));
            out.insert("password".into(), json!(password));
        }
        (
            Protocol::Nw3,
            Credential::Nw3 {
                key,
                morph,
                grade,
                cipher,
            },
        ) => {
            out.insert("protocol".into(), json!("nowhere"));
            out.insert("key".into(), json!(key));
            out.insert("morph".into(), json!(morph));
            if let Some(grade) = grade {
                out.insert("grade".into(), json!(grade.as_str()));
            }
            if let Some(cipher) = cipher {
                out.insert("cipher".into(), json!(cipher.as_str()));
            }
        }
        _ => {
            return Err(format!(
                "Anywhere 不支持 {} 协议",
                protocol_name(&node.protocol)
            ));
        }
    }

    // AJSON 的 transport 只属于 VLESS；其它协议的承载字段不会被读取。
    // 不在这里拒绝，客户端会按 RAW TCP 连接一个 WS/gRPC 端口，静默不通。
    if node.protocol == Protocol::Vless {
        let transport = match &node.transport {
            Transport::Tcp => None,
            Transport::Ws { path, host } => {
                let mut ws = json!({"type": "ws", "path": path});
                if let Some(host) = host {
                    ws["host"] = json!(host);
                }
                Some(ws)
            }
            Transport::Grpc { path, .. } => Some(json!({
                "type": "grpc",
                "serviceName": xray_grpc_name(path)?,
                "multiMode": false
            })),
            Transport::HttpUpgrade { path, host } => {
                let mut up = json!({"type": "httpupgrade", "path": path});
                if let Some(host) = host {
                    up["host"] = json!(host);
                }
                Some(up)
            }
            Transport::Xhttp {
                path,
                host,
                mode,
                h3,
                headers,
                non_default_placements,
                ..
            } => {
                if *h3 {
                    return Err("Anywhere 不支持 XHTTP/3（QUIC/HTTP3）".to_owned());
                }
                if *non_default_placements || !headers.is_empty() {
                    return Err(
                        "Anywhere AJSON 不支持 XHTTP 自定义 headers/placement/obfs".to_owned()
                    );
                }
                let mut xhttp = json!({"type": "xhttp", "path": path, "mode": mode});
                if let Some(host) = host {
                    xhttp["host"] = json!(host);
                }
                Some(xhttp)
            }
            Transport::Kcp { .. } => {
                return Err("Anywhere 的 AJSON 没有 mKCP 承载".to_owned());
            }
            Transport::Http { .. } => {
                return Err("Anywhere 的 AJSON 没有 v2ray-http 承载".to_owned());
            }
            Transport::Quic => {
                return Err("Anywhere 的 AJSON 没有 V2Ray QUIC 承载".to_owned());
            }
        };
        if let Some(transport) = transport {
            out.insert("transport".into(), transport);
        }
    } else if !matches!(node.transport, Transport::Tcp) {
        return Err("Anywhere 的 AJSON 只为 VLESS 读取 transport，其它协议只能 RAW TCP".to_owned());
    }

    // nowhere 固定 TLS 1.3，AJSON 里不接受 security 字段。
    if node.protocol == Protocol::Nw3 {
        return Ok(Value::Object(out));
    }
    match &node.security {
        Security::None => {
            // trojan/anytls 默认 tls；明文必须显式声明。
            if matches!(node.protocol, Protocol::Trojan | Protocol::AnyTls) {
                out.insert("security".into(), json!("none"));
            }
        }
        Security::Tls {
            server_name,
            ech_config,
        } => {
            let mut tls = json!({"type": "tls"});
            if let Some(name) = server_name {
                tls["sni"] = json!(name);
            }
            if let Some(ech) = ech_config
                && node.protocol != Protocol::Hysteria2
            {
                tls["ech"] = json!(ech);
            }
            out.insert("security".into(), tls);
        }
        Security::Reality {
            public_key,
            short_id,
            server_name,
        } => {
            out.insert(
                "security".into(),
                json!({
                    "type": "reality",
                    "sni": server_name,
                    "publicKey": public_key,
                    "shortId": short_id,
                    "fingerprint": "chrome"
                }),
            );
        }
    }
    Ok(Value::Object(out))
}

/// XHTTP 模式的线上写法；`Debug` 的小写化会得到 `packetup`，客户端不认。
pub(super) fn xhttp_mode(mode: dubhe_config::Mode) -> &'static str {
    use dubhe_config::Mode;
    match mode {
        Mode::Auto => "auto",
        Mode::StreamOne => "stream-one",
        Mode::StreamUp => "stream-up",
        Mode::PacketUp => "packet-up",
    }
}
