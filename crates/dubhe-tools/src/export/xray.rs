use super::*;

/// Xray 客户端配置：`outbounds` 里每个节点一个 vnext/server。
pub(super) fn export_xray(nodes: &[Node], report: &mut ExportReport) -> Value {
    // Xray 用**第一个出站**作为默认路由。此前的实现把 `freedom` 放在首位，
    // 于是导出配置名义上带着节点、实际全部直连——实测客户端启动成功、
    // 目标也访问成功，反而最难察觉流量没走服务器。
    let mut converted = Vec::new();
    for node in nodes {
        match xray_outbound(node) {
            Ok(value) => converted.push(value),
            Err(reason) => report.skip(Target::Xray.name(), &node.tag, &reason),
        }
    }
    let primary = converted
        .first()
        .and_then(|value| value.get("tag"))
        .cloned()
        .unwrap_or_else(|| json!("direct"));
    let direct = free_name(
        "direct",
        nodes
            .iter()
            .map(|node| node.tag.as_str())
            .chain(std::iter::once("socks-in")),
    );
    let mut outbounds = converted;
    outbounds.push(json!({"tag": direct, "protocol": "freedom"}));
    let mut route = json!({"domainStrategy": "AsIs"});
    if primary != json!("direct") {
        route["rules"] = json!([]);
    }
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {"udp": true}
        }],
        "outbounds": outbounds,
        "routing": route
    })
}

pub(super) fn xray_outbound(node: &Node) -> std::result::Result<Value, String> {
    // Xray 文档：REALITY 只能与 RAW、XHTTP、gRPC 组合。
    if matches!(node.security, Security::Reality { .. })
        && matches!(
            node.transport,
            Transport::Ws { .. } | Transport::HttpUpgrade { .. }
        )
    {
        return Err("Xray 的 REALITY 只支持 RAW/XHTTP/gRPC，不支持该承载".to_owned());
    }
    // Xray v26 拒绝「无 TLS/REALITY 且目标是公网地址」的 VLESS/Trojan 出站。
    // 导出到公网时提前跳过，避免生成加载不了的配置。
    if node.security == Security::None
        && matches!(node.protocol, Protocol::Vless | Protocol::Trojan)
        && !is_private_host(&node.host)
    {
        return Err(
            "Xray 禁止无 TLS/REALITY 的 VLESS/Trojan 出站指向公网地址；请改用 TLS/REALITY 或私有地址"
                .to_owned(),
        );
    }
    let mut out = Map::new();
    out.insert("tag".into(), json!(node.tag));
    let mut stream = Map::new();
    match node.transport {
        Transport::Tcp => {
            // Xray 把 Hysteria2 的承载协商放在 network 上，不是普通 TCP。
            let network = if node.protocol == Protocol::Hysteria2 {
                "hysteria"
            } else {
                "tcp"
            };
            stream.insert("network".into(), json!(network));
        }
        Transport::Ws { ref path, ref host } => {
            stream.insert("network".into(), json!("ws"));
            let mut ws = Map::new();
            ws.insert("path".into(), json!(path));
            if let Some(host) = host {
                // 客户端发送 host 的优先级：host > headers > address。
                ws.insert("host".into(), json!(host));
            }
            stream.insert("wsSettings".into(), Value::Object(ws));
        }
        Transport::Grpc { ref path, .. } => {
            stream.insert("network".into(), json!("grpc"));
            let mut grpc = Map::new();
            // 单流客户端对两条路径都可用；导出只写完整路径，不启用 multiMode。
            grpc.insert("serviceName".into(), json!(xray_grpc_name(path)?));
            stream.insert("grpcSettings".into(), Value::Object(grpc));
        }
        Transport::HttpUpgrade { ref path, ref host } => {
            stream.insert("network".into(), json!("httpupgrade"));
            let mut up = Map::new();
            up.insert("path".into(), json!(path));
            if let Some(host) = host {
                up.insert("host".into(), json!(host));
            }
            stream.insert("httpupgradeSettings".into(), Value::Object(up));
        }
        Transport::Xhttp {
            ref path,
            ref host,
            ref mode,
            ref extra,
            ..
        } => {
            stream.insert("network".into(), json!("xhttp"));
            let mut xhttp = Map::new();
            xhttp.insert("path".into(), json!(path));
            if let Some(host) = host {
                xhttp.insert("host".into(), json!(host));
            }
            xhttp.insert("mode".into(), json!(mode));
            if let Some(extra) = extra {
                xhttp.insert("extra".into(), extra.clone());
            }
            stream.insert("xhttpSettings".into(), Value::Object(xhttp));
        }
        Transport::Kcp { bare, ref reason } => {
            if !bare {
                return Err(reason.clone().unwrap_or_else(|| "mKCP 无法导出".to_owned()));
            }
            // 裸 KCP：Xray 侧只有 `network: "kcp"`，与 security=none 一致。
            stream.insert("network".into(), json!("kcp"));
        }
        Transport::Http { .. } => {
            // Xray v26 已移除 HTTP transport（文档仍列 `httpSettings`，实机拒绝）；
            // 官方建议改用 XHTTP stream-one。这里明确跳过，不生成加载不了的配置。
            return Err("Xray v26 已移除 HTTP transport，请改用 XHTTP stream-one".to_owned());
        }
        Transport::Quic => {
            return Err("Xray v26 已移除旧 QUIC 传输，请改用 XHTTP/3".to_owned());
        }
    }

    let xhttp_h3 = matches!(node.transport, Transport::Xhttp { h3: true, .. });
    match &node.security {
        Security::None => {
            if xhttp_h3 {
                return Err("XHTTP/3 需要 TLS 1.3，无法在明文安全层下导出".to_owned());
            }
            stream.insert("security".into(), json!("none"));
        }
        Security::Tls {
            server_name,
            ech_config,
        } => {
            stream.insert("security".into(), json!("tls"));
            let mut tls = Map::new();
            if let Some(name) = server_name {
                tls.insert("serverName".into(), json!(name));
            }
            if let Some(ech) = ech_config {
                tls.insert("echConfigList".into(), json!(ech));
            }
            if xhttp_h3 {
                tls.insert("alpn".into(), json!(["h3"]));
            }
            stream.insert("tlsSettings".into(), Value::Object(tls));
        }
        Security::Reality {
            public_key,
            short_id,
            server_name,
        } => {
            if xhttp_h3 {
                return Err("XHTTP/3 不能与 REALITY 组合".to_owned());
            }
            stream.insert("security".into(), json!("reality"));
            stream.insert(
                "realitySettings".into(),
                json!({
                    "serverName": server_name,
                    // 新版字段名是 password（旧名 publicKey 仍作为别名保留）。
                    "password": public_key,
                    "shortId": short_id,
                    "fingerprint": "chrome",
                }),
            );
        }
    }
    out.insert("streamSettings".into(), Value::Object(stream));

    // Xray v26 起 outbound settings 是扁平结构：不再有 vnext/servers 数组。
    match (&node.protocol, &node.credential) {
        (Protocol::Vless, Credential::Uuid { uuid, flow, .. }) => {
            out.insert("protocol".into(), json!("vless"));
            let mut settings = json!({
                "address": node.host,
                "port": node.port,
                "id": uuid,
                // 该字段不能留空；关闭时必须显式写 "none"。
                "encryption": "none",
            });
            if let Some(flow) = flow {
                settings["flow"] = json!(flow);
            }
            // 由服务端 decryption 推导出的客户端 encryption；
            // 未启用时保持上面的 "none"。
            if let Some(encryption) = &node.vless_encryption {
                settings["encryption"] = json!(encryption);
            }
            out.insert("settings".into(), settings);
        }
        (Protocol::Vmess, Credential::Uuid { uuid, .. }) => {
            out.insert("protocol".into(), json!("vmess"));
            out.insert(
                "settings".into(),
                json!({
                    "address": node.host,
                    "port": node.port,
                    "id": uuid,
                    "security": "auto",
                }),
            );
        }
        (Protocol::Trojan, Credential::Password { password }) => {
            out.insert("protocol".into(), json!("trojan"));
            out.insert(
                "settings".into(),
                json!({
                    "address": node.host,
                    "port": node.port,
                    "password": password,
                }),
            );
        }
        (Protocol::Shadowsocks, Credential::Shadowsocks { method, password }) => {
            out.insert("protocol".into(), json!("shadowsocks"));
            out.insert(
                "settings".into(),
                json!({
                    "address": node.host,
                    "port": node.port,
                    "method": method,
                    "password": password,
                }),
            );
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
            out.insert(
                "settings".into(),
                json!({
                    "version": 2,
                    "address": node.host,
                    "port": node.port,
                }),
            );
            // streamSettings 已提前写入；Xray 的 Hysteria2 认证/混淆都在其中。
            let stream = out
                .get_mut("streamSettings")
                .and_then(Value::as_object_mut)
                .expect("streamSettings 已写入");
            let mut hysteria = json!({"version": 2, "auth": password});
            if let Some(mbps) = up_mbps {
                hysteria["up_mbps"] = json!(mbps);
            }
            if let Some(mbps) = down_mbps {
                hysteria["down_mbps"] = json!(mbps);
            }
            stream.insert("hysteriaSettings".into(), hysteria);
            // Xray 用 FinalMask 的 UDP 层表达 obfs；不写就无法与带混淆的服务端握手。
            if let Some(obfs) = obfs {
                let mut settings = json!({"password": obfs.password});
                if obfs.kind == "gecko" {
                    settings["packetSize"] = json!(format!(
                        "{}-{}",
                        obfs.min_packet_size.unwrap_or(512),
                        obfs.max_packet_size.unwrap_or(1200)
                    ));
                }
                stream.insert(
                    "finalmask".into(),
                    json!({"udp": [{"type": "salamander", "settings": settings}]}),
                );
            }
        }
        _ => {
            return Err(format!("{:?} 不是 Xray 支持的出站协议", node.protocol));
        }
    }
    Ok(Value::Object(out))
}
