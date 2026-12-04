use super::*;

pub(super) fn convert_outbounds(
    value: Option<&Value>,
    ca_file: Option<&str>,
    report: &mut Report,
) -> Result<Vec<Value>> {
    let Some(value) = value else {
        return Ok(vec![json!({"tag": "direct", "type": "direct"})]);
    };
    let items = value
        .as_array()
        .ok_or_else(|| anyhow!("outbounds 必须是数组"))?;
    let mut output = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        output.push(convert_outbound(item, index, ca_file, report)?);
    }
    Ok(output)
}

pub(super) fn convert_outbound(
    item: &Value,
    index: usize,
    ca_file: Option<&str>,
    report: &mut Report,
) -> Result<Value> {
    let object = item
        .as_object()
        .ok_or_else(|| anyhow!("outbounds[{index}] 必须是对象"))?;
    let protocol =
        string(item, "protocol").ok_or_else(|| anyhow!("outbounds[{index}] 缺少 protocol"))?;
    let tag = string(item, "tag")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{protocol}-{index}"));
    let settings = object.get("settings").cloned().unwrap_or_else(|| json!({}));
    let stream = object.get("streamSettings");
    if let Some(chain) = stream
        .and_then(|s| s.get("sockopt"))
        .and_then(|s| s.get("dialerProxy"))
        .and_then(Value::as_str)
    {
        // 丢掉 dialerProxy 会让这条出站直连，等于跳过用户配置的链式代理。
        bail!(
            "outbounds[{index}] 使用 sockopt.dialerProxy={chain} 链式代理；\
             转换无法等价表达，请改用 dubhe 的 via 字段手工配置"
        );
    }

    match protocol {
        "freedom" => Ok(json!({"tag": tag, "type": "direct"})),
        "blackhole" => Ok(json!({"tag": tag, "type": "reject"})),
        "vless" => {
            let (endpoint, user) = first_vnext(&settings, index)?;
            let mut out = Map::new();
            out.insert("tag".into(), json!(tag));
            out.insert("type".into(), json!("vless"));
            out.insert("endpoint".into(), json!(endpoint));
            out.insert(
                "uuid".into(),
                json!(string(user, "id").ok_or_else(|| anyhow!("outbounds[{index}] 缺少 id"))?),
            );
            if string(user, "flow") == Some("xtls-rprx-vision") {
                out.insert("flow".into(), json!("xtls-rprx-vision"));
            }
            apply_outbound_security(stream, &mut out, index, ca_file, report)?;
            apply_outbound_transport(stream, &mut out, index, ca_file, report)?;
            Ok(Value::Object(out))
        }
        "vmess" => {
            let (endpoint, user) = first_vnext(&settings, index)?;
            let mut out = Map::new();
            out.insert("tag".into(), json!(tag));
            out.insert("type".into(), json!("vmess"));
            out.insert("endpoint".into(), json!(endpoint));
            out.insert(
                "uuid".into(),
                json!(string(user, "id").ok_or_else(|| anyhow!("outbounds[{index}] 缺少 id"))?),
            );
            if let Some(security_val) = user.get("security") {
                if let Some(num) = security_val.as_u64() {
                    anyhow::ensure!(
                        matches!(num, 3 | 4),
                        "outbounds[{index}] VMess security 仅支持 3(aes-128-gcm) 或 4(chacha20-poly1305)"
                    );
                    out.insert("cipher".into(), json!(num));
                } else if let Some(text) = security_val.as_str() {
                    let cipher = match text.to_ascii_lowercase().as_str() {
                        "auto" | "aes-128-gcm" => 3u8,
                        "chacha20-poly1305" => 4u8,
                        other => bail!(
                            "outbounds[{index}] VMess security={other} 不受支持（仅允许 AEAD aes-128-gcm/chacha20-poly1305/auto）"
                        ),
                    };
                    out.insert("cipher".into(), json!(cipher));
                }
            }
            if let Some(encoding) = user
                .get("packetEncoding")
                .or_else(|| settings.get("packetEncoding"))
                .and_then(Value::as_str)
            {
                match encoding.to_ascii_lowercase().as_str() {
                    "packet" | "packetaddr" => {
                        out.insert("packet_encoding".into(), json!("packetaddr"));
                    }
                    "xudp" => {
                        out.insert("packet_encoding".into(), json!("xudp"));
                    }
                    "" | "none" => {}
                    other => bail!("outbounds[{index}] 不支持的 VMess packetEncoding={other}"),
                }
            }
            apply_outbound_security(stream, &mut out, index, ca_file, report)?;
            apply_outbound_transport(stream, &mut out, index, ca_file, report)?;
            Ok(Value::Object(out))
        }
        "trojan" => {
            let server = first_server(&settings, index)?;
            let mut out = Map::new();
            out.insert("tag".into(), json!(tag));
            out.insert("type".into(), json!("trojan"));
            out.insert("endpoint".into(), json!(server_endpoint(server, index)?));
            out.insert(
                "password".into(),
                json!(
                    string(server, "password")
                        .ok_or_else(|| anyhow!("outbounds[{index}] 缺少 password"))?
                ),
            );
            apply_outbound_security(stream, &mut out, index, ca_file, report)?;
            apply_outbound_transport(stream, &mut out, index, ca_file, report)?;
            Ok(Value::Object(out))
        }
        "shadowsocks" => {
            let server = first_server(&settings, index)?;
            let mut out = Map::new();
            out.insert("tag".into(), json!(tag));
            out.insert("type".into(), json!("shadowsocks"));
            out.insert("endpoint".into(), json!(server_endpoint(server, index)?));
            out.insert(
                "method".into(),
                json!(
                    string(server, "method")
                        .ok_or_else(|| anyhow!("outbounds[{index}] 缺少 method"))?
                ),
            );
            out.insert(
                "password".into(),
                json!(
                    string(server, "password")
                        .ok_or_else(|| anyhow!("outbounds[{index}] 缺少 password"))?
                ),
            );
            apply_plain_outbound_wrapping(stream, &mut out, index, protocol, ca_file, report)?;
            Ok(Value::Object(out))
        }
        "socks" => {
            let server = first_server(&settings, index)?;
            let mut out = Map::new();
            out.insert("tag".into(), json!(tag));
            out.insert("type".into(), json!("socks5"));
            out.insert("endpoint".into(), json!(server_endpoint(server, index)?));
            if let Some(users) = server.get("users").and_then(Value::as_array)
                && let Some(user) = users.first()
            {
                if let Some(name) = string(user, "user") {
                    out.insert("username".into(), json!(name));
                }
                if let Some(password) = string(user, "pass") {
                    out.insert("password".into(), json!(password));
                }
            }
            apply_plain_outbound_wrapping(stream, &mut out, index, protocol, ca_file, report)?;
            Ok(Value::Object(out))
        }
        "http" => {
            let server = first_server(&settings, index)?;
            let mut out = Map::new();
            out.insert("tag".into(), json!(tag));
            out.insert("type".into(), json!("http"));
            out.insert("endpoint".into(), json!(server_endpoint(server, index)?));
            if let Some(users) = server.get("users").and_then(Value::as_array)
                && let Some(user) = users.first()
            {
                if let Some(name) = string(user, "user") {
                    out.insert("username".into(), json!(name));
                }
                if let Some(password) = string(user, "pass") {
                    out.insert("password".into(), json!(password));
                }
            }
            apply_plain_outbound_wrapping(stream, &mut out, index, protocol, ca_file, report)?;
            Ok(Value::Object(out))
        }
        other => bail!("outbounds[{index}] 的协议 {other} 暂不支持转换"),
    }
}

/// socks/http/shadowsocks 出站在 dubhe 里支持 TLS，但不支持 REALITY 与自定义承载。
///
/// Xray 对这三类出站也套用 `streamSettings`；此前转换器直接跳过，带 TLS 的
/// 上游被静默降成明文，而退出码仍是 0。
pub(super) fn apply_plain_outbound_wrapping(
    stream: Option<&Value>,
    out: &mut Map<String, Value>,
    index: usize,
    protocol: &str,
    ca_file: Option<&str>,
    report: &mut Report,
) -> Result<()> {
    let network = stream_network(stream);
    anyhow::ensure!(
        network == "tcp",
        "outbounds[{index}] 的 {protocol} 出站使用 network={network} 承载，\
         dubhe 的该类出站只支持原始 TCP；请改用 vless/vmess/trojan 出站"
    );
    let security = stream
        .and_then(|s| s.get("security"))
        .and_then(Value::as_str)
        .unwrap_or("none");
    anyhow::ensure!(
        security != "reality",
        "outbounds[{index}] 的 {protocol} 出站使用 REALITY，\
         dubhe 的该类出站不支持 REALITY；请改用 vless/vmess/trojan 出站"
    );
    ensure_no_tcp_header(stream, index, "outbounds")?;
    if security == "tls" && protocol == "shadowsocks" {
        bail!(
            "outbounds[{index}] 的 shadowsocks 出站使用 TLS，dubhe 的 shadowsocks 出站不支持 TLS；\
             请改用 socks/http 出站或在上游终止 TLS"
        );
    }
    apply_outbound_security(stream, out, index, ca_file, report)
}

pub(super) fn apply_outbound_security(
    stream: Option<&Value>,
    out: &mut Map<String, Value>,
    index: usize,
    ca_file: Option<&str>,
    report: &mut Report,
) -> Result<()> {
    let security = stream
        .and_then(|s| s.get("security"))
        .and_then(Value::as_str)
        .unwrap_or("none");
    match security {
        "none" => Ok(()),
        "tls" => {
            let tls_settings = stream.and_then(|s| s.get("tlsSettings"));
            // Xray v26 用 pinnedPeerCertSha256 / verifyPeerCertByName 代替已移除的
            // allowInsecure。pinnedPeerCertSha256 现可无损转换为 dubhe 的
            // security.certificate_sha256；格式非法时仍 fail-closed。
            let mut pinned_sha256 = Vec::new();
            if let Some(raw_pins) = tls_settings.and_then(|s| s.get("pinnedPeerCertSha256")) {
                match raw_pins {
                    Value::Null => {}
                    Value::String(text) => {
                        for item in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            let digest =
                                crate::tls::parse_certificate_sha256(item).map_err(|err| {
                                    anyhow!(
                                        "outbounds[{index}] 的 TLS pinnedPeerCertSha256 无效: {err}"
                                    )
                                })?;
                            pinned_sha256.push(crate::tls::format_certificate_sha256(&digest));
                        }
                    }
                    Value::Array(items) => {
                        for item in items {
                            let text = item.as_str().ok_or_else(|| {
                                anyhow!(
                                    "outbounds[{index}] 的 TLS pinnedPeerCertSha256 数组项必须是字符串"
                                )
                            })?;
                            let digest =
                                crate::tls::parse_certificate_sha256(text).map_err(|err| {
                                    anyhow!(
                                        "outbounds[{index}] 的 TLS pinnedPeerCertSha256 无效: {err}"
                                    )
                                })?;
                            pinned_sha256.push(crate::tls::format_certificate_sha256(&digest));
                        }
                    }
                    _ => bail!("outbounds[{index}] 的 TLS pinnedPeerCertSha256 类型无效"),
                }
            }
            if let Some(value) = tls_settings
                .and_then(|s| s.get("verifyPeerCertByName"))
                .and_then(Value::as_str)
                .filter(|text| !text.trim().is_empty())
            {
                bail!(
                    "outbounds[{index}] 的 TLS 使用 verifyPeerCertByName={value} 限制证书名，\
                     dubhe 的 TLS 客户端不支持"
                );
            }
            if let Some(min_version) = tls_settings
                .and_then(|s| s.get("minVersion"))
                .and_then(Value::as_str)
                && min_version == "1.3"
            {
                bail!(
                    "outbounds[{index}] 的 TLS 要求 minVersion=1.3，\
                     dubhe 的 TLS 客户端允许 TLS 1.2；继续转换会放宽版本下限"
                );
            }
            let mut has_verify_cert = false;
            if let Some(certificates) = tls_settings
                .and_then(|s| s.get("certificates"))
                .and_then(Value::as_array)
            {
                for certificate in certificates {
                    // Xray 的默认 usage 是 encipherment（客户端证书）；
                    // 只有 verify 是信任锚。
                    let usage = certificate
                        .get("usage")
                        .and_then(Value::as_str)
                        .unwrap_or("encipherment");
                    anyhow::ensure!(
                        usage == "verify",
                        "outbounds[{index}] 的 TLS 使用 {usage} 证书（客户端证书/mTLS），\
                         dubhe 的 TLS 客户端不支持；继续转换会丢掉这项认证"
                    );
                    has_verify_cert = true;
                }
                if has_verify_cert {
                    report.note(format!(
                        "outbounds[{index}] 的 tlsSettings.certificates 是信任锚；请用 --ca-file 指定同一证书"
                    ));
                }
            }
            for field in ["alpn", "fingerprint"] {
                if tls_settings
                    .and_then(|s| s.get(field))
                    .is_some_and(|value| !value.is_null())
                {
                    report.note(format!(
                        "outbounds[{index}] 的 tlsSettings.{field} 未携带（本项目按承载固定 ALPN 与指纹）"
                    ));
                }
            }
            let server_name = tls_settings
                .and_then(|s| s.get("serverName"))
                .and_then(Value::as_str);
            let mut tls = Map::new();
            tls.insert("type".into(), json!("tls"));
            if pinned_sha256.is_empty() || has_verify_cert {
                let ca_file = ca_file.ok_or_else(|| {
                    anyhow!("outbounds[{index}] 使用 TLS；请用 --ca-file 指定信任锚 PEM")
                })?;
                tls.insert("ca_file".into(), json!(ca_file));
            }
            if !pinned_sha256.is_empty() {
                tls.insert("certificate_sha256".into(), json!(pinned_sha256));
                if !has_verify_cert {
                    report.note(format!(
                        "outbounds[{index}] 的 pinnedPeerCertSha256 已迁移为 security.certificate_sha256 证书指纹锁定"
                    ));
                }
            }
            if let Some(server_name) = server_name {
                tls.insert("server_name".into(), json!(server_name));
            }
            out.insert("security".into(), Value::Object(tls));
            Ok(())
        }
        "reality" => {
            let settings = stream
                .and_then(|s| s.get("realitySettings"))
                .ok_or_else(|| anyhow!("outbounds[{index}] 使用 REALITY 但缺少 realitySettings"))?;
            let inner = settings
                .get("settings")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let public_key = string(&inner, "publicKey")
                .ok_or_else(|| anyhow!("outbounds[{index}] 的 REALITY 缺少 publicKey"))?;
            let server_name = string(settings, "serverName")
                .ok_or_else(|| anyhow!("outbounds[{index}] 的 REALITY 缺少 serverName"))?;
            let short_id = string(settings, "shortId").unwrap_or("");
            out.insert(
                "security".into(),
                json!({
                    "type": "reality",
                    "public_key": public_key,
                    "server_name": server_name,
                    "short_id": short_id,
                }),
            );
            report.note(format!(
                "outbounds[{index}] REALITY 的 fingerprint 与 version 使用本项目默认值"
            ));
            Ok(())
        }
        other => bail!("outbounds[{index}] 的 security={other} 暂不支持转换"),
    }
}

pub(super) fn apply_outbound_transport(
    stream: Option<&Value>,
    out: &mut Map<String, Value>,
    index: usize,
    ca_file: Option<&str>,
    report: &mut Report,
) -> Result<()> {
    let network = stream_network(stream);
    if network == "tcp" {
        ensure_no_tcp_header(stream, index, "outbounds")?;
    }
    match network {
        "tcp" => Ok(()),
        "ws" => {
            let settings = stream.and_then(|s| s.get("wsSettings"));
            let path = settings
                .and_then(|s| s.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("/");
            let host = settings
                .and_then(|s| s.get("headers"))
                .and_then(|h| h.get("Host"))
                .and_then(Value::as_str);
            let mut transport = Map::new();
            transport.insert("type".into(), json!("ws"));
            transport.insert("path".into(), json!(path));
            if let Some(host) = host {
                transport.insert("host".into(), json!(host));
            }
            out.insert("transport".into(), Value::Object(transport));
            Ok(())
        }
        "grpc" => {
            let settings = stream.and_then(|s| s.get("grpcSettings"));
            let service = settings
                .and_then(|s| s.get("serviceName"))
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
                .ok_or_else(|| anyhow!("出站的 gRPC 缺少 serviceName"))?;
            let multi_mode = settings
                .and_then(|s| s.get("multiMode"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let (single, multi_path) = grpc_paths(service)?;
            // multiMode 时 Xray 客户端请求多流路径（`TunMulti` 或 `单|多` 的第二段）。
            let path = if multi_mode { multi_path } else { single };
            let mut transport = Map::new();
            transport.insert("type".into(), json!("grpc"));
            transport.insert("path".into(), json!(path));
            if multi_mode {
                transport.insert("multi".into(), json!(true));
            }
            out.insert("transport".into(), Value::Object(transport));
            Ok(())
        }
        "xhttp" => {
            let settings = stream.and_then(|s| s.get("xhttpSettings"));
            let path = settings
                .and_then(|s| s.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("/");
            let mut transport = Map::new();
            transport.insert("type".into(), json!("xhttp"));
            transport.insert("path".into(), json!(path));
            if let Some(host) = settings.and_then(|s| s.get("host")).and_then(Value::as_str) {
                transport.insert("host".into(), json!(host));
            }
            if let Some(mode) = settings.and_then(|s| s.get("mode")).and_then(Value::as_str) {
                transport.insert("mode".into(), json!(mode));
            }
            if let Some(download) = settings
                .and_then(|s| s.get("extra"))
                .and_then(|extra| extra.get("downloadSettings"))
            {
                if let Some(net) = download.get("network").and_then(Value::as_str) {
                    anyhow::ensure!(
                        net.eq_ignore_ascii_case("xhttp") || net.eq_ignore_ascii_case("splithttp"),
                        "outbounds[{index}] XHTTP downloadSettings 仅支持 xhttp 传输，不支持 network={net}"
                    );
                }
                let mut dl_map = Map::new();
                if let (Some(addr), Some(port)) = (
                    download.get("address").and_then(Value::as_str),
                    download.get("port").and_then(Value::as_u64),
                ) {
                    let endpoint = if addr.contains(':') && !addr.starts_with('[') {
                        format!("[{addr}]:{port}")
                    } else {
                        format!("{addr}:{port}")
                    };
                    dl_map.insert("endpoint".into(), json!(endpoint));
                }
                let dl_xhttp = download.get("xhttpSettings");
                if let Some(dl_path) = dl_xhttp.and_then(|s| s.get("path")).and_then(Value::as_str)
                {
                    dl_map.insert("path".into(), json!(dl_path));
                }
                if let Some(dl_host) = dl_xhttp.and_then(|s| s.get("host")).and_then(Value::as_str)
                {
                    dl_map.insert("host".into(), json!(dl_host));
                }
                if let Some(dl_headers) = dl_xhttp
                    .and_then(|s| s.get("headers"))
                    .and_then(Value::as_object)
                    && !dl_headers.is_empty()
                {
                    dl_map.insert("headers".into(), Value::Object(dl_headers.clone()));
                }
                if let Some(padding_val) = dl_xhttp.and_then(|s| s.get("xPaddingBytes")) {
                    let parsed_pad = if let Some(n) = padding_val.as_u64() {
                        Some((n, n))
                    } else if let Some(s) = padding_val.as_str() {
                        if let Some((a, b)) = s.split_once('-') {
                            a.trim()
                                .parse::<u64>()
                                .ok()
                                .zip(b.trim().parse::<u64>().ok())
                        } else {
                            s.trim().parse::<u64>().ok().map(|n| (n, n))
                        }
                    } else {
                        None
                    };
                    if let Some((from, to)) = parsed_pad {
                        dl_map.insert("x_padding".into(), json!({"from": from, "to": to}));
                    }
                }
                if let Some(alpn) = download
                    .get("tlsSettings")
                    .and_then(|t| t.get("alpn"))
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(Value::as_str)
                {
                    let version = match alpn {
                        "h3" => Some("3"),
                        "h2" => Some("2"),
                        "http/1.1" => Some("1.1"),
                        _ => None,
                    };
                    if let Some(version) = version {
                        dl_map.insert("http_version".into(), json!(version));
                    }
                }
                if download
                    .get("security")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s != "none")
                {
                    apply_outbound_security(Some(download), &mut dl_map, index, ca_file, report)?;
                }
                transport.insert("download_settings".into(), Value::Object(dl_map));
            }
            out.insert("transport".into(), Value::Object(transport));
            Ok(())
        }
        "httpupgrade" => {
            let settings = stream.and_then(|s| s.get("httpupgradeSettings"));
            let path = settings
                .and_then(|s| s.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("/");
            let mut transport = Map::new();
            transport.insert("type".into(), json!("httpupgrade"));
            transport.insert("path".into(), json!(path));
            if let Some(host) = settings.and_then(|s| s.get("host")).and_then(Value::as_str) {
                transport.insert("host".into(), json!(host));
            }
            out.insert("transport".into(), Value::Object(transport));
            Ok(())
        }
        "kcp" => {
            let mut transport = Map::new();
            transport.insert("type".into(), json!("kcp"));
            out.insert("transport".into(), Value::Object(transport));
            Ok(())
        }
        other => bail!("出站的 network={other} 暂不支持转换"),
    }
}

pub(super) fn first_vnext(settings: &Value, index: usize) -> Result<(String, &Value)> {
    let vnext = settings
        .get("vnext")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .ok_or_else(|| anyhow!("outbounds[{index}] 缺少 vnext"))?;
    let endpoint = server_endpoint(vnext, index)?;
    let user = vnext
        .get("users")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .ok_or_else(|| anyhow!("outbounds[{index}] 缺少 users"))?;
    Ok((endpoint, user))
}

pub(super) fn first_server(settings: &Value, index: usize) -> Result<&Value> {
    settings
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .ok_or_else(|| anyhow!("outbounds[{index}] 缺少 servers"))
}

pub(super) fn server_endpoint(server: &Value, index: usize) -> Result<String> {
    let address =
        string(server, "address").ok_or_else(|| anyhow!("outbounds[{index}] 缺少 address"))?;
    let port = number(server, "port").ok_or_else(|| anyhow!("outbounds[{index}] 缺少 port"))?;
    endpoint(address, port)
}
