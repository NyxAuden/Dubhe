//! 把 Xray 配置一次性转换成 dubhe 配置。
//!
//! 只覆盖「入口/出站基本字段 + 静态路由」；高级语义（fallback、balancer、
//! 多级 routing action、downloadSettings 等）显式报错而不是静默丢弃。
//! 转换结果会再走一遍 `Config::from_json`，因此不可能输出无法启动的配置。

use anyhow::{Context, Result, anyhow, bail};
use serde_json::{Map, Value, json};

use crate::config::Config;

/// 转换过程中的提示；调用方负责打印或写文件。
#[derive(Debug, Default)]
pub struct Report {
    pub notes: Vec<String>,
}

impl Report {
    fn note(&mut self, message: impl Into<String>) {
        self.notes.push(message.into());
    }
}

/// 转换结果：`json` 是只含显式字段的输出，`config` 是校验后的强类型视图。
#[derive(Debug)]
pub struct Converted {
    pub config: Config,
    pub json: Value,
    pub report: Report,
}

/// 转换 Xray JSON。`ca_file` 用于所有带 TLS 的出站：本项目不接受系统根证书
/// 隐式信任，必须显式给出信任锚。
pub fn from_xray(input: &str, ca_file: Option<&str>) -> Result<Converted> {
    let root: Value = serde_json::from_str(input).context("Xray 配置不是合法 JSON")?;
    let object = root
        .as_object()
        .ok_or_else(|| anyhow!("Xray 配置根节点必须是对象"))?;
    let mut report = Report::default();

    let inbounds = convert_inbounds(object.get("inbounds"), &mut report)?;
    let outbounds = convert_outbounds(object.get("outbounds"), ca_file, &mut report)?;
    let route = convert_routing(object.get("routing"), &outbounds, &mut report)?;

    let mut output = Map::new();
    output.insert("version".into(), json!(2));
    output.insert("inbounds".into(), Value::Array(inbounds));
    output.insert("outbounds".into(), Value::Array(outbounds));
    output.insert("route".into(), route);

    let json = Value::Object(output);
    let text = serde_json::to_string(&json)?;
    let config =
        Config::from_json(&text).map_err(|error| anyhow!("转换结果未通过 dubhe 校验：{error}"))?;
    Ok(Converted {
        config,
        json,
        report,
    })
}

fn convert_inbounds(value: Option<&Value>, report: &mut Report) -> Result<Vec<Value>> {
    let Some(value) = value else {
        bail!("Xray 配置缺少 inbounds");
    };
    let items = value
        .as_array()
        .ok_or_else(|| anyhow!("inbounds 必须是数组"))?;
    let mut output = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        output.push(convert_inbound(item, index, report)?);
    }
    Ok(output)
}

/// 读取 `streamSettings.network` 并归一化别名：Xray 把 `raw` 当作 `tcp`。
fn stream_network(stream: Option<&Value>) -> &str {
    match stream
        .and_then(|value| value.get("network"))
        .and_then(Value::as_str)
        .unwrap_or("tcp")
    {
        "raw" => "tcp",
        other => other,
    }
}

/// dubhe 没有 TCP header 伪装；`http` 等非默认 header 无法等价转换。
fn ensure_no_tcp_header(stream: Option<&Value>, index: usize, side: &str) -> Result<()> {
    let header = stream
        .and_then(|value| value.get("tcpSettings"))
        .and_then(|value| value.get("header"))
        .and_then(|value| value.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("none");
    anyhow::ensure!(
        header == "none",
        "{side}[{index}] 使用 TCP header 伪装 type={header}，dubhe 不支持；\
         继续转换会把这些流量当作裸 TCP"
    );
    Ok(())
}

fn convert_inbound(item: &Value, index: usize, report: &mut Report) -> Result<Value> {
    let object = item
        .as_object()
        .ok_or_else(|| anyhow!("inbounds[{index}] 必须是对象"))?;
    let protocol =
        string(item, "protocol").ok_or_else(|| anyhow!("inbounds[{index}] 缺少 protocol"))?;
    let tag = string(item, "tag")
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{protocol}-{index}"));
    let port = number(item, "port").ok_or_else(|| anyhow!("inbounds[{index}] 缺少 port"))?;
    let listen = string(item, "listen").unwrap_or("0.0.0.0");
    let address = endpoint(listen, port)?;

    let stream = object.get("streamSettings");
    let network = stream_network(stream);
    ensure_no_tcp_header(stream, index, "inbounds")?;
    let security = stream
        .and_then(|s| s.get("security"))
        .and_then(Value::as_str)
        .unwrap_or("none");

    let settings = object.get("settings").cloned().unwrap_or_else(|| json!({}));
    let mut out = Map::new();
    out.insert("tag".into(), json!(tag));
    out.insert("listen".into(), json!(address));

    match protocol {
        "vless" => {
            out.insert("type".into(), json!("vless"));
            let users = vless_users(&settings, index)?;
            out.insert("users".into(), Value::Array(users));
            apply_decryption(&settings, &mut out, report)?;
            match (network, security) {
                ("tcp", "none") => {}
                ("tcp", "tls") => apply_certificate(stream, &mut out, index)?,
                ("tcp", "reality") => {
                    out.insert("security".into(), convert_reality_in(stream, index)?);
                }
                ("ws", "tls") => {
                    out.insert("transport".into(), convert_websocket(stream));
                    apply_certificate(stream, &mut out, index)?;
                }
                ("grpc", "tls") => {
                    out.insert("transport".into(), convert_grpc(stream, index)?);
                    apply_certificate(stream, &mut out, index)?;
                }
                ("xhttp", "tls") => {
                    out.insert("transport".into(), convert_xhttp(stream, index)?);
                    apply_certificate(stream, &mut out, index)?;
                }
                ("httpupgrade", "tls") => {
                    out.insert("transport".into(), convert_httpupgrade(stream, index)?);
                    apply_certificate(stream, &mut out, index)?;
                }
                ("kcp", "none") => {
                    out.insert("transport".into(), json!({"type": "kcp"}));
                    report.note(format!(
                        "inbounds[{index}] 的 mKCP 参数按本项目默认值生成，请核对 mtu/tti/header"
                    ));
                }
                (network, security) => bail!(
                    "inbounds[{index}] 的 VLESS 组合 network={network} security={security} 暂不支持转换"
                ),
            }
        }
        "vmess" => {
            out.insert("type".into(), json!("vmess"));
            let users = vmess_users(&settings, index)?;
            out.insert("users".into(), Value::Array(users));
            match (network, security) {
                ("tcp", "none") => {}
                ("tcp", "tls") => apply_certificate(stream, &mut out, index)?,
                ("ws", "tls") => {
                    out.insert("transport".into(), convert_websocket(stream));
                    apply_certificate(stream, &mut out, index)?;
                }
                ("tcp", "reality") => {
                    out.insert("security".into(), convert_reality_in(stream, index)?);
                }
                ("grpc", "tls") => {
                    out.insert("transport".into(), convert_grpc(stream, index)?);
                    apply_certificate(stream, &mut out, index)?;
                }
                ("xhttp", "tls") => {
                    out.insert("transport".into(), convert_xhttp(stream, index)?);
                    apply_certificate(stream, &mut out, index)?;
                }
                ("httpupgrade", "tls") => {
                    out.insert("transport".into(), convert_httpupgrade(stream, index)?);
                    apply_certificate(stream, &mut out, index)?;
                }
                (network, security) => bail!(
                    "inbounds[{index}] 的 VMess 组合 network={network} security={security} 暂不支持转换"
                ),
            }
        }
        "trojan" => {
            out.insert("type".into(), json!("trojan"));
            let users = trojan_users(&settings, index)?;
            out.insert("users".into(), Value::Array(users));
            match (network, security) {
                ("tcp", "tls") => apply_certificate(stream, &mut out, index)?,
                ("ws", "tls") => {
                    out.insert("transport".into(), convert_websocket(stream));
                    apply_certificate(stream, &mut out, index)?;
                }
                ("tcp", "reality") => {
                    out.insert("security".into(), convert_reality_in(stream, index)?);
                }
                ("grpc", "tls") => {
                    out.insert("transport".into(), convert_grpc(stream, index)?);
                    apply_certificate(stream, &mut out, index)?;
                }
                ("xhttp", "tls") => {
                    out.insert("transport".into(), convert_xhttp(stream, index)?);
                    apply_certificate(stream, &mut out, index)?;
                }
                ("httpupgrade", "tls") => {
                    out.insert("transport".into(), convert_httpupgrade(stream, index)?);
                    apply_certificate(stream, &mut out, index)?;
                }
                (network, security) => bail!(
                    "inbounds[{index}] 的 Trojan 组合 network={network} security={security} 暂不支持转换"
                ),
            }
        }
        "shadowsocks" => {
            out.insert("type".into(), json!("shadowsocks"));
            let method = string(&settings, "method")
                .ok_or_else(|| anyhow!("inbounds[{index}] 的 Shadowsocks 缺少 method"))?;
            let password = string(&settings, "password")
                .ok_or_else(|| anyhow!("inbounds[{index}] 的 Shadowsocks 缺少 password"))?;
            out.insert("method".into(), json!(method));
            out.insert("password".into(), json!(password));
            report.note(format!(
                "inbounds[{index}] Shadowsocks 只转换单密码；Xray 的 clients 多用户未映射"
            ));
        }
        "socks" => {
            out.insert("type".into(), json!("socks5"));
            let users = account_users(&settings)?;
            require_auth_or_loopback(&address, &users, index)?;
            out.insert("users".into(), Value::Array(users));
        }
        "http" => {
            out.insert("type".into(), json!("http"));
            let users = account_users(&settings)?;
            require_auth_or_loopback(&address, &users, index)?;
            out.insert("users".into(), Value::Array(users));
        }
        other => bail!("inbounds[{index}] 的协议 {other} 暂不支持转换"),
    }

    if object.get("fallbacks").is_some() || settings.get("fallbacks").is_some() {
        bail!("inbounds[{index}] 含 fallbacks，转换会改变回落语义，请手工配置");
    }

    Ok(Value::Object(out))
}

fn vless_users(settings: &Value, index: usize) -> Result<Vec<Value>> {
    let clients = settings
        .get("clients")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("inbounds[{index}] 的 VLESS 缺少 clients"))?;
    let mut users = Vec::with_capacity(clients.len());
    for (position, client) in clients.iter().enumerate() {
        let id = string(client, "id")
            .ok_or_else(|| anyhow!("inbounds[{index}].clients[{position}] 缺少 id"))?;
        let name = string(client, "email")
            .map(str::to_owned)
            .unwrap_or_else(|| format!("user{position}"));
        let flow = string(client, "flow").unwrap_or("");
        let mut user = Map::new();
        user.insert("name".into(), json!(name));
        user.insert("uuid".into(), json!(id));
        if flow == "xtls-rprx-vision" {
            user.insert("flow".into(), json!("xtls-rprx-vision"));
        } else if !flow.is_empty() {
            bail!("inbounds[{index}] 的 flow={flow} 暂不支持转换");
        }
        users.push(Value::Object(user));
    }
    Ok(users)
}

fn vmess_users(settings: &Value, index: usize) -> Result<Vec<Value>> {
    let clients = settings
        .get("clients")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("inbounds[{index}] 的 VMess 缺少 clients"))?;
    let mut users = Vec::with_capacity(clients.len());
    for (position, client) in clients.iter().enumerate() {
        let id = string(client, "id")
            .ok_or_else(|| anyhow!("inbounds[{index}].clients[{position}] 缺少 id"))?;
        let name = string(client, "email")
            .map(str::to_owned)
            .unwrap_or_else(|| format!("user{position}"));
        users.push(json!({"name": name, "uuid": id}));
    }
    Ok(users)
}

fn trojan_users(settings: &Value, index: usize) -> Result<Vec<Value>> {
    let clients = settings
        .get("clients")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("inbounds[{index}] 的 Trojan 缺少 clients"))?;
    let mut users = Vec::with_capacity(clients.len());
    for (position, client) in clients.iter().enumerate() {
        let password = string(client, "password")
            .ok_or_else(|| anyhow!("inbounds[{index}].clients[{position}] 缺少 password"))?;
        let name = string(client, "email")
            .map(str::to_owned)
            .unwrap_or_else(|| format!("user{position}"));
        users.push(json!({"name": name, "password": password}));
    }
    Ok(users)
}

fn account_users(settings: &Value) -> Result<Vec<Value>> {
    let Some(accounts) = settings.get("accounts").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut users = Vec::with_capacity(accounts.len());
    for account in accounts {
        let name = string(account, "user").unwrap_or("");
        let password = string(account, "pass").unwrap_or("");
        users.push(json!({"name": name, "password": password}));
    }
    Ok(users)
}

/// 无认证的 SOCKS/HTTP 入口默认只允许回环；非回环必须显式允许，
/// 转换层不替用户做这个安全决定。
fn require_auth_or_loopback(address: &str, users: &[Value], index: usize) -> Result<()> {
    if !users.is_empty() {
        return Ok(());
    }
    let host = address
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(address);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = host
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false);
    if loopback {
        return Ok(());
    }
    bail!(
        "inbounds[{index}] 是无认证的 SOCKS/HTTP 且监听非回环 {address}；\n         请在源配置添加 accounts，或转换后手工设置 allow_insecure 并自行承担风险"
    )
}

fn apply_decryption(
    settings: &Value,
    out: &mut Map<String, Value>,
    report: &mut Report,
) -> Result<()> {
    let Some(decryption) = string(settings, "decryption") else {
        return Ok(());
    };
    if decryption == "none" {
        return Ok(());
    }
    if decryption.starts_with("mlkem768x25519plus") {
        out.insert("decryption".into(), json!(decryption));
        report.note("VLESS Encryption 已原样保留，请核对与 fallbacks 的互斥".to_owned());
        return Ok(());
    }
    bail!("不支持的 VLESS decryption={decryption}");
}

fn apply_certificate(
    stream: Option<&Value>,
    out: &mut Map<String, Value>,
    index: usize,
) -> Result<()> {
    let (certificate, private_key) = certificate_paths(stream)
        .ok_or_else(|| anyhow!("inbounds[{index}] 使用 TLS 但缺少 certificateFile/keyFile"))?;
    out.insert(
        "security".into(),
        json!({
            "type": "tls",
            "certificate": certificate,
            "private_key": private_key,
        }),
    );
    Ok(())
}

fn certificate_paths(stream: Option<&Value>) -> Option<(String, String)> {
    let certificates = stream?
        .get("tlsSettings")?
        .get("certificates")?
        .as_array()?;
    let first = certificates.first()?;
    Some((
        string(first, "certificateFile")?.to_owned(),
        string(first, "keyFile")?.to_owned(),
    ))
}

fn convert_websocket(stream: Option<&Value>) -> Value {
    let settings = stream.and_then(|s| s.get("wsSettings"));
    let path = settings
        .and_then(|s| s.get("path"))
        .and_then(Value::as_str)
        .unwrap_or("/");
    let host = settings
        .and_then(|s| s.get("headers"))
        .and_then(|h| h.get("Host"))
        .and_then(Value::as_str);
    let mut out = Map::new();
    out.insert("type".into(), json!("ws"));
    out.insert("path".into(), json!(path));
    if let Some(host) = host {
        out.insert("host".into(), json!(host));
    }
    Value::Object(out)
}

/// Xray 的 `serviceName` → 完整 HTTP/2 路径。
///
/// 本仓库的 `grpc.path` 存完整路径（`/GunService/Tun`）。Xray 老式写法只给服务名，
/// 客户端请求 `/<service>/Tun`（multiMode 为 `/<service>/TunMulti`）；以 `/` 开头
/// 是新式完整路径，服务端用 `单路径|多路径` 给出 multi 路径。
fn grpc_paths(service: &str) -> Result<(String, String)> {
    if let Some(rest) = service.strip_prefix('/') {
        // 新式写法：Xray 在**最后一个 `/`** 处切出服务前缀，只对最后一段
        // 解析 `单流|多流`（transport/internet/grpc/config.go）。
        let (prefix, streams) = rest.rsplit_once('/').unwrap_or(("", rest));
        let (single, multi) = match streams.split_once('|') {
            Some((single, multi)) => (single, multi),
            // 只有一段时，Xray 的 getTunMultiStreamName 返回同一个流名。
            None => (streams, streams),
        };
        let mut paths = [String::new(), String::new()];
        for (slot, stream) in paths.iter_mut().zip([single, multi]) {
            anyhow::ensure!(
                !prefix.contains('%') && !stream.contains('%'),
                "gRPC 的 serviceName={service} 含 `%`；Xray 会重新转义，无法精确重建路径"
            );
            *slot = if prefix.is_empty() {
                format!("/{stream}")
            } else {
                format!("/{prefix}/{stream}")
            };
        }
        let [single, multi] = paths;
        return Ok((single, multi));
    }
    let escaped = |name: &str| !name.contains('%');
    anyhow::ensure!(
        escaped(service),
        "gRPC 的 serviceName={service} 含 `%`；Xray 会重新转义，无法精确重建路径"
    );
    Ok((format!("/{service}/Tun"), format!("/{service}/TunMulti")))
}

fn convert_grpc(stream: Option<&Value>, index: usize) -> Result<Value> {
    let settings = stream.and_then(|s| s.get("grpcSettings"));
    let service = settings
        .and_then(|s| s.get("serviceName"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("inbounds[{index}] 的 gRPC 缺少 serviceName"))?;
    let multi_mode = settings
        .and_then(|s| s.get("multiMode"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (path, multi_path) = grpc_paths(service)?;
    let mut out = Map::new();
    out.insert("type".into(), json!("grpc"));
    out.insert("path".into(), json!(path));
    if multi_mode {
        // Xray 允许 `serviceName` 没有 `单|多` 分隔，此时两种流注册在同一路径；
        // dubhe 的同一路径只能有一种帧格式，无法区分。
        anyhow::ensure!(
            path != multi_path,
            "inbounds[{index}] 的 gRPC 把单流与多流注册在同一路径 {path}；\
             dubhe 无法区分两种帧格式，请写成 `/service/单流|多流`"
        );
        out.insert("multi_path".into(), json!(multi_path));
    }
    Ok(Value::Object(out))
}

fn convert_xhttp(stream: Option<&Value>, index: usize) -> Result<Value> {
    let settings = stream
        .and_then(|s| s.get("xhttpSettings"))
        .ok_or_else(|| anyhow!("inbounds[{index}] 的 XHTTP 缺少 xhttpSettings"))?;
    let path = string(settings, "path").unwrap_or("/");
    let mut out = Map::new();
    out.insert("type".into(), json!("xhttp"));
    out.insert("path".into(), json!(path));
    if let Some(host) = string(settings, "host") {
        out.insert("host".into(), json!(host));
    }
    if let Some(mode) = string(settings, "mode") {
        out.insert("mode".into(), json!(mode));
    }
    let extra = settings.get("extra");
    if extra.is_some_and(|value| {
        value
            .as_object()
            .is_some_and(|object| object.contains_key("downloadSettings"))
    }) {
        bail!("inbounds[{index}] 的 XHTTP downloadSettings 未实现，转换会改变下行语义");
    }
    let headers = settings
        .get("headers")
        .and_then(Value::as_object)
        .map(|object| {
            object
                .iter()
                .filter_map(|(key, value)| value.as_str().map(|value| (key.clone(), json!(value))))
                .collect::<Map<String, Value>>()
        });
    if let Some(headers) = headers.filter(|headers| !headers.is_empty()) {
        out.insert("headers".into(), Value::Object(headers));
    }
    Ok(Value::Object(out))
}

fn convert_httpupgrade(stream: Option<&Value>, index: usize) -> Result<Value> {
    let settings = stream
        .and_then(|s| s.get("httpupgradeSettings"))
        .ok_or_else(|| anyhow!("inbounds[{index}] 的 HTTPUpgrade 缺少 httpupgradeSettings"))?;
    let path = string(settings, "path").unwrap_or("/");
    let mut out = Map::new();
    out.insert("type".into(), json!("httpupgrade"));
    out.insert("path".into(), json!(path));
    if let Some(host) = string(settings, "host") {
        out.insert("host".into(), json!(host));
    }
    Ok(Value::Object(out))
}

fn convert_reality_in(stream: Option<&Value>, index: usize) -> Result<Value> {
    let settings = stream
        .and_then(|s| s.get("realitySettings"))
        .ok_or_else(|| anyhow!("inbounds[{index}] 使用 REALITY 但缺少 realitySettings"))?;
    let dest = string(settings, "dest")
        .ok_or_else(|| anyhow!("inbounds[{index}] 的 REALITY 缺少 dest"))?;
    let (host, port) = split_endpoint(dest)?;
    let server_names = string_array(settings, "serverNames");
    let short_ids = string_array(settings, "shortIds");
    let private_key = string(settings, "privateKey")
        .ok_or_else(|| anyhow!("inbounds[{index}] 的 REALITY 缺少 privateKey"))?;
    Ok(json!({
        "type": "reality",
        "target": {"host": host, "port": port},
        "private_key": private_key,
        "server_names": server_names,
        "short_ids": short_ids,
    }))
}

mod outbound;
mod routing;
#[cfg(test)]
mod tests;

use outbound::convert_outbounds;
use routing::convert_routing;

fn string<'a>(object: &'a Value, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

fn number(object: &Value, key: &str) -> Option<u16> {
    object
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
}

fn string_array(object: &Value, key: &str) -> Vec<String> {
    object
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// `host` 与 `port` 拼成 `HOST:PORT`；IPv6 自动加方括号。
fn endpoint(host: &str, port: u16) -> Result<String> {
    let host = host.trim();
    let host = if host.is_empty() { "0.0.0.0" } else { host };
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

/// 拆 `host:port` 或 `[v6]:port`。
fn split_endpoint(value: &str) -> Result<(String, u16)> {
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("端点缺少端口: {value}"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port.parse().map_err(|_| anyhow!("端点端口无效: {value}"))?;
    if host.is_empty() {
        bail!("端点缺少主机: {value}");
    }
    Ok((host.to_owned(), port))
}
