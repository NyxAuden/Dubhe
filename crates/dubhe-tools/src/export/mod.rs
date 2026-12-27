//! 从 dubhe 配置导出客户端配置。
//!
//! 方向与 `convert` 相反：服务端跑 dubhe，客户端用 Xray / sing-box / Mihomo /
//! Anywhere。只导出「客户端能直接导入」的字段；协议能力有差异时跳过并在报告里
//! 说明，不生成半可用的配置。

use std::net::SocketAddr;

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

use dubhe_config::{Config, Inbound, VlessFlow};

/// 一个可导出的客户端节点。
#[derive(Debug, Clone)]
pub struct Node {
    /// 展示名，取自入口 tag。
    pub tag: String,
    /// 客户端连接的服务器地址（来自 `--host`，因为配置里通常是 0.0.0.0）。
    pub host: String,
    pub port: u16,
    /// 协议族；决定各目标格式能导出哪些字段。
    pub protocol: Protocol,
    pub security: Security,
    pub transport: Transport,
    pub credential: Credential,
    /// VLESS Encryption 的客户端 `encryption` 串；由服务端 `decryption` 推导。
    pub vless_encryption: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    AnyTls,
    Snell,
    Nw3,
    Naive,
    TrustTunnel,
    Sudoku,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Security {
    None,
    Tls {
        server_name: Option<String>,
        ech_config: Option<String>,
    },
    Reality {
        public_key: String,
        short_id: String,
        server_name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Ws {
        path: String,
        host: Option<String>,
    },
    Grpc {
        path: String,
        multi: bool,
    },
    HttpUpgrade {
        path: String,
        host: Option<String>,
    },
    Xhttp {
        path: String,
        host: Option<String>,
        mode: String,
        h3: bool,
        headers: std::collections::BTreeMap<String, String>,
        extra: Option<Value>,
        non_default_placements: bool,
    },
    /// mKCP 自带加密层，没有 TLS/REALITY。
    /// 只有裸 KCP（`security: none` + 无 seed + 无 header）与 Xray 互通；
    /// 其余模式改变线格式，导出必须明确拒绝而不是生成连不上的配置。
    Kcp {
        /// 该入口的 mKCP 是否为 Xray 可互通的裸模式。
        bare: bool,
        /// 不为裸模式时的原因，写进导出报告。
        reason: Option<String>,
    },
    /// V2Ray HTTP 传输（h1/h2）。
    Http {
        path: String,
        host: Option<String>,
    },
    /// V2Ray QUIC 传输（sing-box 形状）。
    Quic,
}

#[derive(Debug, Clone)]
pub enum Credential {
    Uuid {
        uuid: String,
        flow: Option<String>,
        packet_encoding: Option<String>,
    },
    Password {
        password: String,
    },
    /// Naive 的代理认证是 `用户名:密码`，空用户名会被服务端 407 拒绝。
    Naive {
        username: String,
        password: String,
    },
    /// TrustTunnel 的代理认证是 `用户名:密码`，支持可选 HTTP/3（`h3`）。
    TrustTunnel {
        username: String,
        password: String,
        h3: bool,
    },
    Sudoku {
        key: String,
        aead_method: String,
        padding_min: u8,
        padding_max: u8,
        table_type: String,
        custom_table: Option<String>,
        custom_tables: Vec<String>,
        enable_pure_downlink: bool,
        httpmask: Option<dubhe_config::SudokuHttpMask>,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion_control: Option<String>,
        /// 服务端非空时客户端必须发送其中至少一个值，否则 TLS 握手失败。
        alpn: Vec<String>,
    },
    Hysteria2 {
        password: String,
        obfs: Option<ObfsOptions>,
        /// Brutal 拥塞控制的声明带宽（Mbps）；只影响性能，不影响连通性。
        up_mbps: Option<u64>,
        down_mbps: Option<u64>,
    },
    Snell {
        psk: String,
        version: u8,
        userkey: Option<String>,
        /// v6 记录模式：default / unshaped / unsafe-raw。
        mode: Option<String>,
        /// v4/v5 的 http/tls 混淆。
        obfs_mode: Option<String>,
    },
    Nw3 {
        key: String,
        morph: bool,
        grade: Option<dubhe_config::Nw3MorphGrade>,
        cipher: Option<dubhe_config::Nw3MorphCipher>,
    },
}

/// Hysteria2 的混淆参数；只在客户端支持时导出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObfsOptions {
    pub kind: String,
    pub password: String,
    pub min_packet_size: Option<u64>,
    pub max_packet_size: Option<u64>,
}

/// 导出报告：目标格式不支持的节点与原因。
#[derive(Debug, Default)]
pub struct ExportReport {
    pub notes: Vec<String>,
}

impl ExportReport {
    /// 某个目标被跳过的节点数；`skip` 的记录都带 `[target]` 前缀。
    fn skipped(&self, target: Target) -> usize {
        let prefix = format!("[{}] 跳过 ", target.name());
        self.notes
            .iter()
            .filter(|note| note.starts_with(&prefix))
            .count()
    }

    fn skip(&mut self, target: &str, tag: &str, reason: &str) {
        self.notes.push(format!("[{target}] 跳过 {tag}：{reason}"));
    }
}

/// 支持的目标格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Xray,
    SingBox,
    Mihomo,
    Anywhere,
}

impl Target {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "xray" => Ok(Self::Xray),
            "sing-box" => Ok(Self::SingBox),
            "mihomo" => Ok(Self::Mihomo),
            "anywhere" => Ok(Self::Anywhere),
            other => {
                bail!("暂不支持的导出目标 {other}（支持 xray / sing-box / mihomo / anywhere）")
            }
        }
    }

    /// 输出文件名（不含扩展名）。
    pub fn file_name(self) -> &'static str {
        match self {
            Self::Xray => "xray-client",
            Self::SingBox => "sing-box-client",
            Self::Mihomo => "mihomo-client",
            Self::Anywhere => "anywhere-ajson",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Xray => "xray",
            Self::SingBox => "sing-box",
            Self::Mihomo => "mihomo",
            Self::Anywhere => "anywhere",
        }
    }
}

/// 从服务端配置里提取可导出的节点。
///
/// `host` 是客户端实际连接的地址；配置里的 `listen` 通常是 `0.0.0.0`，不能直接用。
pub fn nodes(config: &Config, host: &str, report: &mut ExportReport) -> Vec<Node> {
    let mut nodes = Vec::new();
    for inbound in &config.inbounds {
        // 每个入口只导出第一个用户；多用户必须显式提示，否则会静默少人。
        let count = user_count(inbound);
        if count > 1 {
            report.notes.push(format!(
                "[all] {} 有 {count} 个用户，只导出第一个；其余请手工复制成多条",
                inbound.tag()
            ));
        }
        // SS2022 EIH 的客户端密码是 `身份密钥:用户密钥`；导出取第一个用户。
        if let Some(users) = shadowsocks_users(inbound)
            && !users.is_empty()
        {
            report.notes.push(format!(
                "[all] {} 是多用户 Shadowsocks，导出的是身份密钥 + 用户 {} 的密钥；\
                 其余用户请手工复制成多条",
                inbound.tag(),
                users[0].name
            ));
        }
        match node_from(inbound, host) {
            Ok(Some(node)) => nodes.push(node),
            // 走到这里只剩「没有用户」一种情况（其余入口都会返回错误）。
            Ok(None) => report.skip("all", inbound.tag(), "没有用户，无法生成客户端凭据"),
            Err(error) => report.skip("all", inbound.tag(), &format!("{error}")),
        }
    }
    nodes
}

/// Shadowsocks 多用户列表；其它入站返回 `None`。
fn shadowsocks_users(inbound: &Inbound) -> Option<&[dubhe_config::User]> {
    match &inbound.spec {
        dubhe_config::InboundSpec::Shadowsocks(ss) => ss.users.as_deref(),
        _ => None,
    }
}

/// mKCP 的线格式是否与 Xray 默认/裸模式一致。
///
/// 导出只能表达 `network: "kcp"`；`security`、`seed`、`header` 都会改变
/// 两端如何解释同一个数据包，丢掉它们生成的配置能加载但业务不通。
fn kcp_transport(kcp: &dubhe_config::Kcp) -> Transport {
    let mut reasons = Vec::new();
    if kcp.security != dubhe_config::KcpSecurity::None {
        reasons.push("security 不是 none");
    }
    if kcp.seed.is_some() {
        reasons.push("使用了 seed");
    }
    if !matches!(kcp.header, dubhe_config::KcpHeader::None) {
        reasons.push("使用了混淆 header");
    }
    if reasons.is_empty() {
        Transport::Kcp {
            bare: true,
            reason: None,
        }
    } else {
        Transport::Kcp {
            bare: false,
            reason: Some(format!(
                "mKCP {}，Xray 侧无法等价表达；请改用裸 KCP（security: none、无 seed、无 header）",
                reasons.join("、")
            )),
        }
    }
}

/// 入站的用户数量；单密钥协议返回 0。
fn user_count(inbound: &Inbound) -> usize {
    match &inbound.spec {
        dubhe_config::InboundSpec::Vless(v) => v.users.len(),
        dubhe_config::InboundSpec::Vmess(v) => v.users.len(),
        dubhe_config::InboundSpec::Trojan(v) => v.users.len(),
        dubhe_config::InboundSpec::Hysteria2(v) => v.users.len(),
        dubhe_config::InboundSpec::AnyTls(v) => v.users.len(),
        dubhe_config::InboundSpec::Tuic(v) => v.users.len(),
        dubhe_config::InboundSpec::TrustTunnel(v) => v.users.len(),
        dubhe_config::InboundSpec::Sudoku(v) => v.users.len(),
        _ => 0,
    }
}

fn port_of(address: &SocketAddr) -> u16 {
    address.port()
}

/// 由服务端 `decryption` 推导客户端 `encryption`。
///
/// 两侧是同一密钥对的两半：X25519 私钥 → 公钥是标量乘，ML-KEM-768 种子 →
/// 封装公钥是确定性展开。因此导出不需要用户再跑一次 `xray vlessenc`。
/// 2026-11-22 用 `xray v25519 -i` / `xray mlkem768 -i` 的官方输出逐字节核对过。
fn vless_encryption_of(decryption: &Option<String>) -> Result<Option<String>> {
    let Some(value) = decryption.as_deref() else {
        return Ok(None);
    };
    crate::export::vless_enc::client_from_decryption(value)
}

fn export_transport(transport: Option<&dubhe_config::InboundTransport>) -> Transport {
    match transport {
        None => Transport::Tcp,
        Some(dubhe_config::InboundTransport::Ws(ws)) => Transport::Ws {
            path: ws.path.clone(),
            host: ws.host.clone(),
        },
        Some(dubhe_config::InboundTransport::Grpc(grpc)) => Transport::Grpc {
            path: grpc.path.clone(),
            multi: grpc.multi_path.is_some(),
        },
        Some(dubhe_config::InboundTransport::Xhttp(xhttp)) => export_xhttp_transport(xhttp),
        Some(dubhe_config::InboundTransport::HttpUpgrade(upgrade)) => Transport::HttpUpgrade {
            path: upgrade.path.clone(),
            host: upgrade.host.clone(),
        },
        Some(dubhe_config::InboundTransport::Kcp(kcp)) => kcp_transport(kcp),
        Some(dubhe_config::InboundTransport::Http(http)) => Transport::Http {
            path: http.path.clone(),
            host: http.host.first().cloned(),
        },
        Some(dubhe_config::InboundTransport::Quic(_)) => Transport::Quic,
    }
}

fn export_xhttp_transport(xhttp: &dubhe_config::Xhttp) -> Transport {
    let mut extra = Map::new();
    let mut non_default_placements = false;
    if !xhttp.headers.is_empty() {
        extra.insert("headers".into(), json!(xhttp.headers));
    }
    if xhttp.no_sse_header {
        extra.insert("noSSEHeader".into(), json!(true));
    }
    if let Some(padding) = xhttp.x_padding {
        extra.insert(
            "xPaddingBytes".into(),
            json!(format!("{}-{}", padding.from, padding.to)),
        );
    }
    if xhttp.x_padding_obfs_mode {
        non_default_placements = true;
        extra.insert("xPaddingObfsMode".into(), json!(true));
    }
    if xhttp.x_padding_key != "x_padding" {
        non_default_placements = true;
        extra.insert("xPaddingKey".into(), json!(xhttp.x_padding_key));
    }
    if xhttp.x_padding_header != "X-Padding" {
        non_default_placements = true;
        extra.insert("xPaddingHeader".into(), json!(xhttp.x_padding_header));
    }
    if xhttp.x_padding_placement != "queryInHeader" {
        non_default_placements = true;
        extra.insert("xPaddingPlacement".into(), json!(xhttp.x_padding_placement));
    }
    if let Some(secs) = xhttp.sc_stream_up_server_secs {
        extra.insert(
            "scStreamUpServerSecs".into(),
            json!(format!("{}-{}", secs.from, secs.to)),
        );
    }
    if xhttp.session_id_placement != "path" {
        non_default_placements = true;
        extra.insert(
            "sessionIDPlacement".into(),
            json!(xhttp.session_id_placement),
        );
    }
    if let Some(key) = &xhttp.session_id_key {
        non_default_placements = true;
        extra.insert("sessionIDKey".into(), json!(key));
    }
    if xhttp.seq_placement != "path" {
        non_default_placements = true;
        extra.insert("seqPlacement".into(), json!(xhttp.seq_placement));
    }
    if let Some(key) = &xhttp.seq_key {
        non_default_placements = true;
        extra.insert("seqKey".into(), json!(key));
    }
    if xhttp.uplink_data_placement != "body" {
        non_default_placements = true;
        extra.insert(
            "uplinkDataPlacement".into(),
            json!(xhttp.uplink_data_placement),
        );
    }
    if let Some(key) = &xhttp.uplink_data_key {
        non_default_placements = true;
        extra.insert("uplinkDataKey".into(), json!(key));
    }
    Transport::Xhttp {
        path: xhttp.path.clone(),
        host: xhttp.host.clone(),
        mode: xhttp_mode(xhttp.mode).to_owned(),
        h3: xhttp.h3,
        headers: xhttp.headers.clone(),
        extra: (!extra.is_empty()).then_some(Value::Object(extra)),
        non_default_placements,
    }
}

fn tls_ech_config(tls: Option<&dubhe_config::TlsServer>) -> Result<Option<String>> {
    let Some(ech) = tls.and_then(|t| t.ech.as_ref()) else {
        return Ok(None);
    };
    Ok(Some(dubhe_tls::ech::normalize_ech_config_base64(
        &ech.config,
    )?))
}

fn export_security(security: Option<&dubhe_config::InboundSecurity>) -> Result<Security> {
    Ok(match security {
        Some(dubhe_config::InboundSecurity::Reality(reality)) => reality_security(reality)?,
        Some(dubhe_config::InboundSecurity::Tls(tls)) => Security::Tls {
            server_name: None,
            ech_config: tls_ech_config(Some(tls))?,
        },
        None => Security::None,
    })
}

fn node_from(inbound: &Inbound, host: &str) -> Result<Option<Node>> {
    let tag = inbound.tag().to_owned();
    let port = port_of(&inbound.listen());
    let base = |protocol, security, transport, credential, vless_encryption: Option<String>| Node {
        tag: tag.clone(),
        host: host.to_owned(),
        port,
        protocol,
        security,
        transport,
        credential,
        vless_encryption,
    };

    let node = match &inbound.spec {
        dubhe_config::InboundSpec::Vless(vless) => {
            let vless_encryption = vless_encryption_of(&vless.decryption)?;
            let Some(user) = vless.users.first() else {
                return Ok(None);
            };
            let transport = export_transport(inbound.transport.as_ref());
            let security = if matches!(
                inbound.transport,
                Some(dubhe_config::InboundTransport::Kcp(_))
            ) {
                Security::None
            } else {
                export_security(inbound.security.as_ref())?
            };
            let user_flow = if inbound.transport.is_none() {
                flow(&user.flow)
            } else {
                None
            };
            base(
                Protocol::Vless,
                security,
                transport,
                Credential::Uuid {
                    uuid: user.uuid.clone(),
                    flow: user_flow,
                    packet_encoding: None,
                },
                vless_encryption,
            )
        }
        dubhe_config::InboundSpec::Vmess(vmess) => {
            let Some(user) = vmess.users.first() else {
                return Ok(None);
            };
            let transport = export_transport(inbound.transport.as_ref());
            let security = if matches!(
                inbound.transport,
                Some(dubhe_config::InboundTransport::Kcp(_))
            ) {
                Security::None
            } else {
                export_security(inbound.security.as_ref())?
            };
            let packet_encoding = if vmess.packetaddr && !vmess.xudp {
                Some("packetaddr".to_owned())
            } else if vmess.xudp {
                Some("xudp".to_owned())
            } else {
                None
            };
            base(
                Protocol::Vmess,
                security,
                transport,
                Credential::Uuid {
                    uuid: user.uuid.clone(),
                    flow: None,
                    packet_encoding,
                },
                None,
            )
        }
        dubhe_config::InboundSpec::Trojan(trojan) => {
            let Some(user) = trojan.users.first() else {
                return Ok(None);
            };
            let transport = export_transport(inbound.transport.as_ref());
            let security = if matches!(
                inbound.transport,
                Some(dubhe_config::InboundTransport::Kcp(_))
            ) {
                Security::None
            } else {
                export_security(inbound.security.as_ref())?
            };
            base(
                Protocol::Trojan,
                security,
                transport,
                Credential::Password {
                    password: user.password.clone(),
                },
                None,
            )
        }
        dubhe_config::InboundSpec::Shadowsocks(ss) => {
            // SS2022 EIH：客户端密码是 `身份密钥:用户密钥`。只写身份密钥会
            // 让客户端通过身份校验、却解不开任何用户（实测业务 EOF）。
            let credential = match ss.users.as_deref().and_then(<[dubhe_config::User]>::first) {
                Some(user) => format!("{}:{}", ss.password.0, user.password),
                None => ss.password.0.clone(),
            };
            base(
                Protocol::Shadowsocks,
                Security::None,
                Transport::Tcp,
                Credential::Shadowsocks {
                    method: method_name(ss.method),
                    password: credential,
                },
                None,
            )
        }
        dubhe_config::InboundSpec::Hysteria2(hy2) => {
            let Some(user) = hy2.users.first() else {
                return Ok(None);
            };
            base(
                Protocol::Hysteria2,
                Security::Tls {
                    server_name: None,
                    ech_config: tls_ech_config(inbound.tls_server())?,
                },
                Transport::Tcp,
                Credential::Hysteria2 {
                    password: user.password.clone(),
                    up_mbps: hy2.up_mbps,
                    down_mbps: hy2.down_mbps,
                    obfs: hy2.obfs.as_ref().map(|obfs| ObfsOptions {
                        kind: match obfs.kind {
                            dubhe_config::Hysteria2ObfsType::Salamander => "salamander",
                            dubhe_config::Hysteria2ObfsType::Gecko => "gecko",
                        }
                        .to_owned(),
                        password: obfs.password.0.clone(),
                        min_packet_size: obfs.min_packet_size,
                        max_packet_size: obfs.max_packet_size,
                    }),
                },
                None,
            )
        }
        dubhe_config::InboundSpec::Tuic(tuic) => {
            let Some(user) = tuic.users.first() else {
                return Ok(None);
            };
            base(
                Protocol::Tuic,
                Security::Tls {
                    server_name: None,
                    ech_config: tls_ech_config(inbound.tls_server())?,
                },
                Transport::Tcp,
                Credential::Tuic {
                    uuid: user.uuid.clone(),
                    password: user.password.0.clone(),
                    congestion_control: tuic.congestion_control.clone(),
                    alpn: tuic.alpn.clone(),
                },
                None,
            )
        }
        dubhe_config::InboundSpec::AnyTls(anytls) => {
            let Some(user) = anytls.users.first() else {
                return Ok(None);
            };
            base(
                Protocol::AnyTls,
                Security::Tls {
                    server_name: None,
                    ech_config: tls_ech_config(inbound.tls_server())?,
                },
                Transport::Tcp,
                Credential::Password {
                    password: user.password.clone(),
                },
                None,
            )
        }
        dubhe_config::InboundSpec::Snell(snell) => base(
            Protocol::Snell,
            Security::None,
            Transport::Tcp,
            Credential::Snell {
                psk: snell.psk.0.clone(),
                version: snell.version,
                // v6 的 userkey 是客户端身份，必须带出，否则服务端分不清用户。
                userkey: snell.users.first().map(|user| user.userkey.0.clone()),
                mode: snell.mode.clone(),
                obfs_mode: snell.obfs_mode.clone(),
            },
            None,
        ),
        dubhe_config::InboundSpec::Naive(naive) => {
            let Some(user) = naive.users.first() else {
                return Ok(None);
            };
            let _ = (naive.h3, naive.h1_padding);
            base(
                Protocol::Naive,
                Security::Tls {
                    server_name: None,
                    ech_config: tls_ech_config(inbound.tls_server())?,
                },
                Transport::Tcp,
                Credential::Naive {
                    username: user.name.clone(),
                    password: user.password.clone(),
                },
                None,
            )
        }
        dubhe_config::InboundSpec::TrustTunnel(tt) => {
            let Some(user) = tt.users.first() else {
                return Ok(None);
            };
            base(
                Protocol::TrustTunnel,
                Security::Tls {
                    server_name: None,
                    ech_config: tls_ech_config(inbound.tls_server())?,
                },
                Transport::Tcp,
                Credential::TrustTunnel {
                    username: user.name.clone(),
                    password: user.password.clone(),
                    h3: tt.h3,
                },
                None,
            )
        }
        dubhe_config::InboundSpec::Sudoku(sudoku) => base(
            Protocol::Sudoku,
            export_security(inbound.security.as_ref())?,
            Transport::Tcp,
            Credential::Sudoku {
                key: sudoku.key.0.clone(),
                aead_method: sudoku.aead_method.clone(),
                padding_min: sudoku.padding_min,
                padding_max: sudoku.padding_max,
                table_type: sudoku.table_type.clone(),
                custom_table: sudoku.custom_table.clone(),
                custom_tables: sudoku.custom_tables.clone(),
                enable_pure_downlink: sudoku.enable_pure_downlink,
                httpmask: sudoku.httpmask.clone(),
            },
            None,
        ),
        dubhe_config::InboundSpec::Nw3(nw3) => base(
            Protocol::Nw3,
            if inbound.has_tls() {
                Security::Tls {
                    server_name: None,
                    ech_config: None,
                }
            } else {
                // Nowhere 的 tls=1 是 Portal 自签名；客户端不做 CA 校验。
                Security::Reality {
                    public_key: String::new(),
                    short_id: String::new(),
                    server_name: String::new(),
                }
            },
            Transport::Tcp,
            Credential::Nw3 {
                key: nw3.key.clone(),
                morph: nw3.morph,
                grade: nw3.grade,
                cipher: nw3.cipher,
            },
            None,
        ),
        // 本地代理入口：用户连的是本机端口，导出成远端节点没有意义。
        dubhe_config::InboundSpec::Socks5(_)
        | dubhe_config::InboundSpec::Http(_)
        | dubhe_config::InboundSpec::Mixed(_) => {
            anyhow::bail!("本地代理入口（socks/http/mixed），不是远端节点");
        }
        dubhe_config::InboundSpec::DokodemoDoor(_) => {
            anyhow::bail!("dokodemo-door 是透明代理入口，没有对应的客户端协议");
        }
        // 客户端必须持有自己的私钥，服务端配置里只有客户端的公钥。
        dubhe_config::InboundSpec::Wireguard(_) => {
            anyhow::bail!("WireGuard 客户端需要客户端私钥，服务端配置中不存在，无法生成");
        }
        // 客户端侧 ShadowTLS 要与内层协议组成两条出站，且 Mihomo 无此类型。
        dubhe_config::InboundSpec::ShadowTls(_) => {
            anyhow::bail!("ShadowTLS 需与内层协议组合成两条出站，暂不自动生成");
        }
    };
    Ok(Some(node))
}

fn flow(value: &VlessFlow) -> Option<String> {
    match value {
        VlessFlow::None => None,
        VlessFlow::Vision => Some("xtls-rprx-vision".to_owned()),
    }
}

fn reality_security(reality: &dubhe_config::Reality) -> Result<Security> {
    let prepared = reality.prepare()?;
    let public_key = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        prepared.public_key,
    );
    Ok(Security::Reality {
        public_key,
        short_id: reality
            .short_ids
            .first()
            .map(|value| value.0.clone())
            .unwrap_or_default(),
        server_name: reality.server_names.first().cloned().unwrap_or_default(),
    })
}

fn method_name(method: dubhe_config::ShadowsocksMethod) -> String {
    use dubhe_config::ShadowsocksMethod as M;
    match method {
        M::Aes128Gcm => "aes-128-gcm",
        M::Aes256Gcm => "aes-256-gcm",
        M::Chacha20Poly1305 => "chacha20-ietf-poly1305",
        M::Aead2022Aes128Gcm => "2022-blake3-aes-128-gcm",
        M::Aead2022Aes256Gcm => "2022-blake3-aes-256-gcm",
        M::Aead2022Chacha20Poly1305 => "2022-blake3-chacha20-poly1305",
    }
    .to_owned()
}

/// 生成目标格式的配置。
pub fn export(target: Target, nodes: &[Node], report: &mut ExportReport) -> Result<Value> {
    let skipped_before = report.skipped(target);
    let value = match target {
        Target::Xray => export_xray(nodes, report),
        Target::SingBox => export_sing_box(nodes, report),
        Target::Mihomo => export_mihomo(nodes, report),
        Target::Anywhere => export_anywhere(nodes, report),
    };
    // 某个目标把所有节点都跳过时，继续输出只会得到一份「纯直连」的客户端
    // 配置：用户看到加载成功、目标也能访问，实际上流量根本没走服务器。
    anyhow::ensure!(
        report.skipped(target) - skipped_before < nodes.len(),
        "{} 没有可用节点；拒绝生成纯直连的客户端配置",
        target.name()
    );
    Ok(value)
}

/// 辅助出站/代理组的名字不能与节点 tag 或固定入站 tag 冲突。
///
/// Xray 的 tag 是全局的：入站叫 `socks-in`，用户节点也叫 `direct` 时，
/// 固定出站 `direct` 会撞名，`xray run -test` 直接失败。
fn free_name<'a>(base: &str, taken: impl IntoIterator<Item = &'a str>) -> String {
    let taken: Vec<&str> = taken.into_iter().collect();
    if !taken.contains(&base) {
        return base.to_owned();
    }
    for index in 1.. {
        let candidate = format!("{base}-{index}");
        if !taken.contains(&candidate.as_str()) {
            return candidate;
        }
    }
    unreachable!("候选名字无限递增，必然会空闲")
}

mod anywhere;
mod mihomo;
mod singbox;
#[cfg(test)]
mod tests;
pub(crate) mod vless_enc;
mod xray;

use anywhere::{export_anywhere, xhttp_mode};
use mihomo::export_mihomo;
use singbox::export_sing_box;
use xray::export_xray;

/// 判断导出目标是私有地址或私有域名（Xray 允许这类明文出站）。
/// 本仓库的 `grpc.path` 存**完整 HTTP/2 路径**（`/GunService/Tun`）。
///
/// Xray 与 Mihomo 对以 `/` 开头的 `serviceName` 使用原样路径：Xray 在最后一个
/// `/` 处切出服务前缀、把最后一段当流名，拼回来仍是同一路径；Mihomo 直接当作
/// 请求路径。因此两者都可以写完整路径，不必猜 `/<service>/Tun` 结构。
///
/// 需要 `/<service>/<stream>` 至少两段；含 `%` 时 Xray 会重新转义，路径会变。
fn xray_grpc_name(path: &str) -> Result<String, String> {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segments.len() < 2 || segments[0].is_empty() {
        return Err(format!(
            "gRPC 路径 {path} 至少需要 `/<service>/<stream>` 两段，无法导出到这个目标"
        ));
    }
    if path.contains('%') {
        return Err(format!(
            "gRPC 路径 {path} 含 `%`，Xray 会重新转义导致路径不同"
        ));
    }
    Ok(path.to_owned())
}

/// sing-box 固定把 `service_name` 拼成 `/<service>/Tun`，只能表达以 `/Tun` 结尾
/// 的路径。双路径服务仍然可以用单流客户端。
fn sing_box_grpc_name(path: &str) -> Result<&str, String> {
    let service = path
        .strip_prefix('/')
        .and_then(|rest| rest.strip_suffix("/Tun"))
        .filter(|service| !service.is_empty())
        .ok_or_else(|| format!("sing-box 只能请求 `/<service>/Tun`，gRPC 路径 {path} 无法导出"))?;
    if service.contains('%') {
        return Err(format!("gRPC 路径 {path} 含 `%`，无法导出到 sing-box"));
    }
    Ok(service)
}

fn is_private_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
            std::net::IpAddr::V6(v6) => v6.is_loopback(),
        };
    }
    let lower = host.to_ascii_lowercase();
    !lower.contains('.')
        || lower.ends_with(".local")
        || lower.ends_with(".lan")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
}

fn protocol_name(protocol: &Protocol) -> &'static str {
    match protocol {
        Protocol::Vless => "VLESS",
        Protocol::Vmess => "VMess",
        Protocol::Trojan => "Trojan",
        Protocol::Shadowsocks => "Shadowsocks",
        Protocol::Hysteria2 => "Hysteria2",
        Protocol::Tuic => "TUIC",
        Protocol::AnyTls => "AnyTLS",
        Protocol::Snell => "Snell",
        Protocol::Nw3 => "NW3",
        Protocol::Naive => "Naive",
        Protocol::TrustTunnel => "TrustTunnel",
        Protocol::Sudoku => "Sudoku",
    }
}

/// TrustTunnel Deep Link 参数（遵循官方 `tt://?<base64url TLV>` v1/v2 规范）。
#[derive(Debug, Clone)]
pub struct TrustTunnelDeepLink<'a> {
    pub hostname: &'a str,
    pub addresses: &'a [&'a str],
    pub username: &'a str,
    pub password: &'a str,
    pub custom_sni: Option<&'a str>,
    pub has_ipv6: bool,
    pub skip_verification: bool,
    pub certificate_der: Option<&'a [u8]>,
    pub http3: bool,
    pub anti_dpi: bool,
    pub name: Option<&'a str>,
    pub dns_upstreams: &'a [&'a str],
}

fn push_quic_varint(out: &mut Vec<u8>, value: u64) {
    if value <= 63 {
        out.push(value as u8);
    } else if value <= 16_383 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value <= 1_073_741_823 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

fn push_tlv(out: &mut Vec<u8>, tag: u64, value: &[u8]) {
    push_quic_varint(out, tag);
    push_quic_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn push_tlv_varint(out: &mut Vec<u8>, tag: u64, value: u64) {
    let mut encoded = Vec::with_capacity(8);
    push_quic_varint(&mut encoded, value);
    push_tlv(out, tag, &encoded);
}

/// 将 TrustTunnel 节点参数编码为官方 `tt://?<base64url-no-pad>` Deep Link。
pub fn encode_trusttunnel_deeplink(params: &TrustTunnelDeepLink<'_>) -> String {
    let mut buf = Vec::new();
    // 0x00: version = 1（包含全部 4 个静态连接字段）
    push_tlv_varint(&mut buf, 0x00, 1);
    push_tlv(&mut buf, 0x01, params.hostname.as_bytes());
    for addr in params.addresses {
        push_tlv(&mut buf, 0x02, addr.as_bytes());
    }
    if let Some(sni) = params.custom_sni {
        push_tlv(&mut buf, 0x03, sni.as_bytes());
    }
    if !params.has_ipv6 {
        push_tlv(&mut buf, 0x04, &[0x00]);
    }
    push_tlv(&mut buf, 0x05, params.username.as_bytes());
    push_tlv(&mut buf, 0x06, params.password.as_bytes());
    if params.skip_verification {
        push_tlv(&mut buf, 0x07, &[0x01]);
    }
    if let Some(der) = params.certificate_der
        && !der.is_empty()
    {
        push_tlv(&mut buf, 0x08, der);
    }
    push_tlv(&mut buf, 0x09, &[if params.http3 { 0x02 } else { 0x01 }]);
    if params.anti_dpi {
        push_tlv(&mut buf, 0x0A, &[0x01]);
    }
    if let Some(name) = params.name {
        push_tlv(&mut buf, 0x0C, name.as_bytes());
    }
    if !params.dns_upstreams.is_empty() {
        let mut list = Vec::new();
        for dns in params.dns_upstreams {
            push_quic_varint(&mut list, dns.len() as u64);
            list.extend_from_slice(dns.as_bytes());
        }
        push_tlv(&mut buf, 0x0D, &list);
    }
    format!(
        "tt://?{}",
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, buf)
    )
}
