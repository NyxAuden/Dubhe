//! 代理出站工厂：解析端点、安全层、传输承载与协议驱动。

use std::{net::IpAddr, sync::Arc};

use anyhow::{Result, anyhow};

use crate::{
    config::{
        Outbound, OutboundHttpVersion, OutboundKind, OutboundSecurity, OutboundSpec,
        OutboundTransport, XhttpClientTransport,
    },
    outbound::{ProxyOutbound, XhttpDownloadPrepared},
    plugin::OutboundDriver,
    session::{Host, Target},
};

use super::*;

fn resolve_server_name(host: &Host, configured: Option<&str>) -> String {
    match configured {
        Some(name) => name.to_owned(),
        None => match host {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain(domain) => domain.clone(),
        },
    }
}

fn format_endpoint_authority(endpoint: &Target) -> String {
    match &endpoint.host {
        Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", endpoint.port),
        Host::Ip(ip) => format!("{ip}:{}", endpoint.port),
        Host::Domain(domain) => format!("{domain}:{}", endpoint.port),
    }
}

fn bake_alpn_connector(
    tls: &crate::tls::ClientTls,
    alpn: Option<&[u8]>,
) -> tokio_rustls::TlsConnector {
    match alpn {
        Some(alpn) => {
            let mut config = (*tls.config).clone();
            config.alpn_protocols = vec![alpn.to_vec()];
            tokio_rustls::TlsConnector::from(Arc::new(config))
        }
        None => tokio_rustls::TlsConnector::from(tls.config.clone()),
    }
}

#[allow(dead_code)]
fn missing_feature(tag: &str, feature: &str) -> anyhow::Error {
    anyhow!("出站 {tag} 需要 {feature} 功能（编译时需启用 --features {feature}）")
}

#[cfg(all(
    feature = "quic",
    any(feature = "transport-quic", feature = "transport-http")
))]
fn build_quic_prepared(
    tls: Option<&Arc<crate::tls::ClientTls>>,
    server_name: String,
    quic_cfg: &crate::config::V2rayQuic,
    missing_tls: impl FnOnce() -> anyhow::Error,
) -> Result<Arc<crate::transport::v2ray_quic_client::ClientPrepared>> {
    let client = tls.ok_or_else(missing_tls)?;
    Ok(Arc::new(
        crate::transport::v2ray_quic_client::ClientPrepared::with_quic(
            client.config.clone(),
            server_name,
            quic_cfg,
        ),
    ))
}

fn parse_outbound_endpoint(outbound: &Outbound) -> Result<(Host, u16)> {
    if let OutboundSpec::Nw3Vector(nw3) = &outbound.spec {
        let parsed =
            url::Url::parse(&nw3.url).map_err(|_| anyhow!("出站 {} 的 url 无效", outbound.tag))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("出站 {} 的 url 缺少主机", outbound.tag))?;
        let host = match host.parse::<IpAddr>() {
            Ok(ip) => Host::Ip(ip),
            Err(_) => Host::Domain(host.to_owned()),
        };
        let port = parsed
            .port()
            .or_else(|| {
                let mut parts = parsed.path().trim_start_matches('/').split(':');
                let carrier = parts.next()?;
                if !matches!(carrier, "tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6") {
                    return None;
                }
                parts.next()?.parse::<u16>().ok().filter(|port| *port != 0)
            })
            .ok_or_else(|| anyhow!("出站 {} 的 url 缺少有效载波端口", outbound.tag))?;
        Ok((host, port))
    } else {
        let endpoint = outbound
            .endpoint()
            .ok_or_else(|| anyhow!("出站 {} 缺少 endpoint", outbound.tag))?;
        crate::session::parse_endpoint(endpoint)
            .ok_or_else(|| anyhow!("出站 {} 的 endpoint 无效", outbound.tag))
    }
}

fn build_xhttp_download(
    outbound: &Outbound,
    xhttp: &XhttpClientTransport,
    target_endpoint: &Target,
    tls: Option<&Arc<crate::tls::ClientTls>>,
    reality: Option<&Arc<crate::tls::reality_client::RealityClient>>,
) -> Result<Option<Arc<XhttpDownloadPrepared>>> {
    let Some(dl) = &xhttp.download_settings else {
        return Ok(None);
    };
    let (dl_endpoint, inherit_security) = match &dl.endpoint {
        Some(raw) => {
            let (dl_host, dl_port) = crate::session::parse_endpoint(raw).ok_or_else(|| {
                anyhow!("出站 {} 的 download_settings.endpoint 无效", outbound.tag)
            })?;
            (
                Target {
                    host: dl_host,
                    port: dl_port,
                },
                false,
            )
        }
        None => (target_endpoint.clone(), true),
    };
    let dl_version = dl.http_version.unwrap_or_else(|| xhttp.http_version());
    let (dl_tls, dl_reality, dl_server_name) = match &dl.security {
        Some(OutboundSecurity::Tls(tls_cfg)) => {
            let name = resolve_server_name(&dl_endpoint.host, tls_cfg.server_name.as_deref());
            let client = crate::tls::client_with_options(
                tls_cfg.ca_file.as_deref().map(std::path::Path::new),
                &tls_cfg.certificate_sha256,
                &name,
                false,
            )
            .map_err(|error| {
                anyhow!(
                    "出站 {} 的 download_settings TLS 配置无效: {error}",
                    outbound.tag
                )
            })?;
            (Some(Arc::new(client)), None, Some(name))
        }
        Some(OutboundSecurity::Reality(reality_cfg)) => {
            let client = crate::tls::reality_client::RealityClient::from_config(reality_cfg)
                .map_err(|error| {
                    anyhow!(
                        "出站 {} 的 download_settings REALITY 配置无效: {error}",
                        outbound.tag
                    )
                })?;
            (None, Some(client), None)
        }
        None if inherit_security => {
            let name = outbound
                .tls()
                .map(|t| resolve_server_name(&dl_endpoint.host, t.server_name.as_deref()));
            (tls.cloned(), reality.cloned(), name)
        }
        None => (None, None, None),
    };
    #[cfg(feature = "quic")]
    let dl_quic = if dl_version == OutboundHttpVersion::Http3 {
        #[cfg(feature = "transport-http")]
        {
            let name = resolve_server_name(&dl_endpoint.host, dl_server_name.as_deref());
            let quic_cfg = dl
                .quic
                .clone()
                .or_else(|| xhttp.quic.clone())
                .unwrap_or_default();
            Some(build_quic_prepared(
                dl_tls.as_ref(),
                name,
                &quic_cfg,
                || anyhow!("出站 {} 的 download_settings HTTP/3 缺少 TLS", outbound.tag),
            )?)
        }
        #[cfg(not(feature = "transport-http"))]
        {
            let _ = &dl_server_name;
            return Err(anyhow!(
                "出站 {} 的 download_settings HTTP/3 需要 transport-http 功能",
                outbound.tag
            ));
        }
    } else {
        None
    };
    #[cfg(not(feature = "quic"))]
    if dl_version == OutboundHttpVersion::Http3 {
        let _ = &dl_server_name;
        return Err(anyhow!(
            "出站 {} 的 download_settings HTTP/3 需要 quic 与 transport-http 功能",
            outbound.tag
        ));
    }
    let dl_host = dl
        .host
        .clone()
        .or_else(|| xhttp.host.clone())
        .unwrap_or_else(|| format_endpoint_authority(&dl_endpoint));
    let dl_alpn: Option<&[u8]> = match dl_version {
        OutboundHttpVersion::Http1 => Some(b"http/1.1"),
        OutboundHttpVersion::Http2 => Some(b"h2"),
        OutboundHttpVersion::Http3 => Some(b"h3"),
    };
    let dl_tls_connector = dl_tls.as_ref().map(|tls| bake_alpn_connector(tls, dl_alpn));
    Ok(Some(Arc::new(XhttpDownloadPrepared {
        endpoint: dl_endpoint,
        http_version: dl_version,
        path: dl
            .path
            .clone()
            .or_else(|| xhttp.path.clone())
            .unwrap_or_else(|| "/".into()),
        host: dl_host,
        headers: if dl.headers.is_empty() {
            xhttp.headers.clone()
        } else {
            dl.headers.clone()
        },
        x_padding: dl.x_padding.or(xhttp.x_padding),
        tls: dl_tls,
        tls_connector: dl_tls_connector,
        reality: dl_reality,
        #[cfg(feature = "quic")]
        quic: dl_quic,
    })))
}

fn optional_credentials(
    username: &Option<String>,
    password: &Option<String>,
) -> Option<(Arc<str>, Arc<str>)> {
    match (username, password) {
        (Some(u), Some(p)) => Some((Arc::<str>::from(u.as_str()), Arc::<str>::from(p.as_str()))),
        _ => None,
    }
}

fn build_driver(
    outbound: &Outbound,
    host: &Host,
    target_endpoint: &Target,
    tls: Option<&Arc<crate::tls::ClientTls>>,
) -> Result<Arc<dyn OutboundDriver>> {
    match &outbound.spec {
        OutboundSpec::Socks5(s) => Ok(Arc::new(Socks5Driver {
            credentials: optional_credentials(&s.username, &s.password),
        })),
        OutboundSpec::Http(s) => Ok(Arc::new(HttpDriver {
            credentials: optional_credentials(&s.username, &s.password),
        })),
        OutboundSpec::Vless(s) => build_vless_driver(outbound, s),
        OutboundSpec::Vmess(s) => build_vmess_driver(outbound, s),
        OutboundSpec::Trojan(s) => build_trojan_driver(outbound, s),
        OutboundSpec::Shadowsocks(s) => build_shadowsocks_driver(outbound, s),
        OutboundSpec::Anytls(s) => build_anytls_driver(outbound, s),
        OutboundSpec::Snell(s) => build_snell_driver(outbound, s),
        OutboundSpec::Naive(s) => build_naive_driver(outbound, s),
        OutboundSpec::TrustTunnel(s) => build_trusttunnel_driver(outbound, s),
        OutboundSpec::Sudoku(s) => build_sudoku_driver(outbound, s),
        OutboundSpec::ShadowTls(s) => build_shadowtls_driver(outbound, s, tls),
        OutboundSpec::Hysteria2(s) => build_hysteria2_driver(outbound, s, host, target_endpoint),
        OutboundSpec::Tuic(s) => build_tuic_driver(outbound, s, host, target_endpoint),
        OutboundSpec::Nw3Vector(s) => build_nw3_driver(outbound, s),
        OutboundSpec::Wireguard(s) => build_wireguard_driver(outbound, s),
        _ => Err(anyhow!("出站 {} 不是上游代理", outbound.tag)),
    }
}

fn build_vless_driver(
    outbound: &Outbound,
    #[cfg_attr(not(feature = "vless"), allow(unused_variables))] s: &crate::config::VlessOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "vless")]
    {
        let encryption = match &s.encryption {
            Some(value) => {
                let parsed = crate::config::vless_encryption::parse_client(value)
                    .map_err(|error| {
                        anyhow!(
                            "出站 {} 的 vless encryption 配置无效: {error}",
                            outbound.tag
                        )
                    })?
                    .ok_or_else(|| anyhow!("出站 {} 的 vless encryption 不得为空", outbound.tag))?;
                Some(Arc::new(
                    crate::transport::vless_encryption::ClientPrepared::new(&parsed).map_err(
                        |error| {
                            anyhow!(
                                "出站 {} 的 vless encryption 初始化失败: {error}",
                                outbound.tag
                            )
                        },
                    )?,
                ))
            }
            None => None,
        };
        Ok(Arc::new(VlessDriver {
            uuid: crate::config::parse_uuid(&s.uuid),
            flow: s.flow.unwrap_or_default(),
            encryption,
        }))
    }
    #[cfg(not(feature = "vless"))]
    Err(missing_feature(&outbound.tag, "vless"))
}

fn build_vmess_driver(
    #[cfg_attr(feature = "vmess", allow(unused_variables))] outbound: &Outbound,
    #[cfg_attr(not(feature = "vmess"), allow(unused_variables))] s: &crate::config::VmessOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "vmess")]
    {
        Ok(Arc::new(VmessDriver {
            uuid: crate::config::parse_uuid(&s.uuid),
            cipher: s.cipher,
            packet_encoding: s.packet_encoding,
        }))
    }
    #[cfg(not(feature = "vmess"))]
    Err(missing_feature(&outbound.tag, "vmess"))
}

fn build_trojan_driver(
    #[cfg_attr(feature = "trojan", allow(unused_variables))] outbound: &Outbound,
    #[cfg_attr(not(feature = "trojan"), allow(unused_variables))] s: &crate::config::TrojanOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "trojan")]
    {
        Ok(Arc::new(TrojanDriver {
            digest: crate::protocol::trojan::password_digest(&s.password),
        }))
    }
    #[cfg(not(feature = "trojan"))]
    Err(missing_feature(&outbound.tag, "trojan"))
}

fn build_shadowsocks_driver(
    #[cfg_attr(feature = "shadowsocks", allow(unused_variables))] outbound: &Outbound,
    #[cfg_attr(not(feature = "shadowsocks"), allow(unused_variables))]
    s: &crate::config::ShadowsocksOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "shadowsocks")]
    {
        Ok(Arc::new(ShadowsocksDriver {
            method: s.method,
            password: Arc::<str>::from(s.password.as_str()),
            udp_over_tcp: s.udp_over_tcp,
        }))
    }
    #[cfg(not(feature = "shadowsocks"))]
    Err(missing_feature(&outbound.tag, "shadowsocks"))
}

fn build_anytls_driver(
    #[cfg_attr(feature = "anytls", allow(unused_variables))] outbound: &Outbound,
    #[cfg_attr(not(feature = "anytls"), allow(unused_variables))] s: &crate::config::AnyTlsOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "anytls")]
    {
        let padding = Arc::new(crate::transport::anytls_padding::SharedScheme::default());
        let pool = Arc::new(crate::transport::anytls_client::pool::Pool::new(
            s.to_options(),
            padding.clone(),
        ));
        Ok(Arc::new(AnyTlsDriver {
            password: Arc::<str>::from(s.password.as_str()),
            padding,
            pool,
        }))
    }
    #[cfg(not(feature = "anytls"))]
    Err(missing_feature(&outbound.tag, "anytls"))
}

fn build_snell_driver(
    #[cfg_attr(feature = "snell", allow(unused_variables))] outbound: &Outbound,
    #[cfg_attr(not(feature = "snell"), allow(unused_variables))] s: &crate::config::SnellOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "snell")]
    {
        let options = Arc::new(s.to_options());
        let pool = s
            .reuse
            .then(|| Arc::new(crate::protocol::snell::client::reuse::Pool::default()));
        Ok(Arc::new(SnellDriver { options, pool }))
    }
    #[cfg(not(feature = "snell"))]
    Err(missing_feature(&outbound.tag, "snell"))
}

fn build_naive_driver(
    #[cfg_attr(feature = "naive", allow(unused_variables))] outbound: &Outbound,
    #[cfg_attr(not(feature = "naive"), allow(unused_variables))] s: &crate::config::NaiveOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "naive")]
    {
        Ok(Arc::new(NaiveDriver {
            credentials: (
                Arc::<str>::from(s.username.as_str()),
                Arc::<str>::from(s.password.as_str()),
            ),
            options: Arc::new(s.to_options()),
        }))
    }
    #[cfg(not(feature = "naive"))]
    Err(missing_feature(&outbound.tag, "naive"))
}

fn build_trusttunnel_driver(
    #[cfg_attr(feature = "trusttunnel", allow(unused_variables))] outbound: &Outbound,
    #[cfg_attr(not(feature = "trusttunnel"), allow(unused_variables))]
    s: &crate::config::TrustTunnelOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "trusttunnel")]
    {
        Ok(Arc::new(TrustTunnelDriver {
            credentials: (
                Arc::<str>::from(s.username.as_str()),
                Arc::<str>::from(s.password.0.as_str()),
            ),
            quic: s.quic,
            health_check: s.health_check,
            pool: Arc::new(crate::transport::trusttunnel::client::TrustTunnelPool::default()),
        }))
    }
    #[cfg(not(feature = "trusttunnel"))]
    Err(missing_feature(&outbound.tag, "trusttunnel"))
}

fn build_sudoku_driver(
    outbound: &Outbound,
    #[cfg_attr(not(feature = "sudoku"), allow(unused_variables))] s: &crate::config::SudokuOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "sudoku")]
    {
        Ok(Arc::new(
            crate::protocol::sudoku::SudokuDriver::from_config(s)
                .map_err(|error| anyhow!("出站 {} 的 Sudoku 配置无效: {error}", outbound.tag))?,
        ))
    }
    #[cfg(not(feature = "sudoku"))]
    Err(missing_feature(&outbound.tag, "sudoku"))
}

fn build_shadowtls_driver(
    outbound: &Outbound,
    #[cfg_attr(not(feature = "shadowtls"), allow(unused_variables))]
    s: &crate::config::ShadowTlsOutbound,
    #[cfg_attr(not(feature = "shadowtls"), allow(unused_variables))] tls: Option<
        &Arc<crate::tls::ClientTls>,
    >,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "shadowtls")]
    {
        let tls = tls
            .cloned()
            .ok_or_else(|| anyhow!("出站 {} 缺少 TLS 配置", outbound.tag))?;
        let client = crate::transport::shadowtls::ShadowTlsClient::new(&s.password, tls).map_err(
            |error| {
                anyhow!(
                    "出站 {} 的 ShadowTLS 客户端初始化失败: {error}",
                    outbound.tag
                )
            },
        )?;
        Ok(Arc::new(ShadowTlsDriver { client }))
    }
    #[cfg(not(feature = "shadowtls"))]
    Err(missing_feature(&outbound.tag, "shadowtls"))
}

fn build_hysteria2_driver(
    outbound: &Outbound,
    #[cfg_attr(not(feature = "hysteria2"), allow(unused_variables))]
    s: &crate::config::Hysteria2Outbound,
    #[cfg_attr(not(feature = "hysteria2"), allow(unused_variables))] host: &Host,
    #[cfg_attr(not(feature = "hysteria2"), allow(unused_variables))] target_endpoint: &Target,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "hysteria2")]
    {
        let tls = outbound
            .tls()
            .ok_or_else(|| anyhow!("出站 {} 缺少 TLS 配置", outbound.tag))?;
        let tls_cfg = crate::tls::client_config_with_options(
            tls.ca_file.as_deref().map(std::path::Path::new),
            &tls.certificate_sha256,
            rustls::DEFAULT_VERSIONS,
            &[b"h3"],
        )
        .map_err(|error| anyhow!("出站 {} 的 TLS 配置无效: {error}", outbound.tag))?;
        let server_name = resolve_server_name(host, tls.server_name.as_deref());
        let obfs = crate::transport::hysteria2::client_obfs(s.obfs.as_ref())
            .map_err(|error| anyhow!("出站 {} 的 hysteria2 obfs 无效: {error}", outbound.tag))?;
        let bandwidth = crate::transport::hysteria2::Bandwidth::from_mbps(s.up_mbps, s.down_mbps)
            .map_err(|error| {
            anyhow!("出站 {} 的 hysteria2 bandwidth 无效: {error}", outbound.tag)
        })?;
        let congestion_control =
            crate::transport::hysteria2::FallbackCongestion::parse_with_profile(
                s.congestion_control.as_deref(),
                s.bbr_profile.as_deref(),
            )
            .map_err(|error| {
                anyhow!(
                    "出站 {} 的 hysteria2 congestion_control 无效: {error}",
                    outbound.tag
                )
            })?;
        Ok(Arc::new(Hysteria2Driver {
            prepared: Arc::new(crate::transport::hysteria2::ClientPrepared::new(
                target_endpoint.clone(),
                tls_cfg,
                server_name,
                s.password.clone(),
                obfs,
                bandwidth,
                congestion_control,
                s.disable_loss_compensation,
            )),
        }))
    }
    #[cfg(not(feature = "hysteria2"))]
    Err(missing_feature(&outbound.tag, "hysteria2"))
}

fn build_tuic_driver(
    outbound: &Outbound,
    #[cfg_attr(not(feature = "tuic"), allow(unused_variables))] s: &crate::config::TuicOutbound,
    #[cfg_attr(not(feature = "tuic"), allow(unused_variables))] host: &Host,
    #[cfg_attr(not(feature = "tuic"), allow(unused_variables))] target_endpoint: &Target,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "tuic")]
    {
        let tls = outbound
            .tls()
            .ok_or_else(|| anyhow!("出站 {} 缺少 TLS 配置", outbound.tag))?;
        let tls_cfg = crate::tls::client_config_with_options(
            tls.ca_file.as_deref().map(std::path::Path::new),
            &tls.certificate_sha256,
            rustls::DEFAULT_VERSIONS,
            &[],
        )
        .map_err(|error| anyhow!("出站 {} 的 TLS 配置无效: {error}", outbound.tag))?;
        let server_name = resolve_server_name(host, tls.server_name.as_deref());
        let uuid = crate::config::parse_uuid(&s.uuid)
            .ok_or_else(|| anyhow!("出站 {} 的 uuid 无效", outbound.tag))?;
        let prepared = crate::transport::tuic_client::ClientPrepared::new(
            target_endpoint.clone(),
            tls_cfg,
            server_name,
            uuid,
            s.password.clone(),
            s.to_options(),
        )
        .map_err(|error| anyhow!("出站 {} 的TUIC策略无效: {error}", outbound.tag))?;
        Ok(Arc::new(TuicDriver {
            prepared: Arc::new(prepared),
            udp_mode: s.udp_relay_mode,
        }))
    }
    #[cfg(not(feature = "tuic"))]
    Err(missing_feature(&outbound.tag, "tuic"))
}

fn build_nw3_driver(
    outbound: &Outbound,
    #[cfg_attr(not(feature = "nw3"), allow(unused_variables))] s: &crate::config::Nw3VectorOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "nw3")]
    {
        let parsed = url::Url::parse(&s.url)
            .map_err(|error| anyhow!("出站 {} 的 url 无效: {error}", outbound.tag))?;
        let client = nowhere::VectorClient::new(parsed, nowhere::Logger)
            .map_err(|error| anyhow!("出站 {} 的 Vector 配置无效: {error}", outbound.tag))?;
        Ok(Arc::new(Nw3VectorDriver {
            client: Arc::new(client),
        }))
    }
    #[cfg(not(feature = "nw3"))]
    Err(missing_feature(&outbound.tag, "nw3"))
}

fn build_wireguard_driver(
    outbound: &Outbound,
    #[cfg_attr(not(feature = "wireguard"), allow(unused_variables))]
    s: &crate::config::WireguardOutbound,
) -> Result<Arc<dyn OutboundDriver>> {
    #[cfg(feature = "wireguard")]
    {
        let config = crate::transport::wireguard::WireguardConfig::from_outbound(s)
            .map_err(|error| anyhow!("出站 {} 的 wireguard 配置无效: {error}", outbound.tag))?;
        Ok(Arc::new(WireguardDriver {
            outbound: Arc::new(crate::transport::wireguard::WireguardOutbound::new(config)),
        }))
    }
    #[cfg(not(feature = "wireguard"))]
    Err(missing_feature(&outbound.tag, "wireguard"))
}

pub(crate) fn build_proxy(
    outbound: &Outbound,
    via: Option<Arc<ProxyOutbound>>,
) -> Result<Arc<ProxyOutbound>> {
    let kind = outbound.kind();
    let (host, port) = parse_outbound_endpoint(outbound)?;
    let transport = match kind {
        OutboundKind::Vless | OutboundKind::Vmess | OutboundKind::Trojan => {
            outbound.transport.clone()
        }
        _ => None,
    };
    let needs_vision_tls = kind == OutboundKind::ShadowTls
        || matches!(
            &outbound.spec,
            OutboundSpec::Vless(v) if v.flow.unwrap_or_default() == crate::config::VlessFlow::Vision
        );
    let tls = match outbound.tls() {
        None => None,
        Some(tls) => {
            let name = resolve_server_name(&host, tls.server_name.as_deref());
            let client = crate::tls::client_with_options(
                tls.ca_file.as_deref().map(std::path::Path::new),
                &tls.certificate_sha256,
                &name,
                needs_vision_tls,
            )
            .map_err(|error| anyhow!("出站 {} 的 TLS 配置无效: {error}", outbound.tag))?;
            Some(Arc::new(client))
        }
    };

    #[cfg(feature = "transport-kcp")]
    let kcp = match transport.as_ref() {
        Some(OutboundTransport::Kcp(kcp_cfg)) => {
            let prepared = crate::transport::kcp::prepare(kcp_cfg)
                .map_err(|_| anyhow!("出站 {} 的 mKCP 参数无效", outbound.tag))?;
            Some(Arc::new(crate::transport::kcp_client::Client::new(
                prepared,
            )))
        }
        _ => None,
    };
    #[cfg(not(feature = "transport-kcp"))]
    if matches!(transport.as_ref(), Some(OutboundTransport::Kcp(_))) {
        return Err(missing_feature(&outbound.tag, "transport-kcp"));
    }

    #[cfg(feature = "quic")]
    let quic = match transport.as_ref() {
        Some(OutboundTransport::Quic(quic_cfg)) => {
            #[cfg(feature = "transport-quic")]
            {
                let name = resolve_server_name(
                    &host,
                    outbound.tls().and_then(|t| t.server_name.as_deref()),
                );
                Some(build_quic_prepared(tls.as_ref(), name, quic_cfg, || {
                    anyhow!("QUIC 出站缺少 TLS")
                })?)
            }
            #[cfg(not(feature = "transport-quic"))]
            {
                let _ = quic_cfg;
                return Err(missing_feature(&outbound.tag, "transport-quic"));
            }
        }
        Some(OutboundTransport::Xhttp(xhttp))
            if xhttp.http_version() == OutboundHttpVersion::Http3 =>
        {
            #[cfg(feature = "transport-http")]
            {
                let name = resolve_server_name(
                    &host,
                    outbound.tls().and_then(|t| t.server_name.as_deref()),
                );
                let quic_cfg = xhttp.quic.clone().unwrap_or_default();
                Some(build_quic_prepared(tls.as_ref(), name, &quic_cfg, || {
                    anyhow!("QUIC 出站缺少 TLS")
                })?)
            }
            #[cfg(not(feature = "transport-http"))]
            {
                return Err(missing_feature(&outbound.tag, "transport-http"));
            }
        }
        _ => None,
    };
    #[cfg(not(feature = "quic"))]
    match transport.as_ref() {
        Some(OutboundTransport::Quic(_)) => {
            return Err(missing_feature(&outbound.tag, "transport-quic"));
        }
        Some(OutboundTransport::Xhttp(xhttp))
            if xhttp.http_version() == OutboundHttpVersion::Http3 =>
        {
            return Err(anyhow!(
                "出站 {} 的 XHTTP/3 需要 quic 与 transport-http 功能",
                outbound.tag
            ));
        }
        _ => {}
    }
    #[cfg(not(feature = "transport-http"))]
    if matches!(
        transport.as_ref(),
        Some(
            OutboundTransport::Ws(_)
                | OutboundTransport::Grpc(_)
                | OutboundTransport::HttpUpgrade(_)
                | OutboundTransport::Xhttp(_)
        )
    ) {
        return Err(missing_feature(&outbound.tag, "transport-http"));
    }

    let reality = match outbound.reality() {
        Some(options) => Some(
            crate::tls::reality_client::RealityClient::from_config(options)
                .map_err(|error| anyhow!("出站 {} 的 REALITY 配置无效: {error}", outbound.tag))?,
        ),
        None => None,
    };
    let target_endpoint = Target { host, port };
    let xhttp_download = match transport.as_ref() {
        Some(OutboundTransport::Xhttp(xhttp)) => build_xhttp_download(
            outbound,
            xhttp,
            &target_endpoint,
            tls.as_ref(),
            reality.as_ref(),
        )?,
        _ => None,
    };
    let driver = build_driver(
        outbound,
        &target_endpoint.host,
        &target_endpoint,
        tls.as_ref(),
    )?;
    let tls_connector = tls.as_ref().map(|tls| {
        let alpn = crate::forward::transport_alpn_parts(driver.as_ref(), transport.as_ref());
        bake_alpn_connector(tls, alpn)
    });

    Ok(Arc::new(ProxyOutbound {
        kind,
        endpoint: target_endpoint,
        transport,
        xhttp_download,
        #[cfg(feature = "transport-kcp")]
        kcp,
        #[cfg(feature = "quic")]
        quic,
        tls,
        tls_connector,
        reality,
        via,
        driver,
    }))
}
