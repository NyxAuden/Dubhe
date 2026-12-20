//! 代理出站工厂（从 `src/route.rs` 迁出，彻底解除 `route.rs` 对各协议/传输的依赖）。

use std::{net::IpAddr, sync::Arc};

use anyhow::{Result, anyhow};

use crate::{
    config::{Outbound, OutboundKind, OutboundSpec, OutboundTransport},
    plugin::OutboundDriver,
    route::ProxyOutbound,
    session::{Host, Target},
};

use super::*;

pub(crate) fn build_proxy(
    outbound: &Outbound,
    via: Option<Arc<ProxyOutbound>>,
) -> Result<Arc<ProxyOutbound>> {
    let kind = outbound.kind();
    let (host, port) = if let OutboundSpec::Nw3Vector(nw3) = &outbound.spec {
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
        (host, port)
    } else {
        let endpoint = outbound
            .endpoint()
            .ok_or_else(|| anyhow!("出站 {} 缺少 endpoint", outbound.tag))?;
        crate::session::parse_endpoint(endpoint)
            .ok_or_else(|| anyhow!("出站 {} 的 endpoint 无效", outbound.tag))?
    };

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
            let name = match &tls.server_name {
                Some(name) => name.clone(),
                None => match &host {
                    Host::Ip(ip) => ip.to_string(),
                    Host::Domain(domain) => domain.clone(),
                },
            };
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
        return Err(anyhow!(
            "出站 {} 需要 transport-kcp 功能（编译时需启用 --features transport-kcp）",
            outbound.tag
        ));
    }

    #[cfg(feature = "quic")]
    let quic = match transport.as_ref() {
        Some(OutboundTransport::Quic(quic_cfg)) => {
            #[cfg(feature = "transport-quic")]
            {
                let client = tls.as_ref().ok_or_else(|| anyhow!("QUIC 出站缺少 TLS"))?;
                let name = outbound
                    .tls()
                    .and_then(|tls| tls.server_name.clone())
                    .unwrap_or_else(|| match &host {
                        Host::Ip(ip) => ip.to_string(),
                        Host::Domain(domain) => domain.clone(),
                    });
                Some(Arc::new(
                    crate::transport::v2ray_quic_client::ClientPrepared::with_quic(
                        client.config.clone(),
                        name,
                        quic_cfg,
                    ),
                ))
            }
            #[cfg(not(feature = "transport-quic"))]
            {
                let _ = quic_cfg;
                return Err(anyhow!(
                    "出站 {} 需要 transport-quic 功能（编译时需启用 --features transport-quic）",
                    outbound.tag
                ));
            }
        }
        Some(OutboundTransport::Xhttp(xhttp))
            if xhttp.http_version() == crate::config::OutboundHttpVersion::Http3 =>
        {
            #[cfg(feature = "transport-http")]
            {
                let client = tls.as_ref().ok_or_else(|| anyhow!("QUIC 出站缺少 TLS"))?;
                let name = outbound
                    .tls()
                    .and_then(|tls| tls.server_name.clone())
                    .unwrap_or_else(|| match &host {
                        Host::Ip(ip) => ip.to_string(),
                        Host::Domain(domain) => domain.clone(),
                    });
                Some(Arc::new(
                    crate::transport::v2ray_quic_client::ClientPrepared::with_quic(
                        client.config.clone(),
                        name,
                        &xhttp.quic.clone().unwrap_or_default(),
                    ),
                ))
            }
            #[cfg(not(feature = "transport-http"))]
            {
                return Err(anyhow!(
                    "出站 {} 需要 transport-http 功能（编译时需启用 --features transport-http）",
                    outbound.tag
                ));
            }
        }
        _ => None,
    };
    #[cfg(not(feature = "quic"))]
    match transport.as_ref() {
        Some(OutboundTransport::Quic(_)) => {
            return Err(anyhow!(
                "出站 {} 需要 transport-quic 功能（编译时需启用 --features transport-quic）",
                outbound.tag
            ));
        }
        Some(OutboundTransport::Xhttp(xhttp))
            if xhttp.http_version() == crate::config::OutboundHttpVersion::Http3 =>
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
        return Err(anyhow!(
            "出站 {} 需要 transport-http 功能（编译时需启用 --features transport-http）",
            outbound.tag
        ));
    }

    let reality = match outbound.reality() {
        Some(options) => Some(
            crate::tls::reality_client::RealityClient::from_config(options)
                .map_err(|error| anyhow!("出站 {} 的 REALITY 配置无效: {error}", outbound.tag))?,
        ),
        None => None,
    };

    let target_endpoint = Target {
        host: host.clone(),
        port,
    };

    let xhttp_download = match transport.as_ref() {
        Some(OutboundTransport::Xhttp(xhttp)) => match &xhttp.download_settings {
            Some(dl) => {
                let (dl_endpoint, inherit_security) = match &dl.endpoint {
                    Some(raw) => {
                        let (dl_host, dl_port) =
                            crate::session::parse_endpoint(raw).ok_or_else(|| {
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
                    Some(crate::config::OutboundSecurity::Tls(tls_cfg)) => {
                        let name = match &tls_cfg.server_name {
                            Some(name) => name.clone(),
                            None => match &dl_endpoint.host {
                                Host::Ip(ip) => ip.to_string(),
                                Host::Domain(domain) => domain.clone(),
                            },
                        };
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
                    Some(crate::config::OutboundSecurity::Reality(reality_cfg)) => {
                        let client =
                            crate::tls::reality_client::RealityClient::from_config(reality_cfg)
                                .map_err(|error| {
                                    anyhow!(
                                        "出站 {} 的 download_settings REALITY 配置无效: {error}",
                                        outbound.tag
                                    )
                                })?;
                        (None, Some(client), None)
                    }
                    None if inherit_security => {
                        let name = outbound.tls().map(|t| {
                            t.server_name
                                .clone()
                                .unwrap_or_else(|| match &dl_endpoint.host {
                                    Host::Ip(ip) => ip.to_string(),
                                    Host::Domain(domain) => domain.clone(),
                                })
                        });
                        (tls.clone(), reality.clone(), name)
                    }
                    None => (None, None, None),
                };
                #[cfg(feature = "quic")]
                let dl_quic = if dl_version == crate::config::OutboundHttpVersion::Http3 {
                    #[cfg(feature = "transport-http")]
                    {
                        let client = dl_tls.as_ref().ok_or_else(|| {
                            anyhow!("出站 {} 的 download_settings HTTP/3 缺少 TLS", outbound.tag)
                        })?;
                        let name = dl_server_name.unwrap_or_else(|| match &dl_endpoint.host {
                            Host::Ip(ip) => ip.to_string(),
                            Host::Domain(domain) => domain.clone(),
                        });
                        let quic_cfg = dl
                            .quic
                            .clone()
                            .or_else(|| xhttp.quic.clone())
                            .unwrap_or_default();
                        Some(Arc::new(
                            crate::transport::v2ray_quic_client::ClientPrepared::with_quic(
                                client.config.clone(),
                                name,
                                &quic_cfg,
                            ),
                        ))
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
                if dl_version == crate::config::OutboundHttpVersion::Http3 {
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
                    .unwrap_or_else(|| match &dl_endpoint.host {
                        Host::Ip(std::net::IpAddr::V6(ip)) => {
                            format!("[{ip}]:{}", dl_endpoint.port)
                        }
                        Host::Ip(ip) => format!("{ip}:{}", dl_endpoint.port),
                        Host::Domain(domain) => format!("{domain}:{}", dl_endpoint.port),
                    });
                let dl_alpn: Option<&[u8]> = match dl_version {
                    crate::config::OutboundHttpVersion::Http1 => Some(b"http/1.1"),
                    crate::config::OutboundHttpVersion::Http2 => Some(b"h2"),
                    crate::config::OutboundHttpVersion::Http3 => Some(b"h3"),
                };
                let dl_tls_connector = dl_tls.as_ref().map(|tls| match dl_alpn {
                    Some(alpn) => {
                        let mut cfg = (*tls.config).clone();
                        cfg.alpn_protocols = vec![alpn.to_vec()];
                        tokio_rustls::TlsConnector::from(Arc::new(cfg))
                    }
                    None => tokio_rustls::TlsConnector::from(tls.config.clone()),
                });
                Some(Arc::new(crate::route::XhttpDownloadPrepared {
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
                }))
            }
            None => None,
        },
        _ => None,
    };

    let driver: Arc<dyn OutboundDriver> = match &outbound.spec {
        OutboundSpec::Socks5(s) => Arc::new(Socks5Driver {
            credentials: match (&s.username, &s.password) {
                (Some(u), Some(p)) => {
                    Some((Arc::<str>::from(u.as_str()), Arc::<str>::from(p.as_str())))
                }
                _ => None,
            },
        }),
        OutboundSpec::Http(s) => Arc::new(HttpDriver {
            credentials: match (&s.username, &s.password) {
                (Some(u), Some(p)) => {
                    Some((Arc::<str>::from(u.as_str()), Arc::<str>::from(p.as_str())))
                }
                _ => None,
            },
        }),
        OutboundSpec::Vless(s) => {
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
                            .ok_or_else(|| {
                                anyhow!("出站 {} 的 vless encryption 不得为空", outbound.tag)
                            })?;
                        Some(Arc::new(
                            crate::transport::vless_encryption::ClientPrepared::new(&parsed)
                                .map_err(|error| {
                                    anyhow!(
                                        "出站 {} 的 vless encryption 初始化失败: {error}",
                                        outbound.tag
                                    )
                                })?,
                        ))
                    }
                    None => None,
                };
                Arc::new(VlessDriver {
                    uuid: crate::config::parse_uuid(&s.uuid),
                    flow: s.flow.unwrap_or_default(),
                    encryption,
                })
            }
            #[cfg(not(feature = "vless"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 vless 功能（编译时需启用 --features vless）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Vmess(s) => {
            #[cfg(feature = "vmess")]
            {
                Arc::new(VmessDriver {
                    uuid: crate::config::parse_uuid(&s.uuid),
                    cipher: s.cipher,
                    packet_encoding: s.packet_encoding,
                })
            }
            #[cfg(not(feature = "vmess"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 vmess 功能（编译时需启用 --features vmess）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Trojan(s) => {
            #[cfg(feature = "trojan")]
            {
                Arc::new(TrojanDriver {
                    digest: crate::protocol::trojan::password_digest(&s.password),
                })
            }
            #[cfg(not(feature = "trojan"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 trojan 功能（编译时需启用 --features trojan）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Shadowsocks(s) => {
            #[cfg(feature = "shadowsocks")]
            {
                Arc::new(ShadowsocksDriver {
                    method: s.method,
                    password: Arc::<str>::from(s.password.as_str()),
                    udp_over_tcp: s.udp_over_tcp,
                })
            }
            #[cfg(not(feature = "shadowsocks"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 shadowsocks 功能（编译时需启用 --features shadowsocks）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Anytls(s) => {
            #[cfg(feature = "anytls")]
            {
                let padding = Arc::new(crate::transport::anytls_padding::SharedScheme::default());
                let pool = Arc::new(crate::transport::anytls_client::pool::Pool::new(
                    s.to_options(),
                    padding.clone(),
                ));
                Arc::new(AnyTlsDriver {
                    password: Arc::<str>::from(s.password.as_str()),
                    padding,
                    pool,
                })
            }
            #[cfg(not(feature = "anytls"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 anytls 功能（编译时需启用 --features anytls）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Snell(s) => {
            #[cfg(feature = "snell")]
            {
                let options = Arc::new(s.to_options());
                let pool = s
                    .reuse
                    .then(|| Arc::new(crate::protocol::snell::client::reuse::Pool::default()));
                Arc::new(SnellDriver { options, pool })
            }
            #[cfg(not(feature = "snell"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 snell 功能（编译时需启用 --features snell）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Naive(s) => {
            #[cfg(feature = "naive")]
            {
                Arc::new(NaiveDriver {
                    credentials: (
                        Arc::<str>::from(s.username.as_str()),
                        Arc::<str>::from(s.password.as_str()),
                    ),
                    options: Arc::new(s.to_options()),
                })
            }
            #[cfg(not(feature = "naive"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 naive 功能（编译时需启用 --features naive）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::TrustTunnel(s) => {
            #[cfg(feature = "trusttunnel")]
            {
                Arc::new(TrustTunnelDriver {
                    credentials: (
                        Arc::<str>::from(s.username.as_str()),
                        Arc::<str>::from(s.password.0.as_str()),
                    ),
                    quic: s.quic,
                    health_check: s.health_check,
                    pool: Arc::new(
                        crate::transport::trusttunnel::client::TrustTunnelPool::default(),
                    ),
                })
            }
            #[cfg(not(feature = "trusttunnel"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 trusttunnel 功能（编译时需启用 --features trusttunnel）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Sudoku(s) => {
            #[cfg(feature = "sudoku")]
            {
                Arc::new(
                    crate::protocol::sudoku::SudokuDriver::from_config(s).map_err(|error| {
                        anyhow!("出站 {} 的 Sudoku 配置无效: {error}", outbound.tag)
                    })?,
                )
            }
            #[cfg(not(feature = "sudoku"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 sudoku 功能（编译时需启用 --features sudoku）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::ShadowTls(s) => {
            #[cfg(feature = "shadowtls")]
            {
                let tls = tls
                    .clone()
                    .ok_or_else(|| anyhow!("出站 {} 缺少 TLS 配置", outbound.tag))?;
                let client = crate::transport::shadowtls::ShadowTlsClient::new(&s.password, tls)
                    .map_err(|error| {
                        anyhow!(
                            "出站 {} 的 ShadowTLS 客户端初始化失败: {error}",
                            outbound.tag
                        )
                    })?;
                Arc::new(ShadowTlsDriver { client })
            }
            #[cfg(not(feature = "shadowtls"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 shadowtls 功能（编译时需启用 --features shadowtls）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Hysteria2(s) => {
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
                let server_name = outbound
                    .tls()
                    .and_then(|tls| tls.server_name.clone())
                    .unwrap_or_else(|| match &host {
                        Host::Ip(ip) => ip.to_string(),
                        Host::Domain(domain) => domain.clone(),
                    });
                let obfs =
                    crate::transport::hysteria2::client_obfs(s.obfs.as_ref()).map_err(|error| {
                        anyhow!("出站 {} 的 hysteria2 obfs 无效: {error}", outbound.tag)
                    })?;
                let bandwidth =
                    crate::transport::hysteria2::Bandwidth::from_mbps(s.up_mbps, s.down_mbps)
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
                Arc::new(Hysteria2Driver {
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
                })
            }
            #[cfg(not(feature = "hysteria2"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 hysteria2 功能（编译时需启用 --features hysteria2）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Tuic(s) => {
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
                let server_name = outbound
                    .tls()
                    .and_then(|tls| tls.server_name.clone())
                    .unwrap_or_else(|| match &host {
                        Host::Ip(ip) => ip.to_string(),
                        Host::Domain(domain) => domain.clone(),
                    });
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
                Arc::new(TuicDriver {
                    prepared: Arc::new(prepared),
                    udp_mode: s.udp_relay_mode,
                })
            }
            #[cfg(not(feature = "tuic"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 tuic 功能（编译时需启用 --features tuic）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Nw3Vector(s) => {
            #[cfg(feature = "nw3")]
            {
                let parsed = url::Url::parse(&s.url)
                    .map_err(|error| anyhow!("出站 {} 的 url 无效: {error}", outbound.tag))?;
                let client =
                    nowhere::VectorClient::new(parsed, nowhere::Logger).map_err(|error| {
                        anyhow!("出站 {} 的 Vector 配置无效: {error}", outbound.tag)
                    })?;
                Arc::new(Nw3VectorDriver {
                    client: Arc::new(client),
                })
            }
            #[cfg(not(feature = "nw3"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 nw3 功能（编译时需启用 --features nw3）",
                    outbound.tag
                ));
            }
        }
        OutboundSpec::Wireguard(s) => {
            #[cfg(feature = "wireguard")]
            {
                let config = crate::transport::wireguard::WireguardConfig::from_outbound(s)
                    .map_err(|error| {
                        anyhow!("出站 {} 的 wireguard 配置无效: {error}", outbound.tag)
                    })?;
                Arc::new(WireguardDriver {
                    outbound: Arc::new(crate::transport::wireguard::WireguardOutbound::new(config)),
                })
            }
            #[cfg(not(feature = "wireguard"))]
            {
                let _ = s;
                return Err(anyhow!(
                    "出站 {} 需要 wireguard 功能（编译时需启用 --features wireguard）",
                    outbound.tag
                ));
            }
        }
        _ => return Err(anyhow!("出站 {} 不是上游代理", outbound.tag)),
    };

    let tls_connector = tls.as_ref().map(|tls| {
        let alpn = crate::forward::transport_alpn_parts(driver.as_ref(), transport.as_ref());
        match alpn {
            Some(alpn) => {
                let mut config = (*tls.config).clone();
                config.alpn_protocols = vec![alpn.to_vec()];
                tokio_rustls::TlsConnector::from(Arc::new(config))
            }
            None => tokio_rustls::TlsConnector::from(tls.config.clone()),
        }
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
