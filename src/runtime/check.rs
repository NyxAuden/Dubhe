//! 启动前静态与资源校验。

use super::*;

impl Server {
    pub fn check(config: &Config) -> Result<()> {
        Self::check_without_router(config)?;
        // 地理数据集引用（`geosite:` 等）在路由编译期展开；`check` 必须
        // 走到这里，否则配置写错要等到真正启动才暴露。
        crate::route::Router::new(config)?;
        Ok(())
    }

    /// 除 `Router::new` 外的所有启动前静态/资源校验；用于 `bind` 与热重载，
    /// 避免同一份配置连续编译 2–3 遍路由表与地理数据库。
    pub fn check_without_router(config: &Config) -> Result<()> {
        config.validate()?;
        if let Some(api) = &config.api {
            // 在绑定管理端口前读取并校验 token 文件，避免带错误权限启动。
            api.load_token()?;
        }
        crate::route::check_outbounds(config)?;
        for inbound in &config.inbounds {
            #[cfg(not(feature = "vless"))]
            if matches!(inbound.spec, InboundSpec::Vless(_)) {
                anyhow::bail!(
                    "入口 {} 需要 vless 功能（编译时需启用 --features vless）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "vmess"))]
            if matches!(inbound.spec, InboundSpec::Vmess(_)) {
                anyhow::bail!(
                    "入口 {} 需要 vmess 功能（编译时需启用 --features vmess）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "trojan"))]
            if matches!(inbound.spec, InboundSpec::Trojan(_)) {
                anyhow::bail!(
                    "入口 {} 需要 trojan 功能（编译时需启用 --features trojan）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "shadowsocks"))]
            if matches!(inbound.spec, InboundSpec::Shadowsocks(_)) {
                anyhow::bail!(
                    "入口 {} 需要 shadowsocks 功能（编译时需启用 --features shadowsocks）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "hysteria2"))]
            if matches!(inbound.spec, InboundSpec::Hysteria2(_)) {
                anyhow::bail!(
                    "入口 {} 需要 hysteria2 功能（编译时需启用 --features hysteria2）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "tuic"))]
            if matches!(inbound.spec, InboundSpec::Tuic(_)) {
                anyhow::bail!(
                    "入口 {} 需要 tuic 功能（编译时需启用 --features tuic）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "anytls"))]
            if matches!(inbound.spec, InboundSpec::AnyTls(_)) {
                anyhow::bail!(
                    "入口 {} 需要 anytls 功能（编译时需启用 --features anytls）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "snell"))]
            if matches!(inbound.spec, InboundSpec::Snell(_)) {
                anyhow::bail!(
                    "入口 {} 需要 snell 功能（编译时需启用 --features snell）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "naive"))]
            if matches!(inbound.spec, InboundSpec::Naive(_)) {
                anyhow::bail!(
                    "入口 {} 需要 naive 功能（编译时需启用 --features naive）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "trusttunnel"))]
            if matches!(inbound.spec, InboundSpec::TrustTunnel(_)) {
                anyhow::bail!(
                    "入口 {} 需要 trusttunnel 功能（编译时需启用 --features trusttunnel）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "sudoku"))]
            if matches!(inbound.spec, InboundSpec::Sudoku(_)) {
                anyhow::bail!(
                    "入口 {} 需要 sudoku 功能（编译时需启用 --features sudoku）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "shadowtls"))]
            if matches!(inbound.spec, InboundSpec::ShadowTls(_)) {
                anyhow::bail!(
                    "入口 {} 需要 shadowtls 功能（编译时需启用 --features shadowtls）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "transport-http"))]
            if matches!(
                inbound.transport,
                Some(
                    InboundTransport::Ws(_)
                        | InboundTransport::Grpc(_)
                        | InboundTransport::HttpUpgrade(_)
                        | InboundTransport::Xhttp(_)
                        | InboundTransport::Http(_)
                )
            ) {
                anyhow::bail!(
                    "入口 {} 需要 transport-http 功能（编译时需启用 --features transport-http）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "nw3"))]
            if matches!(inbound.spec, InboundSpec::Nw3(_)) {
                anyhow::bail!(
                    "入口 {} 需要 nw3 功能（编译时需启用 --features nw3）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "wireguard"))]
            if matches!(inbound.spec, InboundSpec::Wireguard(_)) {
                anyhow::bail!(
                    "入口 {} 需要 wireguard 功能（编译时需启用 --features wireguard）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "transport-kcp"))]
            if matches!(inbound.transport, Some(InboundTransport::Kcp(_))) {
                anyhow::bail!(
                    "入口 {} 需要 transport-kcp 功能（编译时需启用 --features transport-kcp）",
                    inbound.tag
                );
            }
            #[cfg(not(feature = "transport-quic"))]
            if matches!(inbound.transport, Some(InboundTransport::Quic(_))) {
                anyhow::bail!(
                    "入口 {} 需要 transport-quic 功能（编译时需启用 --features transport-quic）",
                    inbound.tag
                );
            }
            if let Some(tls_cfg) = inbound.tls_server() {
                tls::load(&tls_cfg.certificate, &tls_cfg.private_key)?;
                if let Some(ech) = &tls_cfg.ech {
                    let prev: Vec<(&str, &str)> = ech
                        .previous_keys
                        .iter()
                        .map(|k| (k.config.as_str(), k.private_key.as_str()))
                        .collect();
                    tls::ech::load_server_ech_with_previous(&ech.config, &ech.private_key, &prev)
                        .map_err(|error| {
                        anyhow::anyhow!("入口 {} ECH 配置无效: {error}", inbound.tag)
                    })?;
                }
            }
            if let Some(reality) = inbound.reality() {
                tls::reality::check(reality)?;
            }
        }
        services::check_services(config)?;
        Ok(())
    }
}
