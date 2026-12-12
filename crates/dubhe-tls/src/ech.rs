//! RFC 9849 服务端 ECH（Encrypted Client Hello）密钥生成、解析与配置加载。

use std::sync::Arc;

use anyhow::{Result, anyhow};
use base64::Engine as _;
use rustls::{
    crypto::{aws_lc_rs::hpke as aws_hpke, hpke::HpkePrivateKey},
    pki_types::{DnsName, EchConfigListBytes},
    server::ech::{ServerEchConfig, ServerEchKey, generate_ech_config},
};

/// 生成的新 ECH 密钥对与标准分发格式。
#[derive(Clone, Debug)]
pub struct GeneratedEchKeyPair {
    pub config_id: u8,
    pub public_name: String,
    pub maximum_name_length: u8,
    /// 标准 Base64 编码的 `ECHConfigList`（适用于 Mihomo / Xray / Anywhere）。
    pub config_base64: String,
    /// PEM 封装的 `ECH CONFIGS`（适用于 sing-box）。
    pub config_pem: String,
    /// 标准 Base64 编码的 32 字节 X25519 HPKE 私钥。
    pub private_key_base64: String,
}

/// 生成一套标准 X25519 HPKE（AES-128-GCM / ChaCha20-Poly1305 / AES-256-GCM）ECH 密钥对。
pub fn generate_keypair(
    public_name: &str,
    config_id: Option<u8>,
    maximum_name_length: Option<u8>,
) -> Result<GeneratedEchKeyPair> {
    let trimmed = public_name.trim();
    let dns_name = DnsName::try_from(trimmed.to_owned())
        .map_err(|_| anyhow!("ECH public_name 必须是有效 DNS 域名"))?;
    let max_len = maximum_name_length.unwrap_or(64);
    let cid = match config_id {
        Some(id) => id,
        None => {
            let mut byte = [0u8; 1];
            aws_lc_rs::rand::fill(&mut byte).map_err(|_| anyhow!("生成 ECH config_id 失败"))?;
            if byte[0] == 0 { 1 } else { byte[0] }
        }
    };

    let suites = &[
        aws_hpke::DH_KEM_X25519_HKDF_SHA256_AES_128 as &dyn rustls::crypto::hpke::Hpke,
        aws_hpke::DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
        aws_hpke::DH_KEM_X25519_HKDF_SHA256_AES_256,
    ];
    let (config_list, priv_key) = generate_ech_config(cid, dns_name, max_len, suites)
        .map_err(|error| anyhow!("生成 ECH 密钥对失败: {error}"))?;

    let config_base64 = base64::engine::general_purpose::STANDARD.encode(config_list.as_ref());
    let config_pem = format_ech_config_pem(&config_base64);
    let private_key_base64 =
        base64::engine::general_purpose::STANDARD.encode(priv_key.secret_bytes());

    Ok(GeneratedEchKeyPair {
        config_id: cid,
        public_name: trimmed.to_owned(),
        maximum_name_length: max_len,
        config_base64,
        config_pem,
        private_key_base64,
    })
}

/// 将 Base64 `ECHConfigList` 包装为 sing-box 要求的 `ECH CONFIGS` PEM 格式。
pub fn format_ech_config_pem(config_base64: &str) -> String {
    format!("-----BEGIN ECH CONFIGS-----\n{config_base64}\n-----END ECH CONFIGS-----")
}

/// 规范化 `ECHConfigList` 为标准 Base64 字符串（接受裸 Base64 / URL-safe Base64 / PEM）。
pub fn normalize_ech_config_base64(raw: &str) -> Result<String> {
    let bytes = parse_ech_config_list(raw)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// 解析 `ECHConfigList`（支持标准 Base64、URL-safe Base64 或 `BEGIN ECH CONFIGS` PEM）。
pub fn parse_ech_config_list(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("ECH config 不得为空"));
    }
    let b64 = if trimmed.contains("-----BEGIN") {
        let mut body = String::new();
        let mut in_block = false;
        for line in trimmed.lines() {
            let l = line.trim();
            if l.starts_with("-----BEGIN") {
                in_block = true;
                continue;
            }
            if l.starts_with("-----END") {
                in_block = false;
                continue;
            }
            if in_block {
                body.push_str(l);
            }
        }
        body
    } else {
        trimmed
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
    };
    decode_flexible_base64(&b64).ok_or_else(|| anyhow!("ECH config Base64/PEM 解析失败"))
}

/// 解析 HPKE KEM 私钥（支持标准 Base64、URL-safe Base64 或 64 位十六进制）。
pub fn parse_ech_private_key(raw: &str) -> Result<HpkePrivateKey> {
    let trimmed: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if trimmed.is_empty() {
        return Err(anyhow!("ECH private_key 不得为空"));
    }
    let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        decode_hex(&trimmed)?
    } else {
        decode_flexible_base64(&trimmed).ok_or_else(|| anyhow!("ECH private_key 编码无效"))?
    };
    if bytes.is_empty() {
        return Err(anyhow!("ECH private_key 不得为空"));
    }
    Ok(HpkePrivateKey::from(bytes))
}

/// 解析并构造经过密钥匹配自检的服务端 [`ServerEchConfig`]。
pub fn load_server_ech(config: &str, private_key: &str) -> Result<Arc<ServerEchConfig>> {
    load_server_ech_with_previous(config, private_key, &[])
}

/// 解析当前活跃密钥与历史过渡密钥列表（仅对外广播活跃 `config` 作为 `retry_configs`）。
pub fn load_server_ech_with_previous(
    config: &str,
    private_key: &str,
    previous_keys: &[(&str, &str)],
) -> Result<Arc<ServerEchConfig>> {
    let parse_one = |cfg_raw: &str, key_raw: &str| -> Result<ServerEchKey> {
        let config_bytes = parse_ech_config_list(cfg_raw)?;
        let priv_key = parse_ech_private_key(key_raw)?;
        ServerEchKey::new(
            EchConfigListBytes::from(config_bytes),
            priv_key,
            aws_hpke::ALL_SUPPORTED_SUITES,
        )
        .map_err(|error| anyhow!("服务端 ECH 配置无效: {error}"))
    };
    let active = parse_one(config, private_key)?;
    let mut prev = Vec::with_capacity(previous_keys.len());
    for &(cfg_raw, key_raw) in previous_keys {
        prev.push(parse_one(cfg_raw, key_raw)?);
    }
    Ok(Arc::new(ServerEchConfig::with_previous_keys(active, prev)))
}

fn decode_flexible_base64(input: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    STANDARD
        .decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .ok()
}

fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    let bytes = hex.as_bytes();
    let (chunks, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return Err(anyhow!("十六进制长度必须为偶数"));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(anyhow!("包含非法十六进制字符")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::generate_simple_self_signed;
    use rustls::{
        ClientConfig, HandshakeKind, RootCertStore, ServerConfig,
        client::{EchConfig, EchMode, EchStatus},
        pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn self_signed_server_and_roots(
        domains: &[&str],
    ) -> (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        RootCertStore,
    ) {
        let cert = generate_simple_self_signed(
            domains.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        (vec![cert_der], key_der, roots)
    }

    #[test]
    fn keypair_generation_and_mismatched_key_rejection() {
        let kp = generate_keypair("public.example.com", Some(7), Some(64)).unwrap();
        assert_eq!(kp.config_id, 7);
        assert!(kp.config_pem.contains("BEGIN ECH CONFIGS"));
        assert!(load_server_ech(&kp.config_base64, &kp.private_key_base64).is_ok());
        assert!(load_server_ech(&kp.config_pem, &kp.private_key_base64).is_ok());

        // Mismatched private key must fail at load time.
        let other = generate_keypair("public.example.com", Some(7), Some(64)).unwrap();
        assert!(load_server_ech(&kp.config_base64, &other.private_key_base64).is_err());
    }

    #[tokio::test]
    async fn ech_tcp_accepted_hides_inner_sni_and_transfers_data() {
        let kp = generate_keypair("outer.example.com", Some(42), Some(64)).unwrap();
        let server_ech = load_server_ech(&kp.config_base64, &kp.private_key_base64).unwrap();

        // Certificate is ONLY valid for `secret.example.com` (not `outer.example.com`),
        // proving ECH decrypted ClientHelloInner and presented the hidden SNI.
        let (certs, key, roots) = self_signed_server_and_roots(&["secret.example.com"]);
        let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        server_cfg.ech = Some(server_ech);
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];

        let client_ech = EchConfig::new(
            EchConfigListBytes::from(parse_ech_config_list(&kp.config_base64).unwrap()),
            aws_hpke::ALL_SUPPORTED_SUITES,
        )
        .unwrap();
        let mut client_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_ech(EchMode::Enable(client_ech))
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some("secret.example.com"));
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let mut buf = [0u8; 5];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            tls.write_all(b"world").await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let mut client_tls = connector
            .connect(
                ServerName::try_from("secret.example.com").unwrap(),
                client_io,
            )
            .await
            .unwrap();
        assert_eq!(client_tls.get_ref().1.ech_status(), EchStatus::Accepted);
        client_tls.write_all(b"hello").await.unwrap();
        let mut resp = [0u8; 5];
        client_tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"world");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn ech_hrr_accepted_across_second_client_hello() {
        let kp = generate_keypair("outer.example.com", Some(9), Some(64)).unwrap();
        let server_ech = load_server_ech(&kp.config_base64, &kp.private_key_base64).unwrap();
        let (certs, key, roots) = self_signed_server_and_roots(&["hrr.example.com"]);

        // Server only supports SECP256R1 while default client sends X25519 keyshare first,
        // forcing an RFC 9849 HelloRetryRequest + encrypted ClientHelloInner2.
        let mut server_provider = rustls::crypto::aws_lc_rs::default_provider();
        server_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];

        let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        server_cfg.ech = Some(server_ech);

        let mut client_provider = rustls::crypto::aws_lc_rs::default_provider();
        client_provider.kx_groups = vec![
            rustls::crypto::aws_lc_rs::kx_group::X25519,
            rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        ];
        let client_ech = EchConfig::new(
            EchConfigListBytes::from(parse_ech_config_list(&kp.config_base64).unwrap()),
            aws_hpke::ALL_SUPPORTED_SUITES,
        )
        .unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(client_provider))
            .with_ech(EchMode::Enable(client_ech))
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some("hrr.example.com"));
            assert_eq!(
                tls.get_ref().1.handshake_kind(),
                Some(HandshakeKind::FullWithHelloRetryRequest)
            );
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(&buf).await.unwrap();
        });

        let mut client_tls = connector
            .connect(ServerName::try_from("hrr.example.com").unwrap(), client_io)
            .await
            .unwrap();
        assert_eq!(client_tls.get_ref().1.ech_status(), EchStatus::Accepted);
        assert_eq!(
            client_tls.get_ref().1.handshake_kind(),
            Some(HandshakeKind::FullWithHelloRetryRequest)
        );
        client_tls.write_all(b"ping").await.unwrap();
        let mut out = [0u8; 4];
        client_tls.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn ech_rejection_returns_retry_configs_and_plain_tls_still_works() {
        let server_kp = generate_keypair("outer.example.com", Some(11), Some(64)).unwrap();
        let stale_kp = generate_keypair("outer.example.com", Some(11), Some(64)).unwrap();
        let server_ech =
            load_server_ech(&server_kp.config_base64, &server_kp.private_key_base64).unwrap();

        // Cert covers both outer (for fallback/retry_configs verification) and inner.
        let (certs, key, roots) =
            self_signed_server_and_roots(&["outer.example.com", "secret.example.com"]);
        let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        server_cfg.ech = Some(server_ech);
        let server_cfg = Arc::new(server_cfg);

        // 1. Stale ECH config -> server rejects and returns fresh retry_configs.
        let stale_client_ech = EchConfig::new(
            EchConfigListBytes::from(parse_ech_config_list(&stale_kp.config_base64).unwrap()),
            aws_hpke::ALL_SUPPORTED_SUITES,
        )
        .unwrap();
        let client_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_ech(EchMode::Enable(stale_client_ech))
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(server_cfg.clone());
        let connector = TlsConnector::from(Arc::new(client_cfg));
        let server_task = tokio::spawn(async move {
            let _ = acceptor.accept(server_io).await;
        });
        let err = connector
            .connect(
                ServerName::try_from("secret.example.com").unwrap(),
                client_io,
            )
            .await
            .unwrap_err();
        let rustls_err = err
            .get_ref()
            .and_then(|e| e.downcast_ref::<rustls::Error>())
            .expect("expected rustls ECH rejection error");
        match rustls_err {
            rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerRejectedEncryptedClientHello(Some(configs)),
            ) => {
                assert_eq!(configs.len(), 1);
            }
            other => panic!("unexpected error: {other:?}"),
        };
        let _ = server_task.await;

        // 2. Plain non-ECH TLS 1.3 client still connects seamlessly to the same server.
        let plain_client_cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(server_cfg);
        let connector = TlsConnector::from(Arc::new(plain_client_cfg));
        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some("secret.example.com"));
            let mut buf = [0u8; 2];
            tls.read_exact(&mut buf).await.unwrap();
            tls.write_all(&buf).await.unwrap();
        });
        let mut client_tls = connector
            .connect(
                ServerName::try_from("secret.example.com").unwrap(),
                client_io,
            )
            .await
            .unwrap();
        assert_eq!(client_tls.get_ref().1.ech_status(), EchStatus::NotOffered);
        client_tls.write_all(b"ok").await.unwrap();
        let mut out = [0u8; 2];
        client_tls.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ok");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn ech_graceful_rotation_accepts_previous_and_active_keys() {
        let old_kp = generate_keypair("outer.example.com", Some(21), Some(64)).unwrap();
        let new_kp = generate_keypair("outer.example.com", Some(22), Some(64)).unwrap();
        let server_ech = load_server_ech_with_previous(
            &new_kp.config_base64,
            &new_kp.private_key_base64,
            &[(&old_kp.config_base64, &old_kp.private_key_base64)],
        )
        .unwrap();
        assert_eq!(
            server_ech.retry_configs_bytes().as_ref(),
            parse_ech_config_list(&new_kp.config_base64)
                .unwrap()
                .as_slice()
        );

        let (certs, key, roots) = self_signed_server_and_roots(&["rotate.example.com"]);
        let mut server_cfg = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        let server_ech_slot = server_ech.clone();
        server_cfg.ech = Some(server_ech);
        let server_cfg = Arc::new(server_cfg);

        // Hot-swap to a third generation key in place (keeping `new_kp` as previous)
        // and confirm `server_cfg` immediately serves both without rebuilding listeners.
        let third_kp = generate_keypair("outer.example.com", Some(23), Some(64)).unwrap();
        let next_ech = load_server_ech_with_previous(
            &third_kp.config_base64,
            &third_kp.private_key_base64,
            &[(&new_kp.config_base64, &new_kp.private_key_base64)],
        )
        .unwrap();

        for (step, cfg_b64) in [
            (0, &old_kp.config_base64),
            (0, &new_kp.config_base64),
            (1, &new_kp.config_base64),
            (1, &third_kp.config_base64),
        ] {
            if step == 1 {
                server_ech_slot.replace_with(&next_ech);
                assert_eq!(
                    server_ech_slot.retry_configs_bytes().as_ref(),
                    parse_ech_config_list(&third_kp.config_base64)
                        .unwrap()
                        .as_slice()
                );
            }
            let client_ech = EchConfig::new(
                EchConfigListBytes::from(parse_ech_config_list(cfg_b64).unwrap()),
                aws_hpke::ALL_SUPPORTED_SUITES,
            )
            .unwrap();
            let client_cfg = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_ech(EchMode::Enable(client_ech))
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
            let (client_io, server_io) = tokio::io::duplex(32 * 1024);
            let acceptor = TlsAcceptor::from(server_cfg.clone());
            let connector = TlsConnector::from(Arc::new(client_cfg));
            let s = tokio::spawn(async move {
                let mut tls = acceptor.accept(server_io).await.unwrap();
                assert_eq!(tls.get_ref().1.server_name(), Some("rotate.example.com"));
                let mut b = [0u8; 2];
                tls.read_exact(&mut b).await.unwrap();
                tls.write_all(&b).await.unwrap();
            });
            let mut c = connector
                .connect(
                    ServerName::try_from("rotate.example.com").unwrap(),
                    client_io,
                )
                .await
                .unwrap();
            assert_eq!(c.get_ref().1.ech_status(), EchStatus::Accepted);
            c.write_all(b"hi").await.unwrap();
            let mut out = [0u8; 2];
            c.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"hi");
            s.await.unwrap();
        }
    }
}
