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
    let cert =
        generate_simple_self_signed(domains.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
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
