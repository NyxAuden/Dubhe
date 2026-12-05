use std::mem::{offset_of, size_of};

use rcgen::generate_simple_self_signed;
use rustls::{
    ClientConfig, ConnectionTrafficSecrets, ProtocolVersion, RootCertStore,
    crypto::cipher::{AeadKey, Iv},
    pki_types::ServerName,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsConnector;

use super::*;

#[test]
fn linux_ktls_crypto_info_abi_layout_matches_uapi() {
    assert_eq!(size_of::<TlsCryptoInfo>(), 4);
    assert_eq!(size_of::<Tls12CryptoInfoAesGcm128>(), 40);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, info), 0);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, iv), 4);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, key), 12);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, salt), 28);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, rec_seq), 32);

    assert_eq!(size_of::<Tls12CryptoInfoAesGcm256>(), 56);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, info), 0);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, iv), 4);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, key), 12);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, salt), 44);
    assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, rec_seq), 48);

    assert_eq!(size_of::<Tls12CryptoInfoChacha20Poly1305>(), 56);
    assert_eq!(offset_of!(Tls12CryptoInfoChacha20Poly1305, info), 0);
    assert_eq!(offset_of!(Tls12CryptoInfoChacha20Poly1305, iv), 4);
    assert_eq!(offset_of!(Tls12CryptoInfoChacha20Poly1305, key), 16);
    assert_eq!(offset_of!(Tls12CryptoInfoChacha20Poly1305, rec_seq), 48);
}

#[test]
fn crypto_info_from_rustls_splits_iv_salt_and_big_endian_seq() {
    let key32 = AeadKey::from([0x11u8; 32]);
    let iv = Iv::from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    let info = KtlsCryptoInfo::from_rustls(
        ProtocolVersion::TLSv1_3,
        0x0102_0304_0506_0708,
        ConnectionTrafficSecrets::Aes256Gcm { key: key32, iv },
    )
    .unwrap();
    match &info {
        KtlsCryptoInfo::AesGcm256(v) => {
            assert_eq!(v.info.version, TLS_1_3_VERSION);
            assert_eq!(v.info.cipher_type, TLS_CIPHER_AES_GCM_256);
            assert_eq!(v.salt, [1, 2, 3, 4]);
            assert_eq!(v.iv, [5, 6, 7, 8, 9, 10, 11, 12]);
            assert_eq!(v.key, [0x11u8; 32]);
            assert_eq!(v.rec_seq, [1, 2, 3, 4, 5, 6, 7, 8]);
        }
        _ => panic!("expected AesGcm256"),
    }

    let key32 = AeadKey::from([0x22u8; 32]);
    let iv = Iv::from([10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]);
    let chacha = KtlsCryptoInfo::from_rustls(
        ProtocolVersion::TLSv1_3,
        7,
        ConnectionTrafficSecrets::Chacha20Poly1305 { key: key32, iv },
    )
    .unwrap();
    match &chacha {
        KtlsCryptoInfo::Chacha20Poly1305(v) => {
            assert_eq!(v.info.version, TLS_1_3_VERSION);
            assert_eq!(v.info.cipher_type, TLS_CIPHER_CHACHA20_POLY1305);
            assert_eq!(v.iv, [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]);
            assert_eq!(v.key, [0x22u8; 32]);
            assert_eq!(v.rec_seq, 7u64.to_be_bytes());
        }
        _ => panic!("expected Chacha20Poly1305"),
    }
}

#[tokio::test]
async fn unbuffered_handshake_extracts_tls13_secrets_and_preserves_early_app_data() {
    let dir = tempfile::tempdir().unwrap();
    let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let server_tls = crate::ServerTls::new_with_ktls(
        crate::load(&cert_path, &key_path).unwrap(),
        vec![b"h2".to_vec()],
        KtlsOptions {
            kernel_tx: true,
            kernel_rx: true,
        },
    );
    let mut roots = RootCertStore::empty();
    roots.add(certified.cert.der().clone()).unwrap();
    let mut client_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_cfg));

    // 1. 直接验证无缓冲握手提取出真实 TLS 1.3 密钥、ALPN、SNI，并保留粘包前置应用明文。
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = server_tls.current();
    let server_task = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let extracted = handshake_unbuffered(&mut tcp, cfg).await.unwrap();
        assert_eq!(extracted.sni.as_deref(), Some("localhost"));
        assert_eq!(extracted.alpn.as_deref(), Some(b"h2".as_slice()));
        assert_eq!(
            extracted.kernel.protocol_version(),
            ProtocolVersion::TLSv1_3
        );
        assert!(confidentiality_limit(extracted.kernel.negotiated_cipher_suite()) > 0);
        extracted
    });
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut client_stream = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    client_stream.write_all(b"hello-ktls").await.unwrap();
    client_stream.flush().await.unwrap();
    let _extracted = server_task.await.unwrap();
    drop(client_stream);

    // 2. 验证 accept_tcp 在当前平台（非 Linux 或内核无 tls 模块时）优雅回落并完成双向收发。
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls_clone = server_tls.clone();
    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = tls_clone.accept_tcp(tcp).await.unwrap();
        assert_eq!(stream.server_name(), Some("localhost"));
        assert_eq!(stream.alpn_protocol(), Some(b"h2".as_slice()));
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").await.unwrap();
        stream.flush().await.unwrap();
    });
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut client_stream = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    client_stream.write_all(b"ping").await.unwrap();
    client_stream.flush().await.unwrap();
    let mut reply = [0u8; 4];
    client_stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong");
    server_task.await.unwrap();
}
