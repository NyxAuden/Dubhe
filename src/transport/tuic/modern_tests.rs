use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use quinn::{
    ClientConfig as QuinnClientConfig, Endpoint, IdleTimeout, TransportConfig,
    crypto::rustls::QuicClientConfig,
};
use rcgen::generate_simple_self_signed;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
};
use tokio::time::timeout;

use super::{CongestionControl, ZeroRtt};

#[test]
fn congestion_control_parsing_is_explicit() {
    assert_eq!(
        CongestionControl::parse("cubic").unwrap(),
        CongestionControl::Cubic
    );
    assert_eq!(
        CongestionControl::parse("new_reno").unwrap(),
        CongestionControl::NewReno
    );
    assert_eq!(
        CongestionControl::parse("new-reno").unwrap(),
        CongestionControl::NewReno
    );
    assert_eq!(
        CongestionControl::parse("bbr").unwrap(),
        CongestionControl::Bbr(quinn_proto::congestion::BbrProfile::Standard)
    );
    assert_eq!(
        CongestionControl::parse_with_profile("bbr", Some("conservative")).unwrap(),
        CongestionControl::Bbr(quinn_proto::congestion::BbrProfile::Conservative)
    );
    assert_eq!(
        CongestionControl::parse_with_profile("bbr", Some("aggressive")).unwrap(),
        CongestionControl::Bbr(quinn_proto::congestion::BbrProfile::Aggressive)
    );
    assert!(CongestionControl::parse_with_profile("cubic", Some("aggressive")).is_err());
    assert!(CongestionControl::parse_with_profile("bbr", Some("turbo")).is_err());
    assert_eq!(CongestionControl::default(), CongestionControl::Cubic);
    assert_eq!(
        CongestionControl::Bbr(quinn_proto::congestion::BbrProfile::Standard).as_str(),
        "bbr"
    );
    for invalid in ["", "reno", "BBR", "cubic "] {
        assert!(CongestionControl::parse(invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn all_congestion_controllers_apply_to_transport_config() {
    // quinn 0.11.19 同时提供 Cubic/NewReno/BBR；这里验证所有算法与 BBR 档位都能写入
    // TransportConfig，且三个 BBR 档位具备区分化的增益参数。
    use quinn_proto::congestion::BbrProfile;
    assert!(
        BbrProfile::Conservative.probe_bw_cwnd_gain() < BbrProfile::Standard.probe_bw_cwnd_gain()
    );
    assert!(
        BbrProfile::Standard.probe_bw_cwnd_gain() < BbrProfile::Aggressive.probe_bw_cwnd_gain()
    );
    assert!(BbrProfile::Conservative.pacing_gains()[0] < BbrProfile::Standard.pacing_gains()[0]);
    assert!(BbrProfile::Standard.pacing_gains()[0] < BbrProfile::Aggressive.pacing_gains()[0]);
    for algorithm in [
        CongestionControl::Cubic,
        CongestionControl::NewReno,
        CongestionControl::Bbr(BbrProfile::Conservative),
        CongestionControl::Bbr(BbrProfile::Standard),
        CongestionControl::Bbr(BbrProfile::Aggressive),
    ] {
        let mut transport = TransportConfig::default();
        algorithm.apply(&mut transport);
    }
}

#[test]
fn zero_rtt_uses_only_quic_legal_early_data_sizes() {
    assert_eq!(ZeroRtt::default(), ZeroRtt::Disabled);
    assert_eq!(ZeroRtt::Disabled.max_early_data_size(), 0);
    assert_eq!(ZeroRtt::Enabled.max_early_data_size(), u32::MAX);
    assert!(!ZeroRtt::Disabled.is_enabled());
    assert!(ZeroRtt::Enabled.is_enabled());
    assert_eq!(ZeroRtt::parse("false").unwrap(), ZeroRtt::Disabled);
    assert_eq!(ZeroRtt::parse("true").unwrap(), ZeroRtt::Enabled);
    assert!(ZeroRtt::parse("maybe").is_err());
}

fn server_tls() -> (Arc<rustls::ServerConfig>, CertificateDer<'static>) {
    let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let certificate = certified.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.clone()], key)
    .unwrap();
    // 与生产路径一致：0-RTT 的开关只由 ZeroRtt 策略决定。
    config.max_early_data_size = 0;
    (Arc::new(config), certificate)
}

fn client_config(certificate: CertificateDer<'static>) -> QuinnClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut tls = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    // QUIC 客户端必须显式开启早期数据；默认 Resumption 是内存缓存。
    tls.enable_early_data = true;
    tls.alpn_protocols.clear();
    let crypto = QuicClientConfig::try_from(Arc::new(tls)).unwrap();
    let mut config = QuinnClientConfig::new(Arc::new(crypto));
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(IdleTimeout::try_from(Duration::from_secs(5)).unwrap()));
    config.transport_config(Arc::new(transport));
    config
}

fn test_options(zero_rtt: ZeroRtt, congestion_control: CongestionControl) -> super::super::Options {
    super::super::Options {
        tag: "tuic-test".into(),
        users: vec![super::super::Credential {
            name: "u".into(),
            uuid: [0x11; 16],
            password: "password".into(),
        }],
        alpn: Vec::new(),
        heartbeat: Duration::from_secs(10),
        auth_timeout: Duration::from_secs(3),
        idle_timeout: Duration::from_secs(30),
        handshake_timeout: Duration::from_secs(3),
        max_connections: 8,
        max_handshakes: 8,
        max_streams: 16,
        stream_receive_window: 64 * 1024,
        connection_receive_window: 1024 * 1024,
        datagram_receive_buffer: 1024 * 1024,
        max_udp_sessions: 8,
        max_udp_targets: 8,
        udp_idle_timeout: Duration::from_secs(30),
        max_udp_payload: 65507,
        congestion_control,
        zero_rtt,
    }
}

/// 本机 QUIC 回环：证明 `prepare` 写入的 TLS 配置确实允许客户端使用 0-RTT，
/// 且服务端在等待完整握手后仍能收到 0-RTT 早期单向上行流。不访问公网。
#[tokio::test]
async fn zero_rtt_loopback_delivers_early_streams() {
    let (tls, certificate) = server_tls();
    let prepared = super::super::prepare(
        test_options(
            ZeroRtt::Enabled,
            CongestionControl::Bbr(quinn_proto::congestion::BbrProfile::Standard),
        ),
        tls,
    )
    .unwrap();
    let server = Endpoint::server(
        prepared.server.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let address = server.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut received = Vec::new();
        let mut connections = Vec::new();
        for _ in 0..2 {
            let incoming = timeout(Duration::from_secs(3), server.accept())
                .await
                .expect("等待连接超时")
                .unwrap();
            // 与生产 `serve` 相同：等待完整握手后再接受流。0-RTT 早期流由
            // quinn 缓冲并在握手完成后交付，不能被丢弃。
            let connection = incoming.accept().unwrap().await.unwrap();
            let mut stream = timeout(Duration::from_secs(3), connection.accept_uni())
                .await
                .expect("等待单向流超时")
                .unwrap();
            // "warm1" 与 "early" 都是 5 字节；用 read_exact 避免 quinn 固有
            // `RecvStream::read`（返回 Option<usize>）与 tokio 扩展方法的歧义。
            let mut payload = [0u8; 5];
            timeout(Duration::from_secs(3), stream.read_exact(&mut payload))
                .await
                .expect("读取单向流超时")
                .unwrap();
            received.push(payload.to_vec());
            connections.push(connection);
        }
        received
    });

    let mut client_endpoint =
        Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    client_endpoint.set_default_client_config(client_config(certificate));

    // 第一次完整握手，获取 NewSessionTicket；票据由 rustls 在握手后异步下发。
    let first = timeout(
        Duration::from_secs(3),
        client_endpoint.connect(address, "localhost").unwrap(),
    )
    .await
    .expect("首次握手超时")
    .expect("首次握手失败");
    let mut warmup = first.open_uni().await.unwrap();
    warmup.write_all(b"warm1").await.unwrap();
    warmup.finish().unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    first.close(0u32.into(), b"");
    drop(warmup);
    drop(first);

    // 第二次连接必须能拿到 0-RTT 密钥；失败即说明服务端没有真正接受 0-RTT。
    let (second, established) = timeout(Duration::from_secs(3), async {
        client_endpoint
            .connect(address, "localhost")
            .unwrap()
            .into_0rtt()
            .map_err(|_| ())
    })
    .await
    .expect("0-RTT 连接超时")
    .expect("服务端未提供 0-RTT 密钥");
    let mut early = second.open_uni().await.expect("0-RTT 打开流失败");
    early.write_all(b"early").await.unwrap();
    early.finish().unwrap();
    let accepted = timeout(Duration::from_secs(3), established)
        .await
        .expect("0-RTT 握手确认超时");
    assert!(accepted, "服务端拒绝了 0-RTT");

    let received = timeout(Duration::from_secs(3), server_task)
        .await
        .expect("服务端任务超时")
        .unwrap();
    assert_eq!(received[0].as_slice(), b"warm1");
    assert_eq!(
        received[1].as_slice(),
        b"early",
        "服务端等待握手完成后仍必须收到 0-RTT 早期流"
    );

    second.close(0u32.into(), b"");
    drop(client_endpoint);
}

/// rustls 只对有状态会话存储接受 0-RTT；配置不满足时 `prepare` 必须失败，
/// 不能“开启成功但永远不生效”。
#[test]
fn zero_rtt_requires_stateful_resumption() {
    let (tls, _) = server_tls();
    let mut config = (*tls).clone();
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    let prepared = super::super::prepare(
        test_options(ZeroRtt::Enabled, CongestionControl::Cubic),
        Arc::new(config),
    );
    assert!(prepared.is_err(), "无状态会话存储必须拒绝启用 0-RTT");
}

/// 默认关闭时应 fail-closed：即使客户端开启了 early_data 并缓存了票据，
/// 服务端票据也不会授予 0-RTT 能力，`into_0rtt` 必须失败而不是悄悄降级为
/// “发送了但被丢弃”。
#[tokio::test]
async fn zero_rtt_disabled_denies_client_early_data() {
    let (tls, certificate) = server_tls();
    let prepared = super::super::prepare(
        test_options(ZeroRtt::Disabled, CongestionControl::Cubic),
        tls,
    )
    .unwrap();
    let server = Endpoint::server(
        prepared.server.clone(),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let address = server.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let incoming = timeout(Duration::from_secs(3), server.accept())
            .await
            .expect("等待连接超时")
            .unwrap();
        let connection = incoming.accept().unwrap().await.unwrap();
        let mut stream = timeout(Duration::from_secs(3), connection.accept_uni())
            .await
            .expect("等待单向流超时")
            .unwrap();
        let mut payload = [0u8; 5];
        let _ = stream.read_exact(&mut payload).await;
        // 保持连接存活，让客户端有时间接收 NewSessionTicket。
        tokio::time::sleep(Duration::from_millis(600)).await;
    });

    let mut client_endpoint =
        Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    client_endpoint.set_default_client_config(client_config(certificate));
    let first = timeout(
        Duration::from_secs(3),
        client_endpoint.connect(address, "localhost").unwrap(),
    )
    .await
    .expect("首次握手超时")
    .expect("首次握手失败");
    let mut stream = first.open_uni().await.unwrap();
    stream.write_all(b"warm1").await.unwrap();
    stream.finish().unwrap();
    tokio::time::sleep(Duration::from_millis(400)).await;
    first.close(0u32.into(), b"");
    drop(first);

    let early = client_endpoint
        .connect(address, "localhost")
        .unwrap()
        .into_0rtt();
    assert!(
        early.is_err(),
        "服务端关闭 0-RTT 时客户端不得获得早期数据能力"
    );

    server_task.abort();
    drop(client_endpoint);
}
