use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use boringtun::noise::Tunn;
use boringtun::x25519;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use crate::config::WireguardOptions;

use super::config::parse_interface_addresses;
use super::routing::source_allowed_for_peer;
use super::stack::{PeerSession, Stack};
use super::{WireguardConfig, WireguardPeerConfig};

fn options(private: &[u8; 32], public: &[u8; 32], address: &str) -> WireguardOptions {
    WireguardOptions {
        private_key: base64::engine::general_purpose::STANDARD.encode(private),
        peer_public_key: base64::engine::general_purpose::STANDARD.encode(public),
        preshared_key: None,
        address: vec![address.to_owned()],
        mtu: Some(1420),
        keepalive_secs: Some(5),
    }
}

fn public_of(secret: &[u8; 32]) -> [u8; 32] {
    x25519::PublicKey::from(&x25519::StaticSecret::from(*secret)).to_bytes()
}

#[tokio::test]
async fn udp_owner_drop_exits_driver_and_releases_outer_socket() {
    let config =
        WireguardConfig::parse(&options(&[9; 32], &public_of(&[7; 32]), "10.66.0.1/24")).unwrap();
    let stack = Stack::start(Arc::new(config), Some("127.0.0.1:9".parse().unwrap()), None)
        .await
        .unwrap();
    let address = stack.local_udp_addr().unwrap();
    let weak = Arc::downgrade(&stack);
    let session = super::super::tunnel_udp::Session::open(
        stack.clone(),
        "10.66.0.1".parse().unwrap(),
        "10.66.0.2:53".parse().unwrap(),
        1420,
    )
    .unwrap();
    drop(session);
    drop(stack);
    tokio::time::timeout(Duration::from_secs(2), async {
        while weak.strong_count() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    UdpSocket::bind(address)
        .await
        .expect("最后所有者丢弃后必须释放外层 UDP 端口");
}

#[tokio::test]
async fn wireguard_tcp_round_trip_over_loopback() {
    let peer_secret = [7u8; 32];
    let local_secret = [9u8; 32];
    let peer_public = public_of(&peer_secret);
    let local_public = public_of(&local_secret);
    let server_config =
        WireguardConfig::parse(&options(&peer_secret, &local_public, "10.66.0.2/24")).unwrap();
    let client_config =
        WireguardConfig::parse(&options(&local_secret, &peer_public, "10.66.0.1/24")).unwrap();
    let server = Stack::start(
        Arc::new(server_config),
        None,
        Some("127.0.0.1:0".parse().unwrap()),
    )
    .await
    .unwrap();
    let listener = server.listen_tcp(8080).unwrap();
    let server_task = {
        let server = Arc::clone(&server);
        tokio::spawn(async move {
            let mut stream = server.accept_tcp(listener).await.unwrap();
            let mut buffer = [0u8; 5];
            stream.read_exact(&mut buffer).await.unwrap();
            assert_eq!(&buffer, b"hello");
            stream.write_all(b"world").await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        })
    };
    let client = Stack::start(
        Arc::new(client_config),
        Some(server.local_udp_addr().unwrap()),
        None,
    )
    .await
    .unwrap();
    let mut stream = client
        .connect(SocketAddr::new("10.66.0.2".parse().unwrap(), 8080))
        .await
        .unwrap();
    stream.write_all(b"hello").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0u8; 5];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"world");
    let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
    drop(stream);
    drop(client);
    drop(server);
}

#[tokio::test]
async fn multi_peer_lpm_routes_to_specific_and_default_peers() {
    let local_secret = [11u8; 32];
    let spec_secret = [22u8; 32];
    let def_secret = [33u8; 32];
    let local_pub = public_of(&local_secret);
    let spec_pub = public_of(&spec_secret);
    let def_pub = public_of(&def_secret);

    // 两个独立 WireGuard 对端：分别负责 10.66.1.0/24（更长前缀）与 0.0.0.0/0（默认路由）。
    let spec_server = Stack::start(
        Arc::new(
            WireguardConfig::parse(&options(&spec_secret, &local_pub, "10.66.1.2/16")).unwrap(),
        ),
        None,
        Some("127.0.0.1:0".parse().unwrap()),
    )
    .await
    .unwrap();
    let def_server = Stack::start(
        Arc::new(
            WireguardConfig::parse(&options(&def_secret, &local_pub, "10.66.2.2/16")).unwrap(),
        ),
        None,
        Some("127.0.0.1:0".parse().unwrap()),
    )
    .await
    .unwrap();

    let spec_listener = spec_server.listen_tcp(8080).unwrap();
    let def_listener = def_server.listen_tcp(8080).unwrap();
    let spec_task = {
        let s = Arc::clone(&spec_server);
        tokio::spawn(async move {
            let mut stream = s.accept_tcp(spec_listener).await.unwrap();
            stream.write_all(b"specific").await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        })
    };
    let def_task = {
        let s = Arc::clone(&def_server);
        tokio::spawn(async move {
            let mut stream = s.accept_tcp(def_listener).await.unwrap();
            stream.write_all(b"default!").await.unwrap();
            stream.flush().await.unwrap();
            stream.shutdown().await.unwrap();
        })
    };

    let multi_config = WireguardConfig {
        private_key: local_secret,
        peers: vec![
            WireguardPeerConfig {
                endpoint: None,
                public_key: def_pub,
                preshared_key: None,
                allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
                keepalive: Some(5),
            },
            WireguardPeerConfig {
                endpoint: None,
                public_key: spec_pub,
                preshared_key: None,
                allowed_ips: vec!["10.66.1.0/24".parse().unwrap()],
                keepalive: Some(5),
            },
        ],
        addresses: parse_interface_addresses(&["10.66.0.1/16".into()]).unwrap(),
        mtu: 1420,
    };
    let client = Stack::start_peers(
        Arc::new(multi_config),
        vec![
            Some(def_server.local_udp_addr().unwrap()),
            Some(spec_server.local_udp_addr().unwrap()),
        ],
        None,
    )
    .await
    .unwrap();

    let mut s1 = client
        .connect(SocketAddr::new("10.66.1.2".parse().unwrap(), 8080))
        .await
        .unwrap();
    let mut buf1 = [0u8; 8];
    s1.read_exact(&mut buf1).await.unwrap();
    assert_eq!(
        &buf1, b"specific",
        "更长前缀 10.66.1.0/24 必须命中 spec_server"
    );

    let mut s2 = client
        .connect(SocketAddr::new("10.66.2.2".parse().unwrap(), 8080))
        .await
        .unwrap();
    let mut buf2 = [0u8; 8];
    s2.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"default!", "其余地址必须命中 0.0.0.0/0 默认 peer");

    let _ = tokio::time::timeout(Duration::from_secs(3), spec_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), def_task).await;
    drop((s1, s2, client, spec_server, def_server));
}

#[test]
fn cryptokey_source_acl_rejects_spoofed_peer_prefix() {
    let mk_peer = |secret: u8, cidrs: &[&str]| PeerSession {
        tunn: Tunn::new(
            x25519::StaticSecret::from([1u8; 32]),
            x25519::PublicKey::from(public_of(&[secret; 32])),
            None,
            None,
            u32::from(secret),
            None,
        ),
        endpoint: None,
        allowed_ips: cidrs.iter().map(|c| c.parse().unwrap()).collect(),
    };
    let peers = vec![mk_peer(2, &["0.0.0.0/0"]), mk_peer(3, &["10.66.1.0/24"])];
    // 构造一个源 IP 为 10.66.1.9 的 IPv4 头。
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[12..16].copy_from_slice(&[10, 66, 1, 9]);
    assert!(source_allowed_for_peer(&peers, 1, &pkt));
    assert!(
        !source_allowed_for_peer(&peers, 0, &pkt),
        "0.0.0.0/0 peer 不得冒充更长前缀 peer 的源 IP"
    );
}
