use super::*;
use tokio::{io::duplex, net::TcpListener, time::sleep};

fn configuration(port: u16) -> Reality {
    serde_json::from_value(serde_json::json!({
        "target":{"host":"127.0.0.1","port":port},
        "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        "server_names":["local.test"],"short_ids":[""]
    }))
    .unwrap()
}

struct LocalDialer;

impl RealityDialer for LocalDialer {
    fn dial_timeout(&self) -> Duration {
        Duration::from_secs(5)
    }

    fn resolve<'a>(
        &'a self,
        target: &'a Destination,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        Box::pin(async move {
            match &target.host {
                Host::Ip(ip) => Ok(vec![SocketAddr::new(*ip, target.port)]),
                Host::Domain(_) => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "test dialer only resolves IP literals",
                )),
            }
        })
    }

    fn dial_addresses<'a>(
        &'a self,
        addresses: &'a [SocketAddr],
    ) -> BoxFuture<'a, io::Result<TcpStream>> {
        Box::pin(async move {
            let Some(first) = addresses.first() else {
                return Err(io::Error::new(io::ErrorKind::NotFound, "empty addresses"));
            };
            TcpStream::connect(first).await
        })
    }
}

fn context() -> LocalDialer {
    LocalDialer
}

fn record(typ: u8, payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![typ, 3, 3];
    wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    wire.extend_from_slice(payload);
    wire
}

fn hello() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7; 32]);
    body.push(32);
    body.extend_from_slice(&[9; 32]);
    body.extend_from_slice(&[0x13, 1, 0]);
    let mut extensions = vec![0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32];
    extensions.extend_from_slice(&[5; 32]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut raw = vec![2, 0, (body.len() >> 8) as u8, body.len() as u8];
    raw.extend_from_slice(&body);
    raw
}

async fn sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

#[tokio::test]
async fn target_aggregate_without_ccs_and_buffered_empty_slot() {
    let raw = hello();
    let wire = [
        record(22, &raw),
        record(23, &[1; 600]),
        record(23, &[2; 40]),
    ]
    .concat();
    let (mut sender, mut reader) = duplex(4096);
    sender.write_all(&wire).await.unwrap();
    let mut capture = Capture::default();
    let (collected, plan) = timeout(
        Duration::from_millis(200),
        collect_template(&mut reader, &mut capture),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(collected, raw);
    assert_eq!(capture.bytes, wire);
    let description = format!("{plan:?}");
    assert!(description.contains("ccs_total: 0"));
    assert!(description.contains("encrypted: [605]"));
    assert!(description.contains("empty_app: Some(45)"));
}

#[tokio::test]
async fn target_separate_records_and_partial_optional_never_wait() {
    let raw = hello();
    let mut wire = record(22, &raw);
    wire.extend_from_slice(&record(20, &[1]));
    for length in [40, 200, 70, 60] {
        wire.extend_from_slice(&record(23, &vec![3; length]));
    }
    wire.extend_from_slice(&[23, 3, 3, 0, 100, 4, 4]);
    let (mut sender, mut reader) = duplex(4096);
    sender.write_all(&wire).await.unwrap();
    let mut capture = Capture::default();
    let (_, plan) = timeout(
        Duration::from_millis(200),
        collect_template(&mut reader, &mut capture),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(capture.bytes, wire);
    let description = format!("{plan:?}");
    assert!(description.contains("ccs_total: 6"));
    assert!(description.contains("encrypted: [45, 205, 75, 65]"));
    assert!(description.contains("empty_app: None"));
}

#[tokio::test]
async fn target_fragmented_sh_and_incompatible_records_retain_original_wire() {
    let raw = hello();
    let cases = [
        [record(22, &raw[..2]), record(22, &raw[2..])].concat(),
        [record(22, &raw), record(20, &[0])].concat(),
        [record(22, &raw), record(20, &[1, 1])].concat(),
        [record(22, &raw), record(21, &[2, 40])].concat(),
        [record(22, &raw), record(23, &[0; 16_402])].concat(),
    ];
    for wire in cases {
        let (mut sender, mut reader) = duplex(32_768);
        sender.write_all(&wire).await.unwrap();
        sender.shutdown().await.unwrap();
        let mut capture = Capture::default();
        assert!(collect_template(&mut reader, &mut capture).await.is_err());
        assert_eq!(capture.bytes, wire[..capture.bytes.len()]);
        assert!(capture.bytes.len() <= MAX_CAPTURE);
    }
}

#[tokio::test]
async fn target_capture_record_payload_count_and_total_limits() {
    let too_big = [22, 3, 3, 0x48, 1]; // 18433, before allocating its payload.
    let many = record(22, &[]).repeat(MAX_RECORDS + 1);
    for wire in [too_big.to_vec(), many] {
        let (mut sender, mut reader) = duplex(4096);
        sender.write_all(&wire).await.unwrap();
        let mut capture = Capture::default();
        assert!(collect_template(&mut reader, &mut capture).await.is_err());
        assert!(capture.bytes.len() <= MAX_CAPTURE);
        assert!(capture.records <= MAX_RECORDS);
    }
    let wire = record(23, &vec![0; MAX_PAYLOAD]).repeat(8);
    let (mut sender, mut reader) = duplex(MAX_CAPTURE * 2);
    sender.write_all(&wire).await.unwrap();
    let mut capture = Capture::default();
    for _ in 0..7 {
        capture.record(&mut reader).await.unwrap();
    }
    assert_eq!(
        capture.record(&mut reader).await.err().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(capture.bytes.len() <= MAX_CAPTURE);
}

#[test]
fn target_self_loop_guards_include_all_listeners_and_ip_aliases() {
    let listeners: Vec<SocketAddr> = ["192.0.2.1:443", "127.0.0.1:8443", "[::]:9443", "[::]:443"]
        .iter()
        .map(|v| v.parse().unwrap())
        .collect();
    let local_ips: Vec<IpAddr> = ["192.0.2.1", "198.51.100.2"]
        .iter()
        .map(|v| v.parse().unwrap())
        .collect();
    for address in [
        "192.0.2.1:443",
        "127.0.0.2:8443",
        "[::1]:8443",
        "[::ffff:127.0.0.2]:8443",
        "[::1]:9443",
        "127.0.0.1:443",
        "198.51.100.2:9443",
        "198.51.100.2:443",
        "0.0.0.0:9999",
        "[::]:9999",
        "[::ffff:0.0.0.0]:9999",
    ] {
        assert!(
            check_address_with_locals(address.parse().unwrap(), &listeners, &local_ips).is_err(),
            "{address} should be rejected"
        );
    }
    assert!(
        check_address_with_locals("127.0.0.2:8444".parse().unwrap(), &listeners, &local_ips)
            .is_ok()
    );
    // 通配监听 [::]:443 不应误拦外部公网目标（如 www.microsoft.com:443）。
    assert!(
        check_address_with_locals("192.0.2.2:443".parse().unwrap(), &listeners, &local_ips).is_ok()
    );
    assert!(
        check_address_with_locals("203.0.113.10:9443".parse().unwrap(), &listeners, &local_ips)
            .is_ok()
    );
}

#[tokio::test]
async fn target_connect_rejects_listener_before_sending_prefix() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = configuration(addr.port());
    assert_eq!(
        Target::connect(&config, &context(), &[addr], b"prefix")
            .await
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(
        timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn target_cancelled_partial_records_replay_once_and_half_close() {
    for partial in [vec![22, 3, 3], vec![22, 3, 3, 0, 20, 2, 0]] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = configuration(listener.local_addr().unwrap().port());
        // 默认业务路由为Reject；辅助固定目标不经过业务路由。
        let mut target = Target::connect(&config, &context(), &[], b"prefix")
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut prefix = [0; 6];
        peer.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"prefix");
        peer.write_all(&partial).await.unwrap();
        assert!(
            timeout(Duration::from_millis(20), target.template())
                .await
                .is_err()
        );
        assert_eq!(target.capture.bytes, partial);
        peer.write_all(b"rest").await.unwrap();
        let (mut user, client) = sockets().await;
        let peer_side = async {
            let mut uplink = Vec::new();
            peer.read_to_end(&mut uplink).await.unwrap();
            assert_eq!(uplink, b"body");
            peer.write_all(b"tail").await.unwrap();
            peer.shutdown().await.unwrap();
        };
        let user_side = async {
            user.write_all(b"body").await.unwrap();
            user.shutdown().await.unwrap();
            let mut downlink = Vec::new();
            user.read_to_end(&mut downlink).await.unwrap();
            assert_eq!(downlink, [partial.as_slice(), b"resttail"].concat());
        };
        timeout(Duration::from_secs(2), async {
            let (result, (), ()) =
                tokio::join!(target.fallback(client, &config), peer_side, user_side);
            result.unwrap();
        })
        .await
        .unwrap();
        assert!(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn target_template_error_and_direct_fallback_preserve_only_original_connection() {
    for collect in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = configuration(listener.local_addr().unwrap().port());
        let mut target = Target::connect(&config, &context(), &[], b"once")
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut prefix = [0; 4];
        peer.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"once");
        let response = record(21, &[2, 40]);
        peer.write_all(&response).await.unwrap();
        peer.shutdown().await.unwrap();
        if collect {
            assert!(target.template().await.is_err());
            assert_eq!(target.capture.bytes, response);
        }
        let (mut user, client) = sockets().await;
        user.shutdown().await.unwrap();
        let user_side = async {
            let mut bytes = Vec::new();
            user.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, response);
        };
        let (result, ()) = tokio::join!(target.fallback(client, &config), user_side);
        result.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn target_fallback_idle_and_total_deadlines_are_distinct() {
    let (stream, mut peer) = duplex(64);
    let (mut user, client) = duplex(64);
    let mut config = configuration(1);
    config.fallback_idle_timeout_ms = 25;
    config.fallback_max_duration_ms = 100;
    let began = Instant::now();
    assert_eq!(
        fallback_relay(
            tokio::io::split(client),
            tokio::io::split(stream),
            &[],
            &config
        )
        .await
        .unwrap_err()
        .kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(began.elapsed(), Duration::from_millis(25));
    let mut byte = [0];
    assert_eq!(user.read(&mut byte).await.unwrap(), 0);
    assert_eq!(peer.read(&mut byte).await.unwrap(), 0);

    let (stream, mut peer) = duplex(64);
    let (mut user, client) = duplex(64);
    let mut exchanges = 0;
    let user_side = async {
        let mut data = [0];
        loop {
            if user.write_all(&[1]).await.is_err() || user.read_exact(&mut data).await.is_err() {
                break;
            }
            assert_eq!(data, [1]);
            exchanges += 1;
            sleep(Duration::from_millis(5)).await;
        }
    };
    let peer_side = async {
        let mut data = [0];
        while peer.read_exact(&mut data).await.is_ok() {
            if peer.write_all(&data).await.is_err() {
                break;
            }
        }
    };
    let began = Instant::now();
    timeout(Duration::from_secs(2), async {
        let (result, (), ()) = tokio::join!(
            fallback_relay(
                tokio::io::split(client),
                tokio::io::split(stream),
                &[],
                &config
            ),
            user_side,
            peer_side
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    })
    .await
    .unwrap();
    assert!(exchanges >= 4);
    assert_eq!(began.elapsed(), Duration::from_millis(100));
}
