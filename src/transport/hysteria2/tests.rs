use super::*;
use crate::config::Config;

async fn loopback_quic_pair() -> (quinn::Endpoint, quinn::Endpoint, Connection, Connection) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
    let server_endpoint =
        quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = server_endpoint.local_addr().unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h3".to_vec()];
    let client_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_tls)).unwrap();
    let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(client_crypto)));

    let (server_conn, client_conn) = tokio::join!(
        async { server_endpoint.accept().await.unwrap().await.unwrap() },
        async {
            client_endpoint
                .connect(addr, "localhost")
                .unwrap()
                .await
                .unwrap()
        }
    );
    (server_endpoint, client_endpoint, server_conn, client_conn)
}

fn proxied_context(max_udp_targets: usize, udp_queue_bytes: usize) -> Arc<Context> {
    let value = serde_json::json!({
        "version": 2,
        "inbounds": [{"type": "socks5", "tag": "hy2", "listen": "127.0.0.1:0"}],
        "outbounds": [{"type": "socks5", "tag": "proxy", "endpoint": "127.0.0.1:1"}],
        "route": {"default": "proxy"},
        "limits": {
            "max_udp_targets": max_udp_targets,
            "max_udp_associations": 1,
            "udp_queue_bytes": udp_queue_bytes,
            "udp_queue_packets": 4
        }
    });
    Arc::new(Context::new(&Config::from_json(&value.to_string()).unwrap()).unwrap())
}

#[tokio::test]
async fn proxied_udp_full_queue_drops_without_blocking() {
    let (server_ep, client_ep, server_conn, client_conn) = loopback_quic_pair().await;
    let ctx = proxied_context(4, 64);
    let target: Target = "198.51.100.1:53".parse::<SocketAddr>().unwrap().into();
    let _outer_slot = ctx.udp_slots.clone().try_acquire_owned().unwrap();
    let _outer_gauge = ctx.stats.enter(Gauge::Udp);

    let (tx, _rx) = mpsc::channel::<crate::udp::QueuedUplink>(1);
    let holder = tokio::spawn(async {
        std::future::pending::<()>().await;
    });
    let fill_permit = ctx.udp_bytes.clone().try_acquire_many_owned(4).unwrap();
    tx.try_send(crate::udp::QueuedUplink::from_reserved(
        vec![1, 2, 3, 4],
        fill_permit,
    ))
    .unwrap();

    let mut mappings = HashMap::new();
    mappings.insert(
        target.clone(),
        UdpMapping::Proxied {
            outgoing: tx,
            reader: holder.abort_handle(),
        },
    );
    let mut route_cache = HashMap::new();
    let mut tasks = JoinSet::new();
    let activity = Arc::new(Mutex::new(Instant::now()));
    let packet_id = Arc::new(AtomicU16::new(0));
    let dropped_before = ctx.stats.snapshot().dropped;

    let packet = QueuedPacket::reserve(&ctx, target, b"drop".to_vec()).unwrap();
    assert_eq!(ctx.udp_bytes.available_permits(), 56);

    timeout(
        Duration::from_millis(200),
        forward_to(
            UdpForwardCtx {
                connection: &server_conn,
                ctx: &ctx,
                tag: "hy2",
                traffic: &None,
                session_id: 1,
                packet_id: &packet_id,
                activity: &activity,
            },
            &mut mappings,
            &mut route_cache,
            &mut tasks,
            packet,
        ),
    )
    .await
    .expect("满队时 forward_to 绝不得阻塞")
    .expect("满队丢包应干净返回 Ok(())");
    assert_eq!(ctx.stats.snapshot().dropped, dropped_before + 1);
    assert_eq!(
        ctx.udp_bytes.available_permits(),
        60,
        "满队丢弃后必须归还该包已预约的字节额度"
    );
    assert_eq!(ctx.udp_slots.available_permits(), 0);
    assert_eq!(ctx.stats.snapshot().udp_associations, 1);

    holder.abort();
    drop(_rx);
    tasks.abort_all();
    server_conn.close(VarInt::from_u32(0), b"");
    client_conn.close(VarInt::from_u32(0), b"");
    server_ep.close(VarInt::from_u32(0), b"");
    client_ep.close(VarInt::from_u32(0), b"");
}

#[tokio::test]
async fn proxied_udp_dead_mapping_is_cleaned_and_rebuilt() {
    let (server_ep, client_ep, server_conn, client_conn) = loopback_quic_pair().await;
    let ctx = proxied_context(1, 64);
    let target_a: Target = "198.51.100.10:53".parse::<SocketAddr>().unwrap().into();
    let target_b: Target = "198.51.100.20:53".parse::<SocketAddr>().unwrap().into();
    let _outer_slot = ctx.udp_slots.clone().try_acquire_owned().unwrap();
    let _outer_gauge = ctx.stats.enter(Gauge::Udp);

    // 预置一个已关闭且任务结束的死映射，占满 max_udp_targets=1。
    let (dead_tx, dead_rx) = mpsc::channel::<crate::udp::QueuedUplink>(1);
    drop(dead_rx);
    let finished = tokio::spawn(async {});
    let finished_handle = finished.abort_handle();
    let _ = finished.await;

    let mut mappings = HashMap::new();
    mappings.insert(
        target_a.clone(),
        UdpMapping::Proxied {
            outgoing: dead_tx,
            reader: finished_handle,
        },
    );
    let mut route_cache = HashMap::new();
    let mut tasks = JoinSet::new();
    let activity = Arc::new(Mutex::new(Instant::now()));
    let packet_id = Arc::new(AtomicU16::new(0));

    // 转发到 target_b：必须先清理死映射 target_a，否则会误触 max_udp_targets。
    let packet_b1 = QueuedPacket::reserve(&ctx, target_b.clone(), b"abc".to_vec()).unwrap();
    forward_to(
        UdpForwardCtx {
            connection: &server_conn,
            ctx: &ctx,
            tag: "hy2",
            traffic: &None,
            session_id: 1,
            packet_id: &packet_id,
            activity: &activity,
        },
        &mut mappings,
        &mut route_cache,
        &mut tasks,
        packet_b1,
    )
    .await
    .expect("死映射清理后应允许为新目标建立代理映射");
    assert!(!mappings.contains_key(&target_a));
    assert!(mappings.contains_key(&target_b));
    assert_eq!(ctx.udp_slots.available_permits(), 0);
    assert_eq!(ctx.stats.snapshot().udp_associations, 1);

    // 让 target_b 的映射失效，再向同一 target_b 发包，应自动清理并重建。
    if let Some(UdpMapping::Proxied { reader, .. }) = mappings.remove(&target_b) {
        reader.abort();
    }
    let (dead_b_tx, dead_b_rx) = mpsc::channel::<crate::udp::QueuedUplink>(1);
    drop(dead_b_rx);
    let still_running = tokio::spawn(async {
        std::future::pending::<()>().await;
    });
    let still_running_handle = still_running.abort_handle();
    mappings.insert(
        target_b.clone(),
        UdpMapping::Proxied {
            outgoing: dead_b_tx,
            reader: still_running_handle.clone(),
        },
    );
    let packet_b2 = QueuedPacket::reserve(&ctx, target_b.clone(), b"defg".to_vec()).unwrap();
    forward_to(
        UdpForwardCtx {
            connection: &server_conn,
            ctx: &ctx,
            tag: "hy2",
            traffic: &None,
            session_id: 1,
            packet_id: &packet_id,
            activity: &activity,
        },
        &mut mappings,
        &mut route_cache,
        &mut tasks,
        packet_b2,
    )
    .await
    .expect("失效映射应自动重建而不是永久 BrokenPipe");
    assert!(
        matches!(
            mappings.get(&target_b),
            Some(UdpMapping::Proxied { outgoing, reader })
                if !outgoing.is_closed() && !reader.is_finished()
        ),
        "重建后的映射必须处于存活状态"
    );
    // 旧 reader 任务在清理时被 abort。
    let _ = still_running.await;

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    server_conn.close(VarInt::from_u32(0), b"");
    client_conn.close(VarInt::from_u32(0), b"");
    server_ep.close(VarInt::from_u32(0), b"");
    client_ep.close(VarInt::from_u32(0), b"");
}

#[tokio::test]
async fn run_connection_drains_existing_stream_on_stop() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (server_ep, client_ep, server_conn, client_conn) = loopback_quic_pair().await;
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut socket, _) = echo_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = socket.read(&mut buf).await.unwrap();
        socket.write_all(&buf[..n]).await.unwrap();
    });

    let value = serde_json::json!({
        "version": 2,
        "inbounds": [{"type": "socks5", "tag": "hy2", "listen": "127.0.0.1:0"}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"default": "direct"},
        "limits": {
            "handshake_timeout_ms": 2_000,
            "shutdown_timeout_ms": 2_000
        }
    });
    let ctx = Arc::new(Context::new(&Config::from_json(&value.to_string()).unwrap()).unwrap());
    let shared = crate::forward::SharedContext::new();
    let options = Arc::new(
        Options::with_bandwidth(
            "hy2".to_owned(),
            &[User {
                name: "u".to_owned(),
                password: "p".to_owned(),
            }],
            None,
            None,
            true,
            Bandwidth::default(),
            false,
            Duration::from_secs(30),
        )
        .unwrap(),
    );
    let stop = CancellationToken::new();
    let force = CancellationToken::new();

    let server_conn_task = server_conn.clone();
    let conn_task = tokio::spawn(run_connection_owned(
        server_conn_task,
        options,
        ctx,
        shared,
        stop.clone(),
        force,
    ));

    let (mut send, mut recv) = client_conn.open_bi().await.unwrap();
    let req = wire::encode_tcp_request(&echo_addr.to_string(), &[]).unwrap();
    send.write_all(&req).await.unwrap();
    let mut resp_buf = Vec::new();
    let mut chunk = [0u8; 64];
    let (ok, msg) = loop {
        let n = recv.read(&mut chunk).await.unwrap().unwrap();
        resp_buf.extend_from_slice(&chunk[..n]);
        match wire::decode_tcp_response(&resp_buf) {
            Ok(parsed) => break parsed,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => continue,
            Err(error) => panic!("解码 TCP 响应失败: {error}"),
        }
    };
    assert!(ok, "TCP 代理请求应成功建立: {msg}");

    // 触发优雅停机：存量流应继续完成收发并自然排空，不能被立即 abort。
    stop.cancel();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !conn_task.is_finished(),
        "优雅停机期间存在活跃流时不应立即结束连接任务"
    );
    send.write_all(b"drain-ok").await.unwrap();
    send.finish().unwrap();
    let echoed = recv.read_to_end(64).await.unwrap();
    assert_eq!(echoed, b"drain-ok");

    let result = timeout(Duration::from_secs(1), conn_task)
        .await
        .expect("存量流结束后 run_connection 应立即完成排空")
        .unwrap();
    assert!(result.is_ok());

    let _ = echo_task.await;
    server_conn.close(VarInt::from_u32(0), b"");
    client_conn.close(VarInt::from_u32(0), b"");
    server_ep.close(VarInt::from_u32(0), b"");
    client_ep.close(VarInt::from_u32(0), b"");
}

async fn run_connection_owned(
    connection: Connection,
    options: Arc<Options>,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    run_connection(&connection, options, ctx, shared, stop, force, None).await
}
