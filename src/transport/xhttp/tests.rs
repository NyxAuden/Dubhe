use super::*;

#[tokio::test(start_paused = true)]
async fn paired_auth_releases_upload_permit_before_upload_is_polled_again() {
    let xhttp = serde_json::from_str(r#"{"path":"/x"}"#).unwrap();
    let pool = Pool::new(
        &xhttp,
        &Limits::default(),
        Arc::new(Semaphore::new(4)),
        Arc::default(),
    );
    let lane = pool.open("upload".into()).unwrap();
    let slots = Arc::new(Semaphore::new(1));
    let auth = AuthSlot::new(crate::admission::HandshakePermits::new(
        slots.clone().try_acquire_owned().unwrap(),
        None,
    ));
    let deadline = Instant::now() + Duration::from_millis(100);
    assert!(lane.attach_upload(&auth));
    let upload = drive_upload(&lane, deadline, std::future::pending());
    tokio::pin!(upload);
    assert!(std::future::poll_fn(|cx| Poll::Ready(upload.as_mut().poll(cx).is_pending())).await);
    tokio::time::advance(Duration::from_millis(99)).await;
    lane.finish_auth();
    tokio::time::advance(Duration::from_millis(2)).await;
    // 模拟连接驱动先到期检查，上传任务未再次轮询。
    assert!(Instant::now() >= deadline);
    assert!(!auth.pending());
    assert_eq!(slots.available_permits(), 1);
    assert!(std::future::poll_fn(|cx| Poll::Ready(upload.as_mut().poll(cx).is_pending())).await);
}

#[tokio::test]
async fn packet_budget_is_charged_before_buffering_and_returned_on_consumption() {
    let xhttp: Xhttp = serde_json::from_str(r#"{"path":"/x"}"#).unwrap();
    let budget = Arc::new(Semaphore::new(4));
    let pool = Pool::new(&xhttp, &Limits::default(), budget.clone(), Arc::default());
    let lane = pool.open("queue".into()).unwrap();
    let mut reader = ChannelReader::new(lane.take_reader().unwrap(), &lane);
    let mut rejected = PacketBody::new(&budget, &xhttp, &HeaderMap::new()).unwrap();
    assert!(rejected.append(&b"12345"[..]).is_err());
    assert_eq!(rejected.chunk.0.capacity(), 0);
    drop(rejected);
    let mut accepted = PacketBody::new(&budget, &xhttp, &HeaderMap::new()).unwrap();
    accepted.append(&b"data"[..]).unwrap();
    assert_eq!(budget.available_permits(), 0);
    lane.push_seq(0, accepted.chunk, accepted.limit, None)
        .await
        .unwrap();
    let mut data = [0; 4];
    reader.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"data");
    assert_eq!(budget.available_permits(), 4);
}

#[tokio::test]
async fn cancelling_downlink_removes_session_and_pending_bytes() {
    let xhttp: Xhttp = serde_json::from_str(r#"{"path":"/x"}"#).unwrap();
    let budget = Arc::new(Semaphore::new(4));
    let pool = Pool::new(&xhttp, &Limits::default(), budget.clone(), Arc::default());
    let lane = pool.open("cancelled".into()).unwrap();
    lane.push_seq(1, (b"data".to_vec(), reserve(&budget, 4).unwrap()), 4, None)
        .await
        .unwrap();
    let guard = lane.claim(&pool).unwrap();
    drop(guard);
    assert!(pool.get("cancelled").is_none());
    assert_eq!(budget.available_permits(), 4);
}

#[tokio::test]
async fn cancelling_packet_waiting_to_enqueue_does_not_consume_sequence() {
    let xhttp: Xhttp = serde_json::from_str(r#"{"path":"/x","sc_max_buffered_posts":1}"#).unwrap();
    let budget = Arc::new(Semaphore::new(4));
    let pool = Pool::new(&xhttp, &Limits::default(), budget.clone(), Arc::default());
    let lane = pool.open("waiting".into()).unwrap();
    let packet = |byte| (vec![byte], reserve(&budget, 1).unwrap());
    lane.push_seq(0, packet(b'a'), 4, None).await.unwrap();
    {
        let push = lane.push_seq(1, packet(b'x'), 4, None);
        tokio::pin!(push);
        assert!(std::future::poll_fn(|cx| Poll::Ready(push.as_mut().poll(cx).is_pending())).await);
    }
    assert_eq!(budget.available_permits(), 3);
    let mut reader = ChannelReader::new(lane.take_reader().unwrap(), &lane);
    assert_eq!(reader.read_u8().await.unwrap(), b'a');
    lane.push_seq(1, packet(b'b'), 4, None).await.unwrap();
    assert_eq!(reader.read_u8().await.unwrap(), b'b');
    assert_eq!(budget.available_permits(), 4);
}

#[tokio::test(start_paused = true)]
async fn cancelling_partial_enqueue_reclaims_unpaired_session() {
    let xhttp: Xhttp = serde_json::from_value(serde_json::json!({
        "path": "/x", "sc_max_buffered_posts": 1, "session_ttl_ms": 30_000
    }))
    .unwrap();
    let budget = Arc::new(Semaphore::new(4));
    let limits = Limits {
        max_xhttp_sessions: 1,
        ..Limits::default()
    };
    let pool = Pool::new(&xhttp, &limits, budget.clone(), Arc::default());
    let lane = pool.open("unpaired".into()).unwrap();
    let packet = |byte| (vec![byte], reserve(&budget, 1).unwrap());
    lane.push_seq(1, packet(b'b'), 4, None).await.unwrap();
    {
        let push = lane.push_seq(0, packet(b'a'), 4, None);
        tokio::pin!(push);
        assert!(std::future::poll_fn(|cx| Poll::Ready(push.as_mut().poll(cx).is_pending())).await);
        assert_eq!(crate::sync::locked(&lane.state).next_seq, 1);
    }
    assert_eq!(budget.available_permits(), 4);
    drop(lane);
    timeout(Duration::from_millis(500), async {
        while pool.get("unpaired").is_some() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("未配对的已关闭会话不能继续占用名额");
    assert!(pool.open("replacement".into()).is_ok());
}

#[tokio::test]
async fn failed_packet_enqueue_ends_paired_downlink() {
    let id = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let config = crate::config::Config::from_json(
        &include_str!("../../../examples/vless-xhttp.json")
            .replace("REPLACE_WITH_A_RANDOM_VLESS_XHTTP_UUID_BEFORE_USE", id),
    )
    .unwrap();
    let inbound = &config.inbounds[0];
    let ctx = Arc::new(Context::new(&config).unwrap());
    let mut xhttp = xhttp_config(inbound).unwrap().clone();
    xhttp.sc_max_buffered_posts = 1;
    let budget = Arc::new(Semaphore::new(128));
    let limits = Limits {
        max_xhttp_sessions: 1,
        ..Limits::default()
    };
    let pool = Pool::new(&xhttp, &limits, budget.clone(), ctx.stats.clone());
    let lane = pool.open("paired".into()).unwrap();
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut request = vec![0];
    request.extend_from_slice(&crate::config::parse_uuid(id).unwrap());
    request.extend_from_slice(&[0, 1]);
    request.extend_from_slice(&target.local_addr().unwrap().port().to_be_bytes());
    request.extend_from_slice(&[1, 127, 0, 0, 1]);
    request.extend_from_slice(b"ping");
    let packet = |data: Vec<u8>| {
        let permit = reserve(&budget, data.len()).unwrap();
        (data, permit)
    };
    lane.push_seq(0, packet(request), 64, None).await.unwrap();
    let (writer, mut client) = tokio::io::duplex(64);
    let reader = ChannelReader::new(lane.take_reader().unwrap(), &lane);
    let relay = async {
        let _session = lane.claim(&pool).unwrap();
        dispatch(
            Tunnel::new(reader, writer),
            inbound,
            &None,
            &ctx,
            Instant::now() + Duration::from_secs(2),
            Some(&lane),
            None,
        )
        .await
    };
    tokio::pin!(relay);
    let ready = async {
        let (mut peer, _) = target.accept().await.unwrap();
        let mut bytes = [0; 4];
        client.read_exact(&mut bytes[..2]).await.unwrap();
        assert_eq!(&bytes[..2], b"\x00\x00");
        peer.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ping");
        peer
    };
    let _peer = tokio::select! {
        result = &mut relay => panic!("中继提前结束: {result:?}"),
        peer = timeout(Duration::from_secs(2), ready) => peer.unwrap(),
    };
    lane.push_seq(2, packet(vec![2]), 64, None).await.unwrap();
    {
        let push = lane.push_seq(1, packet(vec![1]), 64, None);
        tokio::pin!(push);
        assert!(std::future::poll_fn(|cx| Poll::Ready(push.as_mut().poll(cx).is_pending())).await);
        assert_eq!(crate::sync::locked(&lane.state).next_seq, 2);
    }
    let error = timeout(Duration::from_millis(500), relay)
        .await
        .expect("目标未主动关闭时也应结束下行")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(pool.get("paired").is_none());
    assert_eq!(ctx.stats.snapshot().tcp_flows, 0);
    assert_eq!(budget.available_permits(), 128);
}

#[test]
fn head_and_meta_are_strict() {
    let config: Xhttp = serde_json::from_str(r#"{"path":"/x"}"#).unwrap();
    assert_eq!(
        extract_meta(&config, "/x/abc/3", "", &HeaderMap::new()).unwrap(),
        (Some("abc".into()), Some(3))
    );
    assert!(extract_meta(&config, "/other/abc", "", &HeaderMap::new()).is_err());
    assert!(extract_meta(&config, "/x/abc/3/9", "", &HeaderMap::new()).is_err());
    assert!(extract_meta(&config, "/x/abc/notnum", "", &HeaderMap::new()).is_err());
}

#[test]
fn padding_accepts_empty_and_rejects_oversize() {
    let config: Xhttp = serde_json::from_str(r#"{"path":"/x"}"#).unwrap();
    assert!(padding(&config, "", &HeaderMap::new()).is_ok());
    let small = URL_SAFE_NO_PAD.encode([0u8; 128]);
    assert!(padding(&config, &format!("x_padding={small}"), &HeaderMap::new()).is_ok());
    let large = URL_SAFE_NO_PAD.encode([0u8; 2_000]);
    assert!(padding(&config, &format!("x_padding={large}"), &HeaderMap::new()).is_err());
}

fn test_xhttp_config(transport_extra: &str) -> crate::config::Config {
    let id = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let base = include_str!("../../../examples/vless-xhttp.json")
        .replace("REPLACE_WITH_A_RANDOM_VLESS_XHTTP_UUID_BEFORE_USE", id);
    let mut value: serde_json::Value = serde_json::from_str(&base).unwrap();
    value["inbounds"][0]["transport"] = serde_json::from_str(transport_extra).unwrap();
    value["dns"] = serde_json::json!({"servers": ["127.0.0.1:53"]});
    crate::config::Config::from_json(&value.to_string()).unwrap()
}

fn test_auth() -> AuthSlot {
    let slots = Arc::new(Semaphore::new(4));
    AuthSlot::new(crate::admission::HandshakePermits::new(
        slots.try_acquire_owned().unwrap(),
        None,
    ))
}

#[tokio::test]
async fn cors_preflight_options_returns_cors_headers_on_h1_and_h2() {
    let mut headers = HeaderMap::new();
    headers.insert("Access-Control-Request-Method", "POST".parse().unwrap());
    assert!(is_cors_preflight(&Method::OPTIONS, &headers));
    assert!(!is_uplink_method(&Method::OPTIONS, &headers));
    assert!(!is_cors_preflight(&Method::POST, &headers));

    let mut empty = HeaderMap::new();
    empty.insert("access-control-request-method", "".parse().unwrap());
    assert!(!is_cors_preflight(&Method::OPTIONS, &empty));
    assert!(is_uplink_method(&Method::OPTIONS, &empty));

    let config = Arc::new(test_xhttp_config(
        r#"{"type":"xhttp","path":"/x","mode":"stream-up"}"#,
    ));
    let inbound = Arc::new(config.inbounds[0].clone());
    let xhttp = xhttp_config(&inbound).unwrap().clone();
    let ctx = Arc::new(Context::new(&config).unwrap());

    // H1 预检
    let pool = Pool::new(
        &xhttp,
        &Limits::default(),
        Arc::new(Semaphore::new(1024)),
        ctx.stats.clone(),
    );
    let (server_io, mut client_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(serve_h1(
        Conn {
            io: server_io,
            buffer: Vec::new(),
        },
        inbound.clone(),
        None,
        ctx.clone(),
        pool,
        Instant::now() + Duration::from_secs(5),
        CancellationToken::new(),
        CancellationToken::new(),
        test_auth(),
    ));
    client_io
        .write_all(
            b"OPTIONS /x HTTP/1.1\r\nHost: localhost\r\nAccess-Control-Request-Method: POST\r\n\r\n",
        )
        .await
        .unwrap();
    let mut resp = Vec::new();
    client_io.read_to_end(&mut resp).await.unwrap();
    server.await.unwrap().unwrap();
    let text = String::from_utf8(resp).unwrap();
    let lower = text.to_ascii_lowercase();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
    assert!(
        lower.contains("access-control-allow-origin: *\r\n"),
        "{text}"
    );
    assert!(
        lower.contains("access-control-allow-methods: get, post, options\r\n"),
        "{text}"
    );
    assert!(
        lower.contains("access-control-allow-headers: *\r\n"),
        "{text}"
    );
    assert!(lower.contains("x-padding:"), "{text}");

    // H2 预检
    let pool = Pool::new(
        &xhttp,
        &Limits::default(),
        Arc::new(Semaphore::new(1024)),
        ctx.stats.clone(),
    );
    let (server_io, client_io) = tokio::io::duplex(65536);
    let server = tokio::spawn(serve_h2(
        server_io,
        inbound,
        None,
        ctx,
        pool,
        Instant::now() + Duration::from_secs(5),
        CancellationToken::new(),
        CancellationToken::new(),
        test_auth(),
    ));
    let (mut client, conn) = h2::client::handshake(client_io).await.unwrap();
    let driver = tokio::spawn(conn);
    let req = http::Request::builder()
        .method(Method::OPTIONS)
        .uri("/x")
        .header("access-control-request-method", "POST")
        .body(())
        .unwrap();
    let (resp_fut, _) = client.send_request(req, true).unwrap();
    let resp = resp_fut.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()["access-control-allow-origin"], "*");
    assert_eq!(
        resp.headers()["access-control-allow-methods"],
        "GET, POST, OPTIONS"
    );
    assert_eq!(resp.headers()["access-control-allow-headers"], "*");
    assert!(resp.headers().contains_key("x-padding"));
    drop(client);
    let _ = driver.await;
    let _ = server.await;
}

#[tokio::test]
async fn options_without_acrm_works_as_packet_up_and_stream_up_uplink() {
    let config = Arc::new(test_xhttp_config(
        r#"{"type":"xhttp","path":"/x","mode":"auto"}"#,
    ));
    let inbound = Arc::new(config.inbounds[0].clone());
    let xhttp = xhttp_config(&inbound).unwrap().clone();
    assert!(mode_allows(
        &serde_json::from_str(r#"{"path":"/x","mode":"stream-one"}"#).unwrap(),
        &Method::OPTIONS,
        false,
        false
    ));
    assert!(mode_allows(
        &serde_json::from_str(r#"{"path":"/x","mode":"stream-up"}"#).unwrap(),
        &Method::OPTIONS,
        true,
        false
    ));
    assert!(mode_allows(
        &serde_json::from_str(r#"{"path":"/x","mode":"packet-up"}"#).unwrap(),
        &Method::OPTIONS,
        true,
        true
    ));

    let ctx = Arc::new(Context::new(&config).unwrap());
    let pool = Pool::new(
        &xhttp,
        &Limits::default(),
        Arc::new(Semaphore::new(4096)),
        ctx.stats.clone(),
    );

    // packet-up OPTIONS 上行
    let (server_io, mut client_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(serve_h1(
        Conn {
            io: server_io,
            buffer: Vec::new(),
        },
        inbound.clone(),
        None,
        ctx.clone(),
        pool.clone(),
        Instant::now() + Duration::from_secs(5),
        CancellationToken::new(),
        CancellationToken::new(),
        test_auth(),
    ));
    client_io
        .write_all(
            b"OPTIONS /x/pkt1/0 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await
        .unwrap();
    let mut resp = Vec::new();
    client_io.read_to_end(&mut resp).await.unwrap();
    server.await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK\r\n"));
    let lane = pool.get("pkt1").expect("packet-up 会话应已创建");
    let mut reader = ChannelReader::new(lane.take_reader().unwrap(), &lane);
    let mut got = [0u8; 5];
    reader.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"hello");

    // stream-up OPTIONS 上行
    let (server_io, mut client_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(serve_h1(
        Conn {
            io: server_io,
            buffer: Vec::new(),
        },
        inbound,
        None,
        ctx,
        pool.clone(),
        Instant::now() + Duration::from_secs(5),
        CancellationToken::new(),
        CancellationToken::new(),
        test_auth(),
    ));
    client_io
        .write_all(
            b"OPTIONS /x/strm1 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nstream\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
    let lane = timeout(Duration::from_secs(2), async {
        loop {
            if let Some(lane) = pool.get("strm1") {
                return lane;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let mut reader = ChannelReader::new(lane.take_reader().unwrap(), &lane);
    let mut got = [0u8; 6];
    reader.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"stream");
    let mut resp = Vec::new();
    client_io.read_to_end(&mut resp).await.unwrap();
    server.await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK\r\n"));
}

#[tokio::test]
async fn stream_up_server_secs_writes_keepalive_padding_and_finishes_cleanly() {
    let config = Arc::new(test_xhttp_config(
        r#"{"type":"xhttp","path":"/x","mode":"stream-up","x_padding":{"from":16,"to":16},"sc_stream_up_server_secs":"1-1"}"#,
    ));
    let inbound = Arc::new(config.inbounds[0].clone());
    let xhttp = xhttp_config(&inbound).unwrap().clone();
    let ctx = Arc::new(Context::new(&config).unwrap());

    // H1 stream-up 保活块
    let pool = Pool::new(
        &xhttp,
        &Limits::default(),
        Arc::new(Semaphore::new(4096)),
        ctx.stats.clone(),
    );
    let (server_io, mut client_io) = tokio::io::duplex(8192);
    let server = tokio::spawn(serve_h1(
        Conn {
            io: server_io,
            buffer: Vec::new(),
        },
        inbound.clone(),
        None,
        ctx.clone(),
        pool,
        Instant::now() + Duration::from_secs(5),
        CancellationToken::new(),
        CancellationToken::new(),
        test_auth(),
    ));
    client_io
        .write_all(b"POST /x/ka1 HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let head_end = loop {
        let mut buf = [0u8; 512];
        let n = timeout(Duration::from_secs(3), client_io.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        raw.extend_from_slice(&buf[..n]);
        if let Some(end) = find_head_end(&raw) {
            break end;
        }
    };
    let head_text = String::from_utf8_lossy(&raw[..head_end]);
    assert!(head_text.starts_with("HTTP/1.1 200 OK\r\n"), "{head_text}");
    let mut body_reader = ChunkedReader::new(raw[head_end..].to_vec(), &mut client_io);
    let mut pad = [0u8; 16];
    timeout(Duration::from_secs(3), body_reader.read_exact(&mut pad))
        .await
        .expect("应在 1 秒左右收到保活填充块")
        .unwrap();
    assert!(pad.iter().all(|&b| b == b'X'), "{pad:?}");
    let _ = body_reader;
    // 关闭上行后应正常收到 chunk 终止符并结束。
    client_io.write_all(b"0\r\n\r\n").await.unwrap();
    let mut tail = Vec::new();
    timeout(Duration::from_secs(3), client_io.read_to_end(&mut tail))
        .await
        .unwrap()
        .unwrap();
    assert!(tail.ends_with(b"0\r\n\r\n"), "{tail:?}");
    server.await.unwrap().unwrap();

    // H2 stream-up 保活块
    let pool = Pool::new(
        &xhttp,
        &Limits::default(),
        Arc::new(Semaphore::new(4096)),
        ctx.stats.clone(),
    );
    let (server_io, client_io) = tokio::io::duplex(65536);
    let server = tokio::spawn(serve_h2(
        server_io,
        inbound,
        None,
        ctx,
        pool,
        Instant::now() + Duration::from_secs(5),
        CancellationToken::new(),
        CancellationToken::new(),
        test_auth(),
    ));
    let (mut client, conn) = h2::client::handshake(client_io).await.unwrap();
    let driver = tokio::spawn(conn);
    let req = http::Request::builder()
        .method(Method::POST)
        .uri("/x/ka2")
        .body(())
        .unwrap();
    let (resp_fut, mut uplink) = client.send_request(req, false).unwrap();
    let resp = timeout(Duration::from_secs(3), resp_fut)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let chunk = timeout(Duration::from_secs(3), body.data())
        .await
        .expect("H2 应在 1 秒左右收到保活填充块")
        .unwrap()
        .unwrap();
    assert_eq!(chunk.len(), 16);
    assert!(chunk.iter().all(|&b| b == b'X'), "{chunk:?}");
    uplink.send_data(Bytes::new(), true).unwrap();
    while let Some(next) = timeout(Duration::from_secs(3), body.data()).await.unwrap() {
        let bytes = next.unwrap();
        assert!(bytes.iter().all(|&b| b == b'X'));
    }
    drop(client);
    let _ = driver.await;
    let _ = server.await;
}
