use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicUsize, Ordering},
};

use hickory_resolver::{
    config::ResolveHosts,
    proto::{
        op::MessageType,
        rr::{Record, rdata::A},
    },
};
use tokio::net::UdpSocket;

use super::*;

async fn spawn_mock_dns(
    answer_ip: Ipv4Addr,
    delay: Duration,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let queries = Arc::new(AtomicUsize::new(0));
    let counter = queries.clone();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(req) = Message::from_vec(&buf[..len]) else {
                continue;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let mut resp =
                Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = ResponseCode::NoError;
            for query in &req.queries {
                resp.add_query(query.clone());
                if query.query_type() == RecordType::A {
                    resp.add_answer(Record::from_rdata(
                        query.name().clone(),
                        60,
                        RData::A(A(answer_ip)),
                    ));
                }
            }
            if let Ok(wire) = resp.to_vec() {
                let _ = socket.send_to(&wire, peer).await;
            }
        }
    });
    (addr, queries, handle)
}

#[tokio::test]
async fn optimistic_cache_returns_stale_immediately_and_deduplicates_background_refresh() {
    let fresh_ip = Ipv4Addr::new(198, 51, 100, 42);
    let stale_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let (dns_addr, query_count, server) = spawn_mock_dns(fresh_ip, Duration::from_millis(80)).await;

    let mut opts = ResolverOpts::default();
    opts.ip_strategy = LookupIpStrategy::Ipv4Only;
    opts.use_hosts_file = ResolveHosts::Never;
    opts.attempts = 1;
    let mut dns = Dns::new(
        udp_resolver(dns_addr, opts).unwrap(),
        16,
        Duration::from_secs(2),
    );
    dns.optimistic_timeout = Some(Duration::from_secs(300));

    // 注入一条 TTL 已过期但仍在宽限窗口内的旧缓存条目。
    let now = Instant::now();
    dns.cache.write().unwrap().entry(0).or_default().insert(
        "opt.example".to_owned(),
        CacheEntry {
            expires: now - Duration::from_secs(5),
            stale_until: now + Duration::from_secs(60),
            addresses: Arc::from([stale_ip]),
        },
    );

    let target = Target {
        host: Host::Domain("opt.example".into()),
        port: 443,
    };
    // 8 个并发查询全部应立即拿到旧地址（不等待 80ms 上游延迟），且只触发 1 次后台刷新。
    let started = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let dns = dns.clone();
        let target = target.clone();
        handles.push(tokio::spawn(async move { dns.resolve(&target).await }));
    }
    for handle in handles {
        let addrs = handle.await.unwrap().unwrap();
        assert_eq!(addrs, vec![SocketAddr::new(stale_ip, 443)]);
    }
    assert!(
        started.elapsed() < Duration::from_millis(60),
        "乐观缓存陈旧命中必须立即返回，实际耗时 {:?}",
        started.elapsed()
    );

    // 等待后台刷新完成后，缓存应更新为新地址，且上游仅收到 1 次查询。
    tokio::time::sleep(Duration::from_millis(160)).await;
    assert_eq!(
        query_count.load(Ordering::SeqCst),
        1,
        "并发陈旧命中必须去重为单次后台刷新"
    );
    let refreshed = dns.resolve(&target).await.unwrap();
    assert_eq!(refreshed, vec![SocketAddr::new(IpAddr::V4(fresh_ip), 443)]);
    assert_eq!(query_count.load(Ordering::SeqCst), 1, "新鲜缓存应直接命中");

    // 超过 stale_until 后必须视为 miss 并前台同步解析。
    let expired = Instant::now() - Duration::from_secs(1);
    dns.cache.write().unwrap().entry(0).or_default().insert(
        "expired.example".to_owned(),
        CacheEntry {
            expires: expired - Duration::from_secs(10),
            stale_until: expired,
            addresses: Arc::from([stale_ip]),
        },
    );
    let expired_target = Target {
        host: Host::Domain("expired.example".into()),
        port: 80,
    };
    let resolved = dns.resolve(&expired_target).await.unwrap();
    assert_eq!(resolved, vec![SocketAddr::new(IpAddr::V4(fresh_ip), 80)]);

    server.abort();
}

#[tokio::test]
async fn foreground_singleflight_coalesces_concurrent_cold_misses() {
    let answer_ip = Ipv4Addr::new(198, 51, 100, 77);
    let (upstream_addr, query_count, server) =
        spawn_mock_dns(answer_ip, Duration::from_millis(60)).await;

    let mut opts = default_options();
    opts.ip_strategy = LookupIpStrategy::Ipv4Only;
    opts.use_hosts_file = ResolveHosts::Never;
    let resolver = udp_resolver(upstream_addr, opts).unwrap();
    let dns = Dns::new(resolver, 16, Duration::from_secs(2));
    let target = Target {
        host: Host::Domain("sf.example".into()),
        port: 443,
    };
    let mut handles = Vec::new();
    for _ in 0..8 {
        let dns = dns.clone();
        let target = target.clone();
        handles.push(tokio::spawn(async move { dns.resolve(&target).await }));
    }
    for handle in handles {
        let addrs = handle.await.unwrap().unwrap();
        assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(answer_ip), 443)]);
    }
    assert_eq!(
        query_count.load(Ordering::SeqCst),
        1,
        "8 个并发冷缓存查询必须由 Singleflight 合并为 1 次上游查询"
    );
    server.abort();
}

fn build_dns_response(
    request: &Message,
    code: ResponseCode,
    answer_ip: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut resp = Message::new(
        request.metadata.id,
        MessageType::Response,
        request.metadata.op_code,
    );
    resp.metadata.recursion_desired = request.metadata.recursion_desired;
    resp.metadata.recursion_available = true;
    resp.metadata.response_code = code;
    for query in &request.queries {
        resp.add_query(query.clone());
        if let Some(ip) = answer_ip
            && query.query_type() == RecordType::A
        {
            resp.add_answer(Record::from_rdata(
                query.name().clone(),
                60,
                RData::A(A(ip)),
            ));
        }
    }
    resp.to_vec().unwrap()
}

#[test]
fn cache_put_evicts_earliest_expiring_entry_when_full() {
    let mut opts = default_options();
    opts.use_hosts_file = ResolveHosts::Never;
    let resolver = empty_resolver(opts).unwrap();
    let dns = Dns::new(resolver, 8, Duration::from_secs(2));
    let now = Instant::now();
    let addr_a: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
    let addr_new: Arc<[IpAddr]> = Arc::from([IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))]);

    {
        let mut cache = dns.cache.write().unwrap();
        for i in 0..CACHE_ENTRIES {
            let group = i % 2;
            let expires = now + Duration::from_secs(10 + i as u64);
            cache.entry(group).or_default().insert(
                format!("host-{i}.example"),
                CacheEntry {
                    expires,
                    stale_until: expires,
                    addresses: Arc::clone(&addr_a),
                },
            );
        }
    }

    // 覆盖已存在键时不驱逐其它条目。
    dns.cache_put(0, "host-2.example".to_owned(), &addr_new, 300);
    assert!(matches!(
        dns.cache_get(0, "host-0.example"),
        CacheLookup::Fresh(_)
    ));
    assert!(matches!(
        dns.cache_get(0, "host-2.example"),
        CacheLookup::Fresh(addrs) if addrs.as_ref() == addr_new.as_ref()
    ));

    // 满 1024 条未过期记录时插入新域名：必须驱逐 expires 最早的 host-0.example 并命中新域名。
    dns.cache_put(1, "hot-new.example".to_owned(), &addr_new, 300);
    assert!(matches!(
        dns.cache_get(0, "host-0.example"),
        CacheLookup::Miss
    ));
    assert!(matches!(
        dns.cache_get(1, "host-1.example"),
        CacheLookup::Fresh(_)
    ));
    assert!(matches!(
        dns.cache_get(1, "hot-new.example"),
        CacheLookup::Fresh(addrs) if addrs.as_ref() == addr_new.as_ref()
    ));
    let total: usize = dns.cache.read().unwrap().values().map(HashMap::len).sum();
    assert_eq!(total, CACHE_ENTRIES);
}

#[tokio::test]
async fn dot_query_reuses_healthy_stream_on_protocol_error_and_retries_on_transport_error() {
    let server_addr: SocketAddr = "127.0.0.1:853".parse().unwrap();
    let name = Name::from_ascii("nx.example.").unwrap();
    let query = build_query(&name, RecordType::A).unwrap();
    let answer_ip = Ipv4Addr::new(198, 51, 100, 12);

    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let requests = Arc::new(AtomicUsize::new(0));
    let req_count = requests.clone();
    let server = tokio::spawn(async move {
        // 第 1 次：返回 NXDOMAIN（协议错误，保持连接）。
        let mut len = [0u8; 2];
        server_io.read_exact(&mut len).await.unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
        server_io.read_exact(&mut body).await.unwrap();
        req_count.fetch_add(1, Ordering::SeqCst);
        let req = Message::from_vec(&body).unwrap();
        let wire = build_dns_response(&req, ResponseCode::NXDomain, None);
        server_io
            .write_all(&(wire.len() as u16).to_be_bytes())
            .await
            .unwrap();
        server_io.write_all(&wire).await.unwrap();
        server_io.flush().await.unwrap();

        // 第 2 次：同一连接复用成功。
        server_io.read_exact(&mut len).await.unwrap();
        let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
        server_io.read_exact(&mut body).await.unwrap();
        req_count.fetch_add(1, Ordering::SeqCst);
        let req = Message::from_vec(&body).unwrap();
        let wire = build_dns_response(&req, ResponseCode::NoError, Some(answer_ip));
        server_io
            .write_all(&(wire.len() as u16).to_be_bytes())
            .await
            .unwrap();
        server_io.write_all(&wire).await.unwrap();
        server_io.flush().await.unwrap();

        // 第 3 次：模拟传输断流。
        let _ = server_io.read_exact(&mut len).await;
        drop(server_io);
    });

    let pool = tokio::sync::Mutex::new(HashMap::from([(server_addr, vec![client_io])]));
    let connects = Arc::new(AtomicUsize::new(0));

    // 协议错误：归还健康连接，不触发重连，只发一次请求。
    let connects_c = connects.clone();
    let err = dot_query_inner(server_addr, &pool, &query, RecordType::A, || async move {
        connects_c.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::other("unexpected reconnect"))
    })
    .await
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert_eq!(connects.load(Ordering::SeqCst), 0);
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    assert_eq!(pool.lock().await.get(&server_addr).map_or(0, Vec::len), 1);

    // 复用同一连接成功。
    let connects_c = connects.clone();
    let (addrs, _) = dot_query_inner(server_addr, &pool, &query, RecordType::A, || async move {
        connects_c.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::other("unexpected reconnect"))
    })
    .await
    .unwrap();
    assert_eq!(addrs, vec![IpAddr::V4(answer_ip)]);
    assert_eq!(connects.load(Ordering::SeqCst), 0);
    assert_eq!(requests.load(Ordering::SeqCst), 2);

    // 传输错误：丢弃旧连接并重连一次成功。
    let connects_c = connects.clone();
    let (addrs, _) = dot_query_inner(server_addr, &pool, &query, RecordType::A, || async move {
        connects_c.fetch_add(1, Ordering::SeqCst);
        let (c, mut s) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut len = [0u8; 2];
            s.read_exact(&mut len).await.unwrap();
            let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut body).await.unwrap();
            let req = Message::from_vec(&body).unwrap();
            let wire = build_dns_response(&req, ResponseCode::NoError, Some(answer_ip));
            s.write_all(&(wire.len() as u16).to_be_bytes())
                .await
                .unwrap();
            s.write_all(&wire).await.unwrap();
            s.flush().await.unwrap();
        });
        Ok(c)
    })
    .await
    .unwrap();
    assert_eq!(addrs, vec![IpAddr::V4(answer_ip)]);
    assert_eq!(connects.load(Ordering::SeqCst), 1);

    server.await.unwrap();
}

async fn h2_pair() -> (
    h2::client::SendRequest<bytes::Bytes>,
    h2::server::Connection<tokio::io::DuplexStream, bytes::Bytes>,
) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (client, client_conn) = h2::client::handshake(client_io).await.unwrap();
    let server_conn = h2::server::handshake(server_io).await.unwrap();
    tokio::spawn(async move {
        let _ = client_conn.await;
    });
    (client, server_conn)
}

#[tokio::test]
async fn doh_query_keeps_pool_on_protocol_error_and_checks_generation_on_transport_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = listener.local_addr().unwrap();
    drop(listener); // 确保任何意外重连都立即失败，不挂起。

    let crypto = rustls::crypto::aws_lc_rs::default_provider();
    let tls = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(crypto))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
    );
    let encrypted = Encrypted::new(vec![], tls, None);
    let tls_name = ServerName::IpAddress(closed_addr.ip().into());
    let query = build_query(&Name::from_ascii("nx.example.").unwrap(), RecordType::A).unwrap();

    // 1. 协议错误（NXDOMAIN / 非 200 / Content-Type 不符）不得淘汰池中代次 1 连接。
    let (client_v1, mut server_v1) = h2_pair().await;
    encrypted
        .doh_pool
        .lock()
        .await
        .insert(closed_addr, (1, client_v1));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (drop_tx, drop_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        // (a) NXDOMAIN
        let (req, mut respond) = server_v1.accept().await.unwrap().unwrap();
        let mut body = req.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        let wire = build_dns_response(
            &Message::from_vec(&data).unwrap(),
            ResponseCode::NXDomain,
            None,
        );
        let resp = http::Response::builder()
            .status(http::StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "application/dns-message")
            .body(())
            .unwrap();
        let mut send = respond.send_response(resp, false).unwrap();
        send.send_data(bytes::Bytes::from(wire), true).unwrap();

        // (b) HTTP 500
        let (_req, mut respond) = server_v1.accept().await.unwrap().unwrap();
        let resp = http::Response::builder()
            .status(http::StatusCode::INTERNAL_SERVER_ERROR)
            .body(())
            .unwrap();
        respond.send_response(resp, true).unwrap();

        // (c) Content-Type 不符
        let (_req, mut respond) = server_v1.accept().await.unwrap().unwrap();
        let resp = http::Response::builder()
            .status(http::StatusCode::OK)
            .header(http::header::CONTENT_TYPE, "text/plain")
            .body(())
            .unwrap();
        respond.send_response(resp, true).unwrap();

        // (d) 模拟传输失败：先通知测试替换代次 2，再 reset 流。
        let (_req, mut respond) = server_v1.accept().await.unwrap().unwrap();
        let _ = started_tx.send(());
        let _ = drop_rx.await;
        respond.send_reset(h2::Reason::CANCEL);
        drop(server_v1);
    });

    for expected in [
        io::ErrorKind::NotFound,
        io::ErrorKind::InvalidData,
        io::ErrorKind::InvalidData,
    ] {
        let err = doh_query(
            closed_addr,
            "/dns-query",
            &encrypted,
            tls_name.clone(),
            &query,
            RecordType::A,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), expected);
        assert_eq!(
            encrypted
                .doh_pool
                .lock()
                .await
                .get(&closed_addr)
                .map(|e| e.0),
            Some(1),
            "协议错误不得淘汰共享 H2 连接"
        );
    }

    // 2. 并发替换代次后，旧代次 1 的传输错误不得误删代次 2。
    let (client_v2, server_v2) = h2_pair().await;
    let query_task = {
        let encrypted = encrypted.clone();
        let tls_name = tls_name.clone();
        let query = query.clone();
        tokio::spawn(async move {
            doh_query(
                closed_addr,
                "/dns-query",
                &encrypted,
                tls_name,
                &query,
                RecordType::A,
            )
            .await
        })
    };
    started_rx.await.unwrap();
    encrypted
        .doh_pool
        .lock()
        .await
        .insert(closed_addr, (2, client_v2));
    let _ = drop_tx.send(());
    assert!(query_task.await.unwrap().is_err());
    assert_eq!(
        encrypted
            .doh_pool
            .lock()
            .await
            .get(&closed_addr)
            .map(|e| e.0),
        Some(2),
        "旧代次传输错误不得误删新代次连接"
    );
    drop(server_v2);
    server_task.abort();
}
