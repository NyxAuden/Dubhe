use super::*;
use crate::config::Config;
fn context(bytes: usize, packets: usize) -> Arc<Context> {
    let value = serde_json::json!({"version":2,"inbounds":[{"type":"socks5","tag":"socks","listen":"127.0.0.1:0"}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"default":"direct"},"limits":{"udp_queue_bytes":bytes,"udp_queue_packets":packets}});
    Arc::new(Context::new(&Config::from_json(&value.to_string()).unwrap()).unwrap())
}
/// 二级队列必须随包持有字节额度：包数上限乘最大载荷可以远超
/// `udp_queue_bytes`，否则一条关联就能囤积几十 MiB。
#[tokio::test]
async fn secondary_queue_payloads_hold_byte_budget_until_sent() {
    let ctx = context(8, 64);
    let (tx, mut rx) = mpsc::channel::<QueuedUplink>(64);
    let first = QueuedUplink::reserve(&ctx, vec![1; 4]).unwrap();
    assert_eq!(ctx.udp_bytes.available_permits(), 4);
    tx.try_send(first).unwrap();
    assert_eq!(ctx.udp_bytes.available_permits(), 4, "排队期间额度不得归还");
    // 剩余额度不足 8 字节：更大的包必须被拒绝，而不是无限堆积。
    assert!(QueuedUplink::reserve(&ctx, vec![2; 8]).is_none());
    assert!(QueuedUplink::reserve(&ctx, vec![2; 5]).is_none());
    drop(rx.recv().await.unwrap());
    assert_eq!(
        ctx.udp_bytes.available_permits(),
        8,
        "出队并释放后才归还额度"
    );
}
/// 预算不足时必须先拒绝，不能先复制再拒绝。
///
/// 用测试专用计数分配器直接观测：预算只有 4 字节时，对 1 MiB 切片调用
/// `reserve_slice` 不允许发生任何分配。先复制再检查的实现会在这里分配
/// 1 MiB。
#[test]
fn reserve_slice_checks_budget_before_copying() {
    let ctx = context(4, 4);
    let target = Target::from("127.0.0.1:9".parse::<SocketAddr>().unwrap());
    let payload = vec![1u8; 1024 * 1024];
    let (result, allocations, bytes) =
        crate::alloc_count::measure(|| Packet::reserve_slice(&ctx, target.clone(), &payload));
    assert!(result.is_none(), "超出预算必须返回 None");
    assert_eq!(
        allocations, 0,
        "预算不足时不得复制载荷，实际发生 {allocations} 次分配 / {bytes} 字节"
    );
    // 预算没有被这次失败消耗。
    assert_eq!(ctx.udp_bytes.available_permits(), 4);
    // 额度够时仍要正常工作。
    let packet = Packet::reserve_slice(&ctx, target.clone(), &[2u8; 4]).unwrap();
    assert_eq!(packet.payload.len(), 4);
    assert_eq!(ctx.udp_bytes.available_permits(), 0);
    drop(packet);
    assert_eq!(ctx.udp_bytes.available_permits(), 4);
}

#[tokio::test]
async fn byte_budget_empty_packets_and_full_queue_release_permits() {
    let ctx = context(4, 1);
    let target = Target::from("127.0.0.1:9".parse::<SocketAddr>().unwrap());
    let held = Packet::reserve(&ctx, target.clone(), vec![1; 4]).unwrap();
    assert_eq!(ctx.udp_bytes.available_permits(), 0);
    assert!(Packet::reserve(&ctx, target.clone(), vec![]).is_none());
    drop(held);
    assert_eq!(ctx.udp_bytes.available_permits(), 4);
    let empty = Packet::reserve(&ctx, target.clone(), vec![]).unwrap();
    assert_eq!(ctx.udp_bytes.available_permits(), 3);
    drop(empty);
    let (mut assoc, mut replies) = Association::new(ctx.clone(), "socks".into());
    assert!(
        assoc
            .tx
            .try_send(Packet::reserve(&ctx, target.clone(), vec![1]).unwrap())
            .is_ok()
    );
    assert!(
        assoc
            .tx
            .try_send(Packet::reserve(&ctx, target, vec![2]).unwrap())
            .is_err()
    );
    assert_eq!(ctx.udp_bytes.available_permits(), 3);
    drop(replies.recv().await.unwrap());
    assert_eq!(ctx.udp_bytes.available_permits(), 4);
    assoc.close().await;
}
#[tokio::test(start_paused = true)]
async fn downstream_activity_preserves_mapping_and_cancel_waits_for_socket_drop() {
    let ctx = context(128, 4);
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let (mut assoc, mut replies) = Association::new(ctx.clone(), "socks".into());
    assoc.send(address.into(), b"start").await.unwrap();
    let mut b = [0; 32];
    let (_, peer) = target.recv_from(&mut b).await.unwrap();
    tokio::time::advance(Duration::from_secs(50)).await;
    target.send_to(b"push", peer).await.unwrap();
    let packet = replies.recv().await.unwrap();
    assert_eq!(packet.payload.as_ref(), b"push");
    drop(packet);
    tokio::time::advance(Duration::from_secs(20)).await;
    assoc.expire();
    assert_eq!(assoc.mappings.len(), 1);
    // 模拟父 future 被取消，析构请求 abort；追踪器必须等待真实析构。
    drop(assoc);
    ctx.children.close();
    ctx.children.wait().await;
    assert_eq!(ctx.udp_bytes.available_permits(), 128);
    let _rebound = UdpSocket::bind(peer).await.unwrap();
}

#[tokio::test]
async fn udp_recv_slab_reclaims_buffer_with_zero_allocations_in_steady_state() {
    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    receiver
        .connect(sender.local_addr().unwrap())
        .await
        .unwrap();
    sender
        .connect(receiver.local_addr().unwrap())
        .await
        .unwrap();

    let mut slab = UdpRecvSlab::new(2048);
    // 预热一次，确保 slab 底层 Vec 已进入共享引用计数状态。
    sender.send(&[0xAB; 1200]).await.unwrap();
    let n = slab.recv(&receiver).await.unwrap();
    assert_eq!(n, 1200);
    drop(slab.take_bytes());

    // 稳态连续收发 128 个 1200 字节包（总计 >150 KiB，超过单次 slab 容量），
    // 验证 BytesMut::reserve 原位回收整块 slab，全过程 0 次堆分配。
    let mut total_allocs = 0usize;
    for seq in 0u8..128 {
        let payload = [seq; 1200];
        sender.send(&payload).await.unwrap();
        let n = slab.recv(&receiver).await.unwrap();
        assert_eq!(n, 1200);
        let (_, allocs, _) = crate::alloc_count::measure(|| {
            let bytes = slab.take_bytes();
            assert_eq!(bytes.len(), n);
            assert_eq!(bytes[0], seq);
            drop(bytes);
            slab.ensure_spare();
        });
        total_allocs += allocs;
    }
    assert_eq!(
        total_allocs, 0,
        "稳态 UDP slab 切分与回收不应触发堆分配，实际发生 {total_allocs} 次"
    );
}
#[tokio::test]
async fn direct_association_uses_and_rechecks_approved_peer() {
    let approved = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = approved.local_addr().unwrap().port();
    let other = UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).await.unwrap();
    let target = Target {
        host: Host::Domain("mixed.test".into()),
        port,
    };
    let config = |ips: serde_json::Value, rules: serde_json::Value| {
        let value = serde_json::json!({"version":2,
            "inbounds":[{"type":"socks5","tag":"socks","listen":"127.0.0.1:0"}],
            "outbounds":[{"type":"direct","tag":"direct"}],
            "route":{"default":"direct", "rules":rules},
            "dns":{"hosts":{"mixed.test":ips}}
        });
        Config::from_json(&value.to_string()).unwrap()
    };
    let ctx = Arc::new(
        Context::new(&config(
            serde_json::json!(["::1", "127.0.0.1"]),
            serde_json::json!([{"ip_cidrs":["127.0.0.1/32"], "outbound":"direct"}]),
        ))
        .unwrap(),
    );
    let (mut assoc, _replies) = Association::new(ctx.clone(), "socks".into());
    assoc.send(target.clone(), b"approved").await.unwrap();
    let mut buf = [0; 32];
    let (n, _) = timeout(Duration::from_secs(1), approved.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"approved");
    assert_eq!(
        other.try_recv_from(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    // 用同一关联，注入另一份地址证据，检查替换实际 peer 而不只是重走选路。
    let changed = Context::new(&config(
        serde_json::json!(["::1"]),
        serde_json::json!([{"ip_cidrs":["::1/128"], "outbound":"direct"}]),
    ))
    .unwrap();
    let old_reader = assoc.mappings[&target].task.clone();
    assoc.ctx = Arc::new(changed);
    assoc.send(target.clone(), b"changed").await.unwrap();
    let (n, _) = timeout(Duration::from_secs(1), other.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], b"changed");
    assert_ne!(assoc.mappings[&target].task.id(), old_reader.id());
    let finished = timeout(Duration::from_secs(1), assoc.tasks.join_next_with_id())
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(finished.is_cancelled());
    assert_eq!(finished.id(), old_reader.id());
    assoc.close().await;
}

#[tokio::test]
async fn prepared_fixes_target_without_probing_and_releases_owner_resources() {
    let value = serde_json::json!({"version":2,
        "inbounds":[{"type":"socks5","tag":"socks","listen":"127.0.0.1:0"}],
        "outbounds":[{"type":"direct","tag":"direct"}],
        "route":{"default":"direct"},
        "limits":{"udp_queue_bytes":64,"udp_queue_packets":4,"max_udp_associations":1}
    });
    let ctx = Arc::new(Context::new(&Config::from_json(&value.to_string()).unwrap()).unwrap());
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let mut prepared = RoutedUdp::prepared(ctx.clone(), "socks".into(), Target::from(address))
        .await
        .unwrap();
    assert_eq!(
        ctx.stats.snapshot().udp_associations,
        1,
        "准备完成即占关联额度"
    );
    assert_eq!(ctx.stats.snapshot().uplink, 0);
    assert_eq!(ctx.stats.snapshot().downlink, 0);
    let mut buffer = [0; 32];
    assert!(
        timeout(Duration::from_millis(100), target.recv_from(&mut buffer))
            .await
            .is_err(),
        "准备阶段不得发送业务包或空包"
    );
    // 同一关联额度被占用时，第二个固定请求必须在准备阶段失败。
    let blocked = RoutedUdp::prepared(ctx.clone(), "socks".into(), Target::from(address)).await;
    assert_eq!(
        blocked.err().expect("第二个关联必须失败").kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(ctx.stats.snapshot().udp_associations, 1);
    prepared.send(b"hello").await.unwrap();
    let (length, peer) = timeout(Duration::from_secs(1), target.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..length], b"hello");
    target.send_to(b"reply", peer).await.unwrap();
    assert_eq!(prepared.recv().await.unwrap().payload.as_ref(), b"reply");
    prepared.send(b"").await.unwrap();
    let (length, _) = timeout(Duration::from_secs(1), target.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(length, 0, "空 UDP 数据报保持独立边界");
    assert_eq!(ctx.stats.snapshot().uplink, b"hello".len() as u64);
    // 资源失效通知必须让挂起读和后续发送失败，不重建映射。
    let failed = prepared
        .association
        .fixed
        .as_ref()
        .expect("固定请求")
        .failed
        .clone();
    failed.cancel();
    assert_eq!(
        prepared
            .recv()
            .await
            .err()
            .expect("资源失效后不能继续读")
            .kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        prepared.send(b"after-failure").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(ctx.stats.snapshot().uplink, b"hello".len() as u64);
    drop(prepared);
    ctx.children.close();
    ctx.children.wait().await;
    assert_eq!(ctx.stats.snapshot().udp_associations, 0);
    assert_eq!(ctx.udp_slots.available_permits(), 1);
    assert_eq!(ctx.udp_bytes.available_permits(), 64);
    let _rebound = UdpSocket::bind(peer).await.unwrap();
}

#[tokio::test]
async fn prepared_rejection_uses_route_error_before_any_socket() {
    let value = serde_json::json!({"version":2,
        "inbounds":[{"type":"socks5","tag":"socks","listen":"127.0.0.1:0"}],
        "outbounds":[{"type":"direct","tag":"direct"},{"type":"reject","tag":"reject"}],
        "route":{"default":"reject"}
    });
    let ctx = Arc::new(Context::new(&Config::from_json(&value.to_string()).unwrap()).unwrap());
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let error = RoutedUdp::prepared(
        ctx.clone(),
        "socks".into(),
        Target::from(target.local_addr().unwrap()),
    )
    .await
    .err()
    .expect("reject 路由必须在准备阶段失败");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(ctx.stats.snapshot().udp_associations, 0);
    assert_eq!(ctx.stats.snapshot().uplink, 0);
    assert_eq!(
        ctx.udp_slots.available_permits(),
        ctx.limits.max_udp_associations
    );
}

#[tokio::test]
async fn slow_consumer_queue_is_bounded_and_close_joins_tasks() {
    let ctx = context(16, 1);
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = target.local_addr().unwrap();
    let (mut assoc, replies) = Association::new(ctx.clone(), "socks".into());
    assoc.send(address.into(), b"start").await.unwrap();
    let mut b = [0; 32];
    let (_, peer) = target.recv_from(&mut b).await.unwrap();
    for _ in 0..8 {
        target.send_to(b"12345678", peer).await.unwrap();
    }
    timeout(Duration::from_secs(1), async {
        while ctx.stats.snapshot().dropped < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(replies.len(), 1);
    assert!(ctx.udp_bytes.available_permits() >= 8);
    assoc.close().await;
    assert!(assoc.tasks.is_empty());
    drop(assoc);
    // 回程队列现在由调用者持有，释放队列后归还尚未消费报文的预算。
    drop(replies);
    assert_eq!(ctx.udp_bytes.available_permits(), 16);
    // 任务已回收后，原目标映射端口立即可重新绑定。
    let _rebound = UdpSocket::bind(peer).await.unwrap();
}

fn proxy_context(address: SocketAddr, kind: &str) -> Arc<Context> {
    let value = serde_json::json!({
        "version": 2,
        "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
        "outbounds": [
            {"type": kind, "tag": "up", "endpoint": address.to_string()},
            {"type": "direct", "tag": "direct"}
        ],
        "route": {"default": "direct", "rules": [{"outbound": "up"}]}
    });
    Arc::new(Context::new(&Config::from_json(&value.to_string()).unwrap()).unwrap())
}

#[cfg(feature = "snell")]
#[tokio::test]
async fn snell_worker_budget_queue_and_drop_are_bounded() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stopped, finished) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut header = [0; 7];
        stream.read_exact(&mut header).await.unwrap();
        let mut request = vec![0; usize::from(u16::from_be_bytes([header[5], header[6]]))];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [1, 6, 0]);
        stream.write_all(&[4, 0, 0, 0, 0, 0, 1, 0]).await.unwrap();
        let mut header = [0; 7];
        stream.read_exact(&mut header).await.unwrap();
        let mut frame = vec![0; usize::from(u16::from_be_bytes([header[5], header[6]]))];
        stream.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame[..9], &[1, 0, 4, 127, 0, 0, 1, 0, 9]);
        assert_eq!(&frame[9..], b"ok");
        // 重复推送由容量1队列与4字节预算约束；保留未消费报文到析构。
        let reply = [4, 0, 0, 0, 0, 0, 9, 4, 127, 0, 0, 1, 0, 9, b'o', b'k'];
        for _ in 0..4 {
            stream.write_all(&reply).await.unwrap();
        }
        let mut bytes = [0; 64];
        loop {
            match stream.read(&mut bytes).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = stopped.send(());
    });
    let config = Config::from_json(
        &serde_json::json!({"version":2,
            "inbounds":[{"type":"socks5","tag":"socks","listen":"127.0.0.1:0"}],
            "outbounds":[{"type":"snell","tag":"up","endpoint":address.to_string(),
                "psk":"valid-snell-test-psk","version":6,"mode":"unsafe-raw"}],
            "route":{"default":"up"},"limits":{"udp_queue_bytes":4,"udp_queue_packets":1}
        })
        .to_string(),
    )
    .unwrap();
    let ctx = Arc::new(Context::new(&config).unwrap());
    let (mut assoc, mut replies) = Association::new(ctx.clone(), "socks".into());
    let target: Target = "127.0.0.1:9".parse::<SocketAddr>().unwrap().into();
    // 调用方已占3字节，worker额外副本必须失败，不能留下无预算排队载荷。
    let held = Packet::reserve(&ctx, target.clone(), vec![0; 3]).unwrap();
    assert_eq!(
        assoc.send(target.clone(), b"no").await.unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(ctx.stats.snapshot().uplink, 0);
    drop(held);
    assoc.send(target, b"ok").await.unwrap();
    timeout(Duration::from_secs(2), async {
        while ctx.stats.snapshot().dropped == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(replies.len(), 1);
    // 确认worker已处理最后一帧再核额度，避免与暂时持有预算的入队尝试竞态。
    timeout(Duration::from_secs(2), async {
        while ctx.stats.snapshot().dropped < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(ctx.udp_bytes.available_permits(), 2);
    assert_eq!(replies.recv().await.unwrap().payload.as_ref(), b"ok");
    assert_eq!(ctx.udp_bytes.available_permits(), 4);
    drop(assoc);
    ctx.children.close();
    timeout(Duration::from_secs(2), ctx.children.wait())
        .await
        .unwrap();
    drop(replies);
    assert_eq!(ctx.udp_bytes.available_permits(), 4);
    timeout(Duration::from_secs(2), finished)
        .await
        .unwrap()
        .unwrap();
    peer.await.unwrap();
}

#[tokio::test]
async fn socks5_udp_relay_uses_control_associate_and_header_source() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_address = listener.local_addr().unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_address = udp.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut control, _) = listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        control.write_all(&[0x05, 0x00]).await.unwrap();
        let mut request = [0u8; 10];
        control.read_exact(&mut request).await.unwrap();
        assert_eq!(request, [0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        let mut reply = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
        reply.extend_from_slice(&relay_address.port().to_be_bytes());
        control.write_all(&reply).await.unwrap();

        let mut buffer = vec![0u8; 2048];
        let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..4], &[0x00, 0x00, 0x00, 0x03]);
        let length = buffer[4] as usize;
        assert_eq!(&buffer[5..5 + length], b"example.test");
        let port = u16::from_be_bytes([buffer[5 + length], buffer[6 + length]]);
        assert_eq!(port, 53);
        assert_eq!(&buffer[7 + length..n], b"ping");

        let mut reply = vec![0x00, 0x00, 0x00, 0x01, 192, 0, 2, 9];
        reply.extend_from_slice(&9999u16.to_be_bytes());
        reply.extend_from_slice(b"pong");
        udp.send_to(&reply, peer).await.unwrap();

        // 控制连接必须保持到关联结束；客户端回收后这里读到 EOF。
        let mut end = [0u8; 1];
        assert_eq!(control.read(&mut end).await.unwrap(), 0);
    });

    let ctx = proxy_context(control_address, "socks5");
    let (mut assoc, mut replies) = Association::new(ctx, "socks".into());
    assoc
        .send(
            Target {
                host: Host::Domain("example.test".into()),
                port: 53,
            },
            b"ping",
        )
        .await
        .unwrap();
    let packet = timeout(Duration::from_secs(5), replies.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(packet.payload.as_ref(), b"pong");
    assert_eq!(
        packet.target,
        Target {
            host: Host::Ip("192.0.2.9".parse().unwrap()),
            port: 9999,
        }
    );
    assoc.close().await;
    drop(assoc);
    server.await.unwrap();
}

#[tokio::test]
async fn http_proxy_udp_route_fails_closed() {
    let ctx = proxy_context("127.0.0.1:1".parse().unwrap(), "http");
    let (mut assoc, _replies) = Association::new(ctx, "socks".into());
    let error = assoc
        .send(
            Target::from("192.0.2.1:53".parse::<SocketAddr>().unwrap()),
            b"x",
        )
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
}

#[tokio::test]
async fn generic_udp_paths_reject_proxy_without_direct_fallback() {
    let ctx = proxy_context("127.0.0.1:1080".parse().unwrap(), "socks5");
    let target = Target::from("192.0.2.1:53".parse::<SocketAddr>().unwrap());
    // Mux、Shadowsocks 2022 等路径只用 `allowed` 预检；必须失败关闭。
    let error = ctx
        .allowed("socks", crate::session::Network::Udp, &target)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(
        ctx.allowed("socks", crate::session::Network::Tcp, &target)
            .await
            .is_ok()
    );
}
