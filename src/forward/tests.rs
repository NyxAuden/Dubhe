#[allow(unused_imports)]
use super::*;

#[cfg(test)]
mod lease_tests {
    use super::{Context, Lease, relay};
    use crate::telemetry::Stats;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::{io, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Counted(Arc<AtomicUsize>);
    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn urltest_choice_respects_tolerance_and_failures() {
        use super::choose_member;
        use std::time::Duration;

        let best = Some((1, Duration::from_millis(100)));
        let tolerance = Duration::from_millis(50);
        // 当前成员就是最优成员。
        assert_eq!(
            choose_member(1, Some(Duration::from_millis(100)), best, tolerance),
            None
        );
        // 在容差内保持当前成员，避免抖动。
        assert_eq!(
            choose_member(0, Some(Duration::from_millis(140)), best, tolerance),
            None
        );
        assert_eq!(
            choose_member(0, Some(Duration::from_millis(150)), best, tolerance),
            None
        );
        // 超出容差或当前探测失败时切换。
        assert_eq!(
            choose_member(0, Some(Duration::from_millis(151)), best, tolerance),
            Some(1)
        );
        assert_eq!(choose_member(0, None, best, tolerance), Some(1));
        // 全部探测失败时保持当前成员。
        assert_eq!(choose_member(0, None, None, tolerance), None);
    }

    #[test]
    fn lease_is_released_only_after_last_holder_drops() {
        let drops = Arc::new(AtomicUsize::new(0));
        let lease = Lease::new(Counted(drops.clone()));
        let child = lease.clone();
        drop(lease);
        assert_eq!(drops.load(Ordering::SeqCst), 0, "子任务仍持有lease");
        drop(child);
        assert_eq!(drops.load(Ordering::SeqCst), 1, "最后一个持有者释放");
    }

    #[tokio::test]
    async fn reloaded_context_preserves_in_use_xhttp_budget() {
        let config = crate::config::Config::from_json(
            &include_str!("../../examples/vless-xhttp.json").replace(
                "REPLACE_WITH_A_RANDOM_VLESS_XHTTP_UUID_BEFORE_USE",
                "b831381d-6324-4d53-ad4f-8cda48b30811",
            ),
        )
        .unwrap();
        let before = Context::new(&config).unwrap();
        let before_budget =
            before.budget(super::XHTTP_BYTES_BUDGET, config.limits.xhttp_buffer_bytes);
        let lease = before_budget.try_acquire_owned().unwrap();
        let after = Context::reloaded(&config, &before).unwrap();
        let after_budget =
            after.budget(super::XHTTP_BYTES_BUDGET, config.limits.xhttp_buffer_bytes);
        assert_eq!(
            after_budget.available_permits(),
            config.limits.xhttp_buffer_bytes - 1
        );
        drop(lease);
        assert_eq!(
            after_budget.available_permits(),
            config.limits.xhttp_buffer_bytes
        );
    }

    #[tokio::test(start_paused = true)]
    async fn relay_drops_idle_connection_like_xray_conn_idle() {
        // 两端都不发数据：中继必须在空闲上限后自行结束，不能永久占用连接名额。
        let stats = Arc::new(Stats::with_idle_timeout(1000));
        let (client, _client_peer) = tokio::io::duplex(64);
        let (target, _target_peer) = tokio::io::duplex(64);
        // start_paused 下只有虚拟时钟会推进，用 tokio 的 Instant 判断。
        let started = tokio::time::Instant::now();
        let error = relay(client, target, stats)
            .await
            .expect_err("空闲连接必须超时");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() >= Duration::from_secs(1), "不能提前断开");
    }

    #[tokio::test(start_paused = true)]
    async fn relay_keeps_connection_alive_while_data_flows() {
        let stats = Arc::new(Stats::with_idle_timeout(200));
        let (client, mut client_peer) = tokio::io::duplex(64);
        let (target, mut target_peer) = tokio::io::duplex(64);
        let relay = tokio::spawn(relay(client, target, stats));
        // 持续 1 秒（远超 200ms 上限），每 50ms 双向各发一次。
        for _ in 0..20 {
            client_peer.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            target_peer.read_exact(&mut buf).await.unwrap();
            target_peer.write_all(b"pong").await.unwrap();
            client_peer.read_exact(&mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // 关闭一端后中继应正常收尾，而不是因空闲被杀。
        drop(client_peer);
        drop(target_peer);
        let result = relay.await.expect("中继任务不应panic");
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn zero_idle_timeout_disables_the_limit() {
        let stats = Stats::with_idle_timeout(0);
        assert!(stats.idle_timeout().is_none());
        assert!(stats.uplink_only_timeout().is_none());
        assert!(stats.downlink_only_timeout().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn relay_half_close_reaps_stalled_downlink_at_downlink_only_ms() {
        // 客户端发送 FIN 后目标一直沉默：应在 downlink_only_ms（150ms）内回收，而非等满 10s idle。
        let stats = Arc::new(Stats::with_timeouts(10_000, 100, 150));
        let (client, client_peer) = tokio::io::duplex(64);
        let (target, mut target_peer) = tokio::io::duplex(64);
        let (client_rd, mut client_wr) = tokio::io::split(client_peer);
        let relay = tokio::spawn(relay(client, target, stats));

        client_wr.write_all(b"req").await.unwrap();
        let mut req = [0u8; 3];
        target_peer.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"req");

        // 仅关闭客户端写方向（半关闭），保持读方向与目标端均不关闭。
        client_wr.shutdown().await.unwrap();
        let started = tokio::time::Instant::now();
        let err = relay
            .await
            .expect("中继任务不应 panic")
            .expect_err("半关闭静默连接必须超时回收");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "半关闭应按 downlink_only_ms 回收，实际耗时 {:?}",
            started.elapsed()
        );
        drop((client_rd, target_peer));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_half_close_reaps_stalled_uplink_at_uplink_only_ms() {
        // 目标发送 FIN 后客户端一直沉默：应在 uplink_only_ms（120ms）内回收。
        let stats = Arc::new(Stats::with_timeouts(10_000, 120, 5_000));
        let (client, mut client_peer) = tokio::io::duplex(64);
        let (target, target_peer) = tokio::io::duplex(64);
        let (target_rd, mut target_wr) = tokio::io::split(target_peer);
        let relay = tokio::spawn(relay(client, target, stats));

        target_wr.write_all(b"hi").await.unwrap();
        let mut buf = [0u8; 2];
        client_peer.read_exact(&mut buf).await.unwrap();
        target_wr.shutdown().await.unwrap();

        let started = tokio::time::Instant::now();
        let err = relay
            .await
            .expect("中继任务不应 panic")
            .expect_err("下行关闭后上行静默必须超时回收");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "半关闭应按 uplink_only_ms 回收，实际耗时 {:?}",
            started.elapsed()
        );
        drop((target_rd, client_peer));
    }

    #[tokio::test(start_paused = true)]
    async fn relay_half_close_keeps_active_streaming_download_alive() {
        // 客户端发 FIN 后，只要目标持续有下行数据流（超过 downlink_only_ms），绝不能误杀合法下载。
        let stats = Arc::new(Stats::with_timeouts(10_000, 100, 120));
        let (client, client_peer) = tokio::io::duplex(64);
        let (target, mut target_peer) = tokio::io::duplex(64);
        let (mut client_rd, mut client_wr) = tokio::io::split(client_peer);
        let relay = tokio::spawn(relay(client, target, stats));

        client_wr.write_all(b"get").await.unwrap();
        client_wr.shutdown().await.unwrap();
        let mut req = [0u8; 3];
        target_peer.read_exact(&mut req).await.unwrap();
        assert_eq!(target_peer.read(&mut req).await.unwrap(), 0);

        // 持续 400ms（> 3x downlink_only_ms），每 40ms 稳定吐出下行数据块。
        for _ in 0..10 {
            target_peer.write_all(b"chunk").await.unwrap();
            let mut got = [0u8; 5];
            client_rd.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"chunk");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        target_peer.shutdown().await.unwrap();
        let mut eof = [0u8; 1];
        assert_eq!(client_rd.read(&mut eof).await.unwrap(), 0);
        let res = relay.await.expect("中继任务不应 panic");
        assert!(res.is_ok(), "合法半关闭持续下载不应中断: {res:?}");
    }

    #[tokio::test]
    async fn reality_target_dns_uses_shared_permit_and_total_dial_budget() {
        use crate::session::Host;
        use hickory_resolver::config::{LookupIpStrategy, ResolveHosts, ResolverOpts};

        let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut options = ResolverOpts::default();
        options.ip_strategy = LookupIpStrategy::Ipv4Only;
        options.use_hosts_file = ResolveHosts::Never;
        options.attempts = 1;
        let config = crate::config::Config::from_json(
            &serde_json::json!({
                "version":2,
                "inbounds":[{"type":"socks5","tag":"s","listen":"127.0.0.1:0"}],
                "outbounds":[{"type":"reject","tag":"reject"}],
                "route":{"default":"reject"}
            })
            .to_string(),
        )
        .unwrap();
        let mut ctx = Context::new(&config).unwrap();
        ctx.limits.dial_timeout_ms = 30;
        ctx.dns = crate::dns::Dns::new(
            crate::dns::udp_resolver(dns.local_addr().unwrap(), options).unwrap(),
            1,
            Duration::from_secs(1),
        );
        let mut reality: crate::config::Reality = serde_json::from_value(serde_json::json!({
            "target":{"host":"controlled.test.","port":443},
            "private_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
            "server_names":["local.test"],"short_ids":[""]
        }))
        .unwrap();
        reality.target.host = "controlled.test.".into();
        let mut pending = Box::pin(crate::tls::reality::target::Target::connect(
            &reality,
            &ctx,
            &[],
            b"prefix",
        ));
        let mut query = [0; 2048];
        tokio::select! {
            result = &mut pending => panic!("目标请求过早结束: {:?}", result.err().map(|e| e.kind())),
            received = dns.recv_from(&mut query) => { received.unwrap(); }
        }
        let destination = crate::session::Target {
            host: Host::Domain("budget.test.".into()),
            port: 443,
        };
        assert_eq!(
            ctx.dns.resolve(&destination).await.unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            pending.await.err().unwrap().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(5),
                ctx.dns.resolve(&destination)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn dial_addresses_with_bind_uses_requested_source_ip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (_stream, peer) = listener.accept().await.unwrap();
            peer
        });
        let bind = crate::route::DirectBind {
            address: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            no_port: true,
        };
        let stream =
            super::dial_addresses_with_bind(&[target_addr], Duration::from_secs(2), Some(bind))
                .await
                .unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), bind.address);
        let peer = accept.await.unwrap();
        assert_eq!(peer.ip(), bind.address);
    }

    #[test]
    fn interleave_address_families_alternates_keeping_primary_first() {
        let v6_a: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6_b: std::net::SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let v4_a: std::net::SocketAddr = "198.51.100.1:443".parse().unwrap();
        let v4_b: std::net::SocketAddr = "198.51.100.2:443".parse().unwrap();
        assert_eq!(
            super::interleave_address_families(&[v6_a, v6_b, v4_a, v4_b]),
            vec![v6_a, v4_a, v6_b, v4_b]
        );
        assert_eq!(
            super::interleave_address_families(&[v4_a, v4_b, v6_a]),
            vec![v4_a, v6_a, v4_b]
        );
        assert_eq!(
            super::interleave_address_families(&[v4_a, v4_b]),
            vec![v4_a, v4_b]
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_races_stalled_first_candidate_after_stagger() {
        let slow: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let fast: std::net::SocketAddr = "198.51.100.1:443".parse().unwrap();
        let started = std::time::Instant::now();
        let winner = super::race_dial_with(
            &[slow, fast],
            Duration::from_millis(40),
            4,
            move |addr| async move {
                if addr == slow {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "stalled"))
                } else {
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(winner, fast);
        assert!(
            elapsed >= Duration::from_millis(30) && elapsed < Duration::from_secs(1),
            "unexpected Happy Eyeballs race duration: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_fails_over_immediately_on_fast_error_and_sets_keepalive() {
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { live_listener.accept().await.unwrap() });

        let stream = super::dial_addresses(&[dead_addr, live_addr], Duration::from_secs(2))
            .await
            .unwrap();
        assert!(stream.nodelay().unwrap());
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        let _ = accept.await.unwrap();
    }
}
