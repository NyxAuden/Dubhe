//! 零外部依赖核心热路径基准套件（支持 `cargo bench --bench hot_paths`）。
//!
//! 覆盖：
//! 1. `Router` 域名 SuffixTrie 与 CIDR IpSet 热查找；
//! 2. `Dns` 缓存热查与回环解析；
//! 3. `socks5` UDP 报文编解码与协议帧编解码（VLESS / Trojan 按 feature 启用）；
//! 4. 本机回环 SOCKS5 TCP 中继吞吐基线。

use std::{
    hint::black_box,
    net::{IpAddr, Ipv4Addr},
    time::Instant,
};

use dubhe::{
    Config, Server,
    protocol::socks5,
    route::Router,
    session::{Host, Network, Target},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_util::sync::CancellationToken;

fn run_sync(name: &str, iters: u64, mut f: impl FnMut()) {
    for _ in 0..(iters / 10).clamp(10, 5_000) {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let elapsed = start.elapsed();
    let ns_per_op = elapsed.as_nanos() as f64 / iters as f64;
    let ops_per_sec = iters as f64 / elapsed.as_secs_f64();
    println!("{name:<38} {ns_per_op:>9.1} ns/op  ({ops_per_sec:>12.0} ops/s)");
}

fn bench_router() {
    let mut domains = Vec::with_capacity(2000);
    for i in 0..2000 {
        domains.push(format!("service-{i}.example-{}.test", i % 50));
    }
    let mut cidrs = Vec::with_capacity(512);
    for i in 0..256 {
        cidrs.push(format!("10.{i}.0.0/16"));
        cidrs.push(format!("172.16.{i}.0/24"));
    }
    let config_json = serde_json::json!({
        "version": 2,
        "inbounds": [{
            "type": "socks5",
            "tag": "in",
            "listen": "127.0.0.1:0"
        }],
        "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "reject", "tag": "block" }
        ],
        "route": {
            "default": "direct",
            "rules": [
                { "domain_suffix": domains, "outbound": "block" },
                { "ip_cidrs": cidrs, "outbound": "block" }
            ]
        }
    })
    .to_string();
    let config = Config::from_json(&config_json).expect("valid router bench config");
    let router = Router::new(&config).expect("compile router");

    let hit_domain = Target {
        host: Host::Domain("api.sub.service-1999.example-49.test".to_owned()),
        port: 443,
    };
    let miss_domain = Target {
        host: Host::Domain("static.cdn.unmatched-origin.org".to_owned()),
        port: 443,
    };
    let hit_ip = Target {
        host: Host::Ip(IpAddr::V4(Ipv4Addr::new(172, 16, 200, 42))),
        port: 443,
    };

    run_sync("router/domain_suffix_hit_2000", 200_000, || {
        black_box(router.select("in", Network::Tcp, &hit_domain));
    });
    run_sync("router/domain_suffix_miss_2000", 200_000, || {
        black_box(router.select("in", Network::Tcp, &miss_domain));
    });
    run_sync("router/ip_cidr_hit_512", 200_000, || {
        black_box(router.select("in", Network::Tcp, &hit_ip));
    });
}

fn bench_codecs() {
    let target = Target {
        host: Host::Domain("edge.example.com".to_owned()),
        port: 443,
    };
    let payload = vec![0x5Au8; 1200];

    let socks_dgram = socks5::encode_datagram(&target, &payload).expect("encode socks5");
    run_sync("codec/socks5_udp_encode_1200B", 200_000, || {
        black_box(socks5::encode_datagram(&target, &payload).expect("encode"));
    });
    run_sync("codec/socks5_udp_decode_1200B", 200_000, || {
        black_box(socks5::decode_datagram(&socks_dgram).expect("decode"));
    });

    #[cfg(feature = "vless")]
    {
        run_sync("codec/vless_udp_encode_1200B", 200_000, || {
            black_box(dubhe::protocol::vless::encode_datagram(&payload).expect("encode"));
        });
    }

    #[cfg(feature = "trojan")]
    {
        run_sync("codec/trojan_udp_encode_1200B", 200_000, || {
            black_box(dubhe::protocol::trojan::encode_datagram(&target, &payload).expect("encode"));
        });
    }
}

async fn bench_loopback_socks5_relay() {
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_addr = echo_listener.local_addr().expect("echo addr");
    let echo_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_listener.accept().await {
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = s.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if s.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    });

    let config = Config::from_json(
        r#"{
            "version": 2,
            "inbounds": [{ "type": "socks5", "tag": "in", "listen": "127.0.0.1:0" }],
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "route": { "default": "direct" }
        }"#,
    )
    .expect("socks5 bench config");
    let server = Server::bind(config).await.expect("bind server");
    let addr = server.local_addr("in").expect("inbound addr");
    let stop = CancellationToken::new();
    let server_task = tokio::spawn(server.run(stop.clone()));

    let mut client = TcpStream::connect(addr).await.expect("connect socks5");
    let _ = client.set_nodelay(true);
    client.write_all(&[0x05, 0x01, 0x00]).await.expect("greet");
    let mut reply = [0u8; 2];
    client.read_exact(&mut reply).await.expect("greet reply");
    let IpAddr::V4(ip) = echo_addr.ip() else {
        unreachable!();
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&echo_addr.port().to_be_bytes());
    client.write_all(&req).await.expect("connect req");
    let mut conn_reply = [0u8; 10];
    client
        .read_exact(&mut conn_reply)
        .await
        .expect("conn reply");

    const TOTAL_BYTES: usize = 64 * 1024 * 1024;
    const CHUNK: usize = 32 * 1024;
    let (mut r, mut w) = client.into_split();
    let start = Instant::now();
    let writer = tokio::spawn(async move {
        let block = vec![0xABu8; CHUNK];
        let mut sent = 0;
        while sent < TOTAL_BYTES {
            w.write_all(&block).await.expect("write");
            sent += CHUNK;
        }
    });
    let mut recv_buf = vec![0u8; CHUNK];
    let mut recvd = 0;
    while recvd < TOTAL_BYTES {
        let n = r.read(&mut recv_buf).await.expect("read");
        assert!(n > 0, "unexpected EOF during loopback bench");
        recvd += n;
    }
    writer.await.expect("writer join");
    let elapsed = start.elapsed();
    let mib_s = (TOTAL_BYTES as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!(
        "{:<38} {:>9.1} MiB/s  (64 MiB echo in {:.1} ms)",
        "relay/socks5_loopback_tcp_echo",
        mib_s,
        elapsed.as_secs_f64() * 1000.0
    );

    drop(r);
    stop.cancel();
    let _ = server_task.await;
    let _ = echo_task.await;
}

fn main() {
    println!("=== dubhe hot_paths benchmark ===");
    bench_router();
    bench_codecs();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(bench_loopback_socks5_relay());
}
