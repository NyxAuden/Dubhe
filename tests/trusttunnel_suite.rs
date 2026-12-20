//! TrustTunnel 集成测试套件：
//! - 配置校验与密码脱敏；
//! - H2 协议语义（`_check` / `_icmp` / `405` / `407` / 乐观 0-RTT 写入）；
//! - Dubhe 客户端 ↔ Dubhe 服务端（H2 & H3 TCP + `_udp2` 多目标 UDP + 流量统计 + 热重载吊销）；
//! - 真实 `mihomo v1.19.35` 二进制互通（H2 & H3 TCP + `_udp2` UDP + 407 拒认证）。

mod common;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use common::{
    Certificate, Echo, PASSWORD, Running, address, exchange, socks, socks_config, try_socks,
};
use dubhe::Config;
use http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener as PortReservation},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};

const USER: &str = "tt-user";

fn resolve_mihomo_bin() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("MIHOMO_BIN") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(p);
        }
    }
    let manifest_path = std::env::var("REFERENCE_CLIENTS_MANIFEST")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join(".test-artifacts")
                .join("reference-clients.json")
        });
    let raw = std::fs::read_to_string(manifest_path).ok()?;
    let doc: Value = serde_json::from_str(&raw).ok()?;
    let clients = doc.get("clients")?.as_array()?;
    clients.iter().find_map(|entry| {
        if entry.get("name")?.as_str()? != "mihomo" {
            return None;
        }
        let path = PathBuf::from(entry.get("path")?.as_str()?);
        path.is_file().then_some(path)
    })
}

fn tt_inbound(cert: &Certificate, h3: bool, users: Value) -> Value {
    json!({
        "type": "trusttunnel",
        "tag": "tt-in",
        "listen": "127.0.0.1:0",
        "users": users,
        "h3": h3,
        "security": {
            "type": "tls",
            "certificate": cert.dir.path().join("cert.pem"),
            "private_key": cert.dir.path().join("key.pem"),
        }
    })
}

fn tt_server_config(cert: &Certificate, h3: bool, users: Value) -> Value {
    let mut cfg = socks_config();
    cfg["inbounds"] = json!([tt_inbound(cert, h3, users)]);
    cfg["limits"]["handshake_timeout_ms"] = json!(2000);
    cfg["limits"]["dial_timeout_ms"] = json!(2000);
    cfg["limits"]["udp_idle_timeout_ms"] = json!(5000);
    cfg
}

fn tt_client_config(cert: &Certificate, server_addr: SocketAddr, quic: bool) -> Value {
    let mut cfg = socks_config();
    cfg["inbounds"] = json!([{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}]);
    cfg["outbounds"] = json!([
        {
            "type": "trusttunnel",
            "tag": "tt-out",
            "endpoint": server_addr.to_string(),
            "username": USER,
            "password": PASSWORD,
            "quic": quic,
            "health_check": true,
            "security": {
                "type": "tls",
                "ca_file": cert.dir.path().join("cert.pem"),
                "server_name": "localhost",
            }
        }
    ]);
    cfg["route"] = json!({"default": "tt-out"});
    cfg["limits"]["handshake_timeout_ms"] = json!(3000);
    cfg["limits"]["dial_timeout_ms"] = json!(3000);
    cfg["limits"]["udp_idle_timeout_ms"] = json!(5000);
    cfg
}

async fn socks5_udp_associate(
    socks_addr: SocketAddr,
) -> Result<(TcpStream, UdpSocket, SocketAddr)> {
    let mut ctrl = TcpStream::connect(socks_addr).await?;
    ctrl.write_all(&[5, 1, 0]).await?;
    let mut greet = [0u8; 2];
    ctrl.read_exact(&mut greet).await?;
    ensure!(greet == [5, 0], "SOCKS5 greeting failed: {greet:?}");
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    let mut resp = [0u8; 10];
    ctrl.read_exact(&mut resp).await?;
    ensure!(resp[1] == 0, "UDP ASSOCIATE failed: {resp:?}");
    let relay_ip = Ipv4Addr::new(resp[4], resp[5], resp[6], resp[7]);
    let relay_port = u16::from_be_bytes([resp[8], resp[9]]);
    let relay_addr = SocketAddr::new(relay_ip.into(), relay_port);
    let client_udp = UdpSocket::bind("127.0.0.1:0").await?;
    Ok((ctrl, client_udp, relay_addr))
}

async fn socks5_udp_exchange(
    udp: &UdpSocket,
    relay: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let SocketAddr::V4(v4) = target else {
        bail!("expected IPv4 target");
    };
    let mut pkt = Vec::with_capacity(10 + payload.len());
    pkt.extend_from_slice(&[0, 0, 0, 1]);
    pkt.extend_from_slice(&v4.ip().octets());
    pkt.extend_from_slice(&v4.port().to_be_bytes());
    pkt.extend_from_slice(payload);
    udp.send_to(&pkt, relay).await?;

    let mut buf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(3), udp.recv_from(&mut buf)).await??;
    ensure!(n >= 10 && buf[3] == 1, "unexpected SOCKS5 UDP reply");
    Ok(buf[10..n].to_vec())
}

#[test]
fn config_validation_and_redaction() {
    let cert = Certificate::new();

    // 缺少 TLS 必须拒绝
    let mut no_tls = tt_server_config(&cert, false, json!([{"name": USER, "password": PASSWORD}]));
    no_tls["inbounds"][0]
        .as_object_mut()
        .unwrap()
        .remove("security");
    assert!(Config::from_json(&no_tls.to_string()).is_err());

    // 额外 transport 必须拒绝
    let mut with_transport =
        tt_server_config(&cert, false, json!([{"name": USER, "password": PASSWORD}]));
    with_transport["inbounds"][0]["transport"] = json!({"type": "ws", "path": "/ws"});
    assert!(Config::from_json(&with_transport.to_string()).is_err());

    // 用户名含冒号必须拒绝
    let bad_user = tt_server_config(
        &cert,
        false,
        json!([{"name": "alice:bob", "password": PASSWORD}]),
    );
    assert!(Config::from_json(&bad_user.to_string()).is_err());

    // udp_idle_timeout_secs = 0 必须拒绝
    let mut bad_idle =
        tt_server_config(&cert, false, json!([{"name": USER, "password": PASSWORD}]));
    bad_idle["inbounds"][0]["udp_idle_timeout_secs"] = json!(0);
    assert!(Config::from_json(&bad_idle.to_string()).is_err());

    // 合法 H2/H3 入站与出站通过校验且 Debug 脱敏密码
    let valid_srv = tt_server_config(&cert, true, json!([{"name": USER, "password": PASSWORD}]));
    Config::from_json(&valid_srv.to_string())
        .unwrap()
        .validate()
        .unwrap();

    let valid_cli = tt_client_config(&cert, "127.0.0.1:443".parse().unwrap(), true);
    let parsed_cli = Config::from_json(&valid_cli.to_string()).unwrap();
    parsed_cli.validate().unwrap();
    let dbg = format!("{:?}", parsed_cli.outbounds[0]);
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(PASSWORD));
}

async fn send_raw_h2_request(
    cert: &Certificate,
    addr: SocketAddr,
    method: Method,
    authority: &str,
    auth: Option<(&str, &str)>,
    early_body: Option<&[u8]>,
) -> Result<(StatusCode, h2::RecvStream, h2::SendStream<Bytes>)> {
    let tls = cert.connect_alpn(addr, &[b"h2"]).await;
    let (mut client, conn) = h2::client::handshake(tls).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder().method(method).uri(authority);
    if let Some((u, p)) = auth {
        builder = builder.header(
            "proxy-authorization",
            format!("Basic {}", STANDARD.encode(format!("{u}:{p}"))),
        );
    }
    let req = builder.body(())?;
    let (resp_fut, mut send) = client.send_request(req, early_body.is_none())?;
    if let Some(data) = early_body {
        // 乐观 0-RTT 写入：在收到 200 OK 之前就发送数据帧
        send.send_data(Bytes::copy_from_slice(data), false)?;
    }
    let resp = timeout(Duration::from_secs(3), resp_fut).await??;
    Ok((resp.status(), resp.into_body(), send))
}

#[tokio::test]
async fn h2_protocol_semantics_and_optimistic_write() -> Result<()> {
    let cert = Certificate::new();
    let cfg = tt_server_config(&cert, false, json!([{"name": USER, "password": PASSWORD}]));
    let server = Running::start(cfg).await;
    let addr = server.address;
    let echo = Echo::tcp("127.0.0.1", false).await;

    // 1. _check -> 200 OK
    let (status, _, _) = send_raw_h2_request(
        &cert,
        addr,
        Method::CONNECT,
        "_check",
        Some((USER, PASSWORD)),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK);

    // 2. _icmp -> 501 Not Implemented
    let (status, _, _) = send_raw_h2_request(
        &cert,
        addr,
        Method::CONNECT,
        "_icmp",
        Some((USER, PASSWORD)),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);

    // 3. 非 CONNECT -> 405 Method Not Allowed（RFC 9113 非 CONNECT 需带 scheme/path）
    let (status, _, _) = send_raw_h2_request(
        &cert,
        addr,
        Method::GET,
        "https://localhost/_check",
        Some((USER, PASSWORD)),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    // 4. 错误密码 -> 407 Proxy Authentication Required
    let (status, _, _) = send_raw_h2_request(
        &cert,
        addr,
        Method::CONNECT,
        "_check",
        Some((USER, "wrong-password")),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::PROXY_AUTHENTICATION_REQUIRED);

    // 4b. :authority 与 Host 不一致 -> 400 Bad Request
    {
        let tls = cert.connect_alpn(addr, &[b"h2"]).await;
        let (mut client, conn) = h2::client::handshake(tls).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("127.0.0.1:443")
            .header(http::header::HOST, "evil.example:443")
            .header(
                "proxy-authorization",
                format!("Basic {}", STANDARD.encode(format!("{USER}:{PASSWORD}"))),
            )
            .body(())?;
        let (resp_fut, _) = client.send_request(req, true)?;
        let resp = timeout(Duration::from_secs(3), resp_fut).await??;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 5. 乐观 0-RTT 写入：在 200 OK 之前发出的字节不能丢失
    let payload = b"optimistic-zero-rtt-payload";
    let (status, mut body, mut send) = send_raw_h2_request(
        &cert,
        addr,
        Method::CONNECT,
        &echo.address.to_string(),
        Some((USER, PASSWORD)),
        Some(payload),
    )
    .await?;
    assert_eq!(status, StatusCode::OK);
    let mut received = Vec::new();
    while received.len() < payload.len() {
        let chunk = timeout(Duration::from_secs(3), body.data())
            .await?
            .context("unexpected EOF")??;
        let len = chunk.len();
        received.extend_from_slice(&chunk);
        body.flow_control().release_capacity(len)?;
    }
    assert_eq!(received.as_slice(), payload);
    send.send_data(Bytes::new(), true)?;

    server.shutdown().await;
    Ok(())
}

async fn run_dubhe_to_dubhe_roundtrip(quic: bool) -> Result<()> {
    let cert = Certificate::new();
    let srv_cfg = tt_server_config(&cert, quic, json!([{"name": USER, "password": PASSWORD}]));
    let server = Running::start(srv_cfg).await;
    let tt_addr = server.address;

    let cli_cfg = tt_client_config(&cert, tt_addr, quic);
    let client = Running::start(cli_cfg).await;
    let socks_addr = client.address;

    let tcp_echo = Echo::tcp("127.0.0.1", false).await;
    let udp_echo_1 = Echo::udp("127.0.0.1").await;
    let udp_echo_2 = Echo::udp("127.0.0.1").await;

    // TCP 回显
    let (mut stream, _) = socks(1, address(tcp_echo.address), socks_addr).await;
    exchange(&mut stream, b"trusttunnel-tcp-echo-12345").await?;
    drop(stream);

    // 多目标 UDP 回显（复用同一 `_udp2` 流）
    let (_ctrl, client_udp, relay_addr) = socks5_udp_associate(socks_addr).await?;
    let r1 = socks5_udp_exchange(
        &client_udp,
        relay_addr,
        udp_echo_1.address,
        b"udp-target-one",
    )
    .await?;
    assert_eq!(r1, b"udp-target-one");
    let r2 = socks5_udp_exchange(
        &client_udp,
        relay_addr,
        udp_echo_2.address,
        b"udp-target-two",
    )
    .await?;
    assert_eq!(r2, b"udp-target-two");
    drop(_ctrl);
    drop(client_udp);

    // 校验服务端流量统计
    let snap = server.stats.snapshot();
    assert!(
        snap.uplink > 0 && snap.downlink > 0,
        "expected traffic stats > 0, got uplink={} downlink={}",
        snap.uplink,
        snap.downlink
    );

    client.shutdown().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn dubhe_to_dubhe_h2_tcp_and_udp() -> Result<()> {
    run_dubhe_to_dubhe_roundtrip(false).await
}

#[tokio::test]
async fn dubhe_to_dubhe_h3_tcp_and_udp() -> Result<()> {
    run_dubhe_to_dubhe_roundtrip(true).await
}

async fn run_high_freq_udp2_batch(quic: bool) -> Result<()> {
    let cert = Certificate::new();
    let srv_cfg = tt_server_config(&cert, quic, json!([{"name": USER, "password": PASSWORD}]));
    let server = Running::start(srv_cfg).await;
    let cli_cfg = tt_client_config(&cert, server.address, quic);
    let client = Running::start(cli_cfg).await;
    let udp_echo = Echo::udp("127.0.0.1").await;

    let (_ctrl, client_udp, relay_addr) = socks5_udp_associate(client.address).await?;
    let SocketAddr::V4(v4) = udp_echo.address else {
        bail!("expected IPv4 echo addr");
    };
    const COUNT: usize = 200;
    const WAVE: usize = 20;
    let mut received = std::collections::HashSet::with_capacity(COUNT);
    let mut buf = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    for wave_start in (0..COUNT).step_by(WAVE) {
        let wave_end = (wave_start + WAVE).min(COUNT);
        for i in wave_start..wave_end {
            let payload = format!("batch-pkt-{i:04}");
            let mut pkt = Vec::with_capacity(10 + payload.len());
            pkt.extend_from_slice(&[0, 0, 0, 1]);
            pkt.extend_from_slice(&v4.ip().octets());
            pkt.extend_from_slice(&v4.port().to_be_bytes());
            pkt.extend_from_slice(payload.as_bytes());
            client_udp.send_to(&pkt, relay_addr).await?;
        }
        while received.len() < wave_end {
            let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
            ensure!(
                !remain.is_zero(),
                "only received {}/{COUNT} UDP packets",
                received.len()
            );
            let (n, _) = match timeout(remain, client_udp.recv_from(&mut buf)).await {
                Ok(Ok(res)) => res,
                Ok(Err(err)) => bail!("recv_from failed after {}/{COUNT}: {err}", received.len()),
                Err(_) => bail!(
                    "timeout after {}/{COUNT} UDP packets (server={:?}, client={:?})",
                    received.len(),
                    server.stats.snapshot(),
                    client.stats.snapshot(),
                ),
            };
            ensure!(n >= 10 && buf[3] == 1, "unexpected SOCKS5 UDP reply");
            let text = String::from_utf8(buf[10..n].to_vec())?;
            received.insert(text);
        }
    }
    assert_eq!(received.len(), COUNT);
    assert!(received.contains("batch-pkt-0000"));
    assert!(received.contains("batch-pkt-0199"));
    assert_eq!(
        server.stats.snapshot().dropped,
        0,
        "server should not drop wave-paced 200-packet burst"
    );

    drop(_ctrl);
    drop(client_udp);
    client.shutdown().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn high_freq_udp2_batch_h2() -> Result<()> {
    run_high_freq_udp2_batch(false).await
}

#[tokio::test]
async fn high_freq_udp2_batch_h3() -> Result<()> {
    run_high_freq_udp2_batch(true).await
}

#[tokio::test]
async fn hot_reload_revokes_user_on_trusttunnel() -> Result<()> {
    let cert = Certificate::new();
    let cfg_json = tt_server_config(
        &cert,
        false,
        json!([
            {"name": "alice", "password": "pw1"},
            {"name": "bob", "password": "pw2"},
        ]),
    );
    let cfg = Config::from_json(&cfg_json.to_string())?;
    let server = dubhe::Server::bind(cfg).await?;
    let addr = server.local_addr("tt-in").unwrap();
    let hot = server.hot_reload_handle();
    let stop = tokio_util::sync::CancellationToken::new();
    let stop_task = stop.clone();
    let task = tokio::spawn(async move { server.run(stop_task).await });
    sleep(Duration::from_millis(100)).await;

    // 初始 alice 可用
    let (s1, _, _) = send_raw_h2_request(
        &cert,
        addr,
        Method::CONNECT,
        "_check",
        Some(("alice", "pw1")),
        None,
    )
    .await?;
    assert_eq!(s1, StatusCode::OK);

    // 热重载删除 alice，保留 bob
    let mut new_cfg_json = cfg_json.clone();
    new_cfg_json["inbounds"][0]["users"] = json!([{"name": "bob", "password": "pw2"}]);
    let new_cfg = Config::from_json(&new_cfg_json.to_string())?;
    assert!(hot.reload(&new_cfg)?, "应支持零停机热重载吊销用户");

    // alice 新连接被 407 拒绝
    let (s2, _, _) = send_raw_h2_request(
        &cert,
        addr,
        Method::CONNECT,
        "_check",
        Some(("alice", "pw1")),
        None,
    )
    .await?;
    assert_eq!(s2, StatusCode::PROXY_AUTHENTICATION_REQUIRED);

    // bob 仍可用
    let (s3, _, _) = send_raw_h2_request(
        &cert,
        addr,
        Method::CONNECT,
        "_check",
        Some(("bob", "pw2")),
        None,
    )
    .await?;
    assert_eq!(s3, StatusCode::OK);

    stop.cancel();
    let _ = timeout(Duration::from_secs(5), task).await;
    Ok(())
}

fn free_tcp_port() -> Result<u16> {
    Ok(PortReservation::bind("127.0.0.1:0")?.local_addr()?.port())
}

struct ChildGuard {
    child: Child,
    log_path: PathBuf,
}

impl ChildGuard {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn wait_for_tcp(addr: SocketAddr, child: &mut ChildGuard) -> Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    let mut tcp_ready_at: Option<tokio::time::Instant> = None;
    while tokio::time::Instant::now() < deadline {
        if let Some(status) = child.child.try_wait()? {
            bail!("mihomo exited early ({status}):\n{}", child.log());
        }
        if tcp_ready_at.is_none() && TcpStream::connect(addr).await.is_ok() {
            tcp_ready_at = Some(tokio::time::Instant::now());
        }
        if let Some(ready_at) = tcp_ready_at {
            // mihomo opens mixed-port ~25ms before its proxy providers finish initializing.
            if child.log().contains("Start initial compatible provider")
                || ready_at.elapsed() >= Duration::from_millis(500)
            {
                sleep(Duration::from_millis(20)).await;
                return Ok(());
            }
        }
        sleep(Duration::from_millis(25)).await;
    }
    bail!("mihomo did not listen on {addr}:\n{}", child.log());
}

async fn run_mihomo_interop(quic: bool) -> Result<()> {
    let Some(mihomo) = resolve_mihomo_bin() else {
        if std::env::var_os("MIHOMO_INTEROP_REQUIRED").is_some() {
            bail!(
                "mihomo binary not found in MIHOMO_BIN or .test-artifacts/reference-clients.json"
            );
        }
        eprintln!(
            "skipping TrustTunnel mihomo interop (quic={quic}): reference mihomo binary not present"
        );
        return Ok(());
    };
    let cert = Certificate::new();
    let srv_cfg = tt_server_config(&cert, quic, json!([{"name": USER, "password": PASSWORD}]));
    let server = Running::start(srv_cfg).await;
    let tt_addr = server.address;

    let tcp_echo = Echo::tcp("127.0.0.1", false).await;
    let udp_echo_1 = Echo::udp("127.0.0.1").await;
    let udp_echo_2 = Echo::udp("127.0.0.1").await;

    let tmp = tempfile::tempdir()?;
    let mixed_port = free_tcp_port()?;
    let socks_addr: SocketAddr = format!("127.0.0.1:{mixed_port}").parse()?;
    let cfg_path = tmp.path().join("mihomo.yaml");
    let log_path = tmp.path().join("mihomo.log");
    let alpn = if quic { "h3" } else { "h2" };
    let yaml = format!(
        r#"
mixed-port: {mixed_port}
allow-lan: false
mode: rule
log-level: debug
proxies:
  - name: tt
    type: trusttunnel
    server: 127.0.0.1
    port: {port}
    username: "{user}"
    password: "{password}"
    sni: localhost
    skip-cert-verify: true
    udp: true
    health-check: true
    quic: {quic}
    alpn:
      - {alpn}
rules:
  - MATCH,tt
"#,
        port = tt_addr.port(),
        user = USER,
        password = PASSWORD,
        quic = quic,
        alpn = alpn,
    );
    std::fs::write(&cfg_path, yaml)?;
    let log_file = std::fs::File::create(&log_path)?;
    let child = Command::new(&mihomo)
        .arg("-d")
        .arg(tmp.path())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::from(log_file.try_clone()?))
        .stderr(Stdio::from(log_file))
        .spawn()
        .context("spawn mihomo")?;
    let mut guard = ChildGuard { child, log_path };
    wait_for_tcp(socks_addr, &mut guard).await?;

    // TCP 回显
    let (mut stream, _) = socks(1, address(tcp_echo.address), socks_addr).await;
    if let Err(err) = exchange(&mut stream, b"mihomo-trusttunnel-tcp-ok").await {
        bail!("TCP exchange failed: {err}\nmihomo log:\n{}", guard.log());
    }
    drop(stream);

    // UDP 多目标回显（`_udp2`）
    let (_ctrl, client_udp, relay_addr) = socks5_udp_associate(socks_addr).await?;
    let r1 =
        socks5_udp_exchange(&client_udp, relay_addr, udp_echo_1.address, b"mihomo-udp-1").await?;
    assert_eq!(r1, b"mihomo-udp-1", "mihomo log:\n{}", guard.log());
    let r2 =
        socks5_udp_exchange(&client_udp, relay_addr, udp_echo_2.address, b"mihomo-udp-2").await?;
    assert_eq!(r2, b"mihomo-udp-2", "mihomo log:\n{}", guard.log());
    drop(_ctrl);
    drop(client_udp);

    // 流量统计 > 0
    let snap = server.stats.snapshot();
    assert!(
        snap.uplink > 0 && snap.downlink > 0,
        "expected uplink/downlink > 0, got {}/{}",
        snap.uplink,
        snap.downlink
    );

    drop(guard);

    // 错误密码被 407 拒绝
    let bad_port = free_tcp_port()?;
    let bad_socks: SocketAddr = format!("127.0.0.1:{bad_port}").parse()?;
    let bad_cfg = tmp.path().join("mihomo-bad.yaml");
    let bad_log = tmp.path().join("mihomo-bad.log");
    let bad_yaml = format!(
        r#"
mixed-port: {bad_port}
allow-lan: false
mode: rule
log-level: debug
proxies:
  - name: tt-bad
    type: trusttunnel
    server: 127.0.0.1
    port: {port}
    username: "{user}"
    password: "deliberately-wrong-password"
    sni: localhost
    skip-cert-verify: true
    udp: true
    health-check: true
    quic: {quic}
    alpn:
      - {alpn}
rules:
  - MATCH,tt-bad
"#,
        port = tt_addr.port(),
        user = USER,
        quic = quic,
        alpn = alpn,
    );
    std::fs::write(&bad_cfg, bad_yaml)?;
    let bad_log_file = std::fs::File::create(&bad_log)?;
    let bad_child = Command::new(&mihomo)
        .arg("-d")
        .arg(tmp.path())
        .arg("-f")
        .arg(&bad_cfg)
        .stdout(Stdio::from(bad_log_file.try_clone()?))
        .stderr(Stdio::from(bad_log_file))
        .spawn()
        .context("spawn mihomo bad auth")?;
    let mut bad_guard = ChildGuard {
        child: bad_child,
        log_path: bad_log,
    };
    wait_for_tcp(bad_socks, &mut bad_guard).await?;

    let rejected_before = server.stats.snapshot().rejected;
    let res = timeout(Duration::from_secs(5), async {
        let (mut s, _) = try_socks(1, address(tcp_echo.address), bad_socks).await?;
        s.write_all(b"should-fail").await?;
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await?;
        Ok::<usize, std::io::Error>(n)
    })
    .await;
    let failed = match res {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => true,
        Ok(Ok(_)) => false,
    };
    ensure!(failed, "错误密码不应成功回显:\n{}", bad_guard.log());
    sleep(Duration::from_millis(100)).await;
    let rejected_after = server.stats.snapshot().rejected;
    ensure!(
        rejected_after > rejected_before,
        "expected rejected count to increase (before={rejected_before}, after={rejected_after})\n{}",
        bad_guard.log()
    );

    drop(bad_guard);
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn mihomo_v1_19_35_h2_interop() -> Result<()> {
    run_mihomo_interop(false).await
}

#[tokio::test]
async fn mihomo_v1_19_35_h3_interop() -> Result<()> {
    run_mihomo_interop(true).await
}

async fn run_pool_multiplex_test(quic: bool) -> Result<()> {
    let cert = Certificate::new();
    let mut srv_cfg = tt_server_config(&cert, quic, json!([{"name": USER, "password": PASSWORD}]));
    // 默认 max_grpc_streams_per_connection=16；此处需同时承载 16 条 TCP 流 + 1 条 _udp2。
    srv_cfg["limits"]["max_grpc_streams_per_connection"] = json!(64);
    let server = Running::start(srv_cfg).await;
    let tt_addr = server.address;

    let cli_cfg = tt_client_config(&cert, tt_addr, quic);
    let client = Running::start(cli_cfg).await;
    let socks_addr = client.address;

    let tcp_echo_a = Echo::tcp("127.0.0.1", false).await;
    let tcp_echo_b = Echo::tcp("127.0.0.1", false).await;
    let udp_echo_a = Echo::udp("127.0.0.1").await;
    let udp_echo_b = Echo::udp("127.0.0.1").await;

    // 16 条并发 TCP 流（交替访问两个不同目标端口）+ 1 条 `_udp2` 流同时保持活跃，
    // 验证它们精确复用到同一条底层 H2/H3 连接且 `:authority` 互不串扰。
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(17));
    let mut handles = Vec::with_capacity(16);
    for i in 0..16usize {
        let target_addr = if i % 2 == 0 {
            tcp_echo_a.address
        } else {
            tcp_echo_b.address
        };
        let barrier = barrier.clone();
        handles.push(tokio::spawn(async move {
            let (mut stream, _) = socks(1, address(target_addr), socks_addr).await;
            let payload = format!("mux-{quic}-stream-{i:02}-payload");
            exchange(&mut stream, payload.as_bytes()).await?;
            timeout(Duration::from_secs(10), barrier.wait()).await?;
            let tail = format!("mux-{quic}-stream-{i:02}-tail");
            exchange(&mut stream, tail.as_bytes()).await?;
            Ok::<(), anyhow::Error>(())
        }));
    }

    let (_ctrl, client_udp, relay_addr) = socks5_udp_associate(socks_addr).await?;
    let r1 = socks5_udp_exchange(
        &client_udp,
        relay_addr,
        udp_echo_a.address,
        b"mux-udp-target-a",
    )
    .await?;
    assert_eq!(r1, b"mux-udp-target-a");
    let r2 = socks5_udp_exchange(
        &client_udp,
        relay_addr,
        udp_echo_b.address,
        b"mux-udp-target-b",
    )
    .await?;
    assert_eq!(r2, b"mux-udp-target-b");

    // 等待全部 16 条 TCP 流完成首轮回显并同时存活。
    timeout(Duration::from_secs(10), barrier.wait()).await?;
    let active_conns = server.stats.snapshot().connections;
    assert_eq!(
        active_conns, 1,
        "16 条并发 TCP 流 + _udp2 应复用单条底层连接 (quic={quic}), 实际 connections={active_conns}"
    );

    for handle in handles {
        timeout(Duration::from_secs(10), handle).await???;
    }

    drop(_ctrl);
    drop(client_udp);
    client.shutdown().await;
    server.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn trusttunnel_h2_outbound_pool_multiplexes_concurrent_streams() -> Result<()> {
    run_pool_multiplex_test(false).await?;

    // 验证服务端关闭后，客户端池能自动摘除失效连接并重连恢复。
    let cert = Certificate::new();
    let mut srv_cfg = tt_server_config(&cert, false, json!([{"name": USER, "password": PASSWORD}]));
    let port = free_tcp_port()?;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    srv_cfg["inbounds"][0]["listen"] = json!(addr.to_string());
    let server1 = Running::start(srv_cfg.clone()).await;

    let cli_cfg = tt_client_config(&cert, addr, false);
    let client = Running::start(cli_cfg).await;
    let socks_addr = client.address;
    let echo = Echo::tcp("127.0.0.1", false).await;

    let (mut s1, _) = socks(1, address(echo.address), socks_addr).await;
    exchange(&mut s1, b"before-restart").await?;
    drop(s1);

    // 停掉旧服务端并在同端口启动新服务端。
    server1.shutdown().await;
    let server2 = Running::start(srv_cfg).await;

    let (mut s2, _) = socks(1, address(echo.address), socks_addr).await;
    exchange(&mut s2, b"after-restart").await?;
    drop(s2);

    client.shutdown().await;
    server2.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn trusttunnel_h3_outbound_pool_multiplexes_concurrent_streams() -> Result<()> {
    run_pool_multiplex_test(true).await
}
