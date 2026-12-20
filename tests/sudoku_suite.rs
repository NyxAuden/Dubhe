//! Sudoku 集成测试套件：
//! - 配置校验与密钥脱敏；
//! - Dubhe 客户端 ↔ Dubhe 服务端（TCP / UoT UDP / Multiplex / 热重载用户吊销 / 主动探测失败回落）；
//! - 真实 `mihomo v1.19.35` 全矩阵互通：
//!   1. `prefer_entropy` + `chacha20-poly1305` + `enable_pure_downlink: true` + `legacy` + Ed25519 split key；
//!   2. `prefer_ascii` + `aes-128-gcm` + `enable_pure_downlink: false` + `disable` + `multiplex: on`；
//!   3. `custom_table: "xpxvvpvv"` + `httpmask: { mode: "stream", path-root: "cdn1", tls: true }`；
//!   4. `httpmask: { mode: "poll", path-root: "cdn2" }`；
//!   5. `httpmask: { mode: "ws", path-root: "cdn3", tls: true }`。

mod common;

use anyhow::{Context, Result, bail, ensure};
use common::{Certificate, Echo, Running, address, exchange, socks, socks_config, try_socks};
use dubhe::Config;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr, TcpListener as PortReservation},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};

const PSK: &str = "sudoku-test-psk-value";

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
    let (n, _) = timeout(Duration::from_secs(4), udp.recv_from(&mut buf)).await??;
    ensure!(n >= 10 && buf[3] == 1, "unexpected SOCKS5 UDP reply");
    Ok(buf[10..n].to_vec())
}

fn sudoku_server_config(inbound: Value) -> Value {
    let mut cfg = socks_config();
    cfg["inbounds"] = json!([inbound]);
    cfg["limits"]["handshake_timeout_ms"] = json!(5000);
    cfg["limits"]["dial_timeout_ms"] = json!(5000);
    cfg["limits"]["udp_idle_timeout_ms"] = json!(5000);
    cfg
}

fn sudoku_client_config(outbound: Value) -> Value {
    let mut cfg = socks_config();
    cfg["inbounds"] = json!([{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}]);
    cfg["outbounds"] = json!([outbound]);
    cfg["route"] = json!({"default": "sdk-out"});
    cfg["limits"]["handshake_timeout_ms"] = json!(5000);
    cfg["limits"]["dial_timeout_ms"] = json!(5000);
    cfg["limits"]["udp_idle_timeout_ms"] = json!(5000);
    cfg
}

#[test]
fn config_validation_and_redaction() {
    let base = json!({
        "type": "sudoku",
        "tag": "sdk-in",
        "listen": "127.0.0.1:0",
        "key": PSK,
        "aead_method": "chacha20-poly1305",
        "padding_min": 10,
        "padding_max": 30,
        "table_type": "prefer_entropy",
        "enable_pure_downlink": true,
    });
    let ok_cfg = Config::from_json(&sudoku_server_config(base.clone()).to_string()).unwrap();
    ok_cfg.validate().unwrap();
    let dbg = format!("{:?}", ok_cfg.inbounds[0]);
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains(PSK));

    // Empty key rejected
    let mut bad = base.clone();
    bad["key"] = json!("");
    assert!(Config::from_json(&sudoku_server_config(bad).to_string()).is_err());

    // Invalid padding range rejected
    let mut bad = base.clone();
    bad["padding_min"] = json!(50);
    bad["padding_max"] = json!(10);
    assert!(Config::from_json(&sudoku_server_config(bad).to_string()).is_err());

    // Invalid custom_table rejected
    let mut bad = base.clone();
    bad["custom_table"] = json!("xxxxxxxx");
    assert!(Config::from_json(&sudoku_server_config(bad).to_string()).is_err());

    // Invalid path_root rejected
    let mut bad = base.clone();
    bad["httpmask"] = json!({"mode": "ws", "path_root": "a/b"});
    assert!(Config::from_json(&sudoku_server_config(bad).to_string()).is_err());

    // Extra transport rejected
    let mut bad = base.clone();
    bad["transport"] = json!({"type": "ws", "path": "/ws"});
    assert!(Config::from_json(&sudoku_server_config(bad).to_string()).is_err());

    // Outbound key redacted
    let out = json!({
        "type": "sudoku",
        "tag": "sdk-out",
        "endpoint": "127.0.0.1:443",
        "key": PSK,
        "multiplex": "on",
    });
    let cli_cfg = Config::from_json(&sudoku_client_config(out).to_string()).unwrap();
    cli_cfg.validate().unwrap();
    let out_dbg = format!("{:?}", cli_cfg.outbounds[0]);
    assert!(out_dbg.contains("[REDACTED]"));
    assert!(!out_dbg.contains(PSK));
}

#[tokio::test]
async fn dubhe_to_dubhe_tcp_uot_mux_and_hot_reload() -> Result<()> {
    let kp = dubhe::protocol::sudoku::keygen(None)?;
    let master = kp["master_key"].as_str().unwrap().to_owned();
    let pub_key = kp["public_key"].as_str().unwrap().to_owned();
    let split1 = kp["split_key"].as_str().unwrap().to_owned();
    let kp2 = dubhe::protocol::sudoku::keygen(Some(&master))?;
    let split2 = kp2["split_key"].as_str().unwrap().to_owned();

    let srv_in = json!({
        "type": "sudoku",
        "tag": "sdk-in",
        "listen": "127.0.0.1:0",
        "key": pub_key,
        "users": [
            {"name": "alice", "password": split1},
            {"name": "bob", "password": split2},
        ],
        "aead_method": "aes-128-gcm",
        "padding_min": 5,
        "padding_max": 15,
        "table_type": "prefer_ascii",
        "enable_pure_downlink": false,
        "httpmask": {"disable": true}
    });
    let srv_cfg_json = sudoku_server_config(srv_in);
    let srv_cfg = Config::from_json(&srv_cfg_json.to_string())?;
    let server = dubhe::Server::bind(srv_cfg).await?;
    let srv_addr = server.local_addr("sdk-in").unwrap();
    let hot = server.hot_reload_handle();
    let stop = tokio_util::sync::CancellationToken::new();
    let stop_srv = stop.clone();
    let srv_task = tokio::spawn(async move { server.run(stop_srv).await });
    sleep(Duration::from_millis(80)).await;

    let cli_alice = Running::start(sudoku_client_config(json!({
        "type": "sudoku",
        "tag": "sdk-out",
        "endpoint": srv_addr.to_string(),
        "key": split1,
        "aead_method": "aes-128-gcm",
        "padding_min": 5,
        "padding_max": 15,
        "table_type": "prefer_ascii",
        "enable_pure_downlink": false,
        "httpmask": {"disable": true},
        "multiplex": "on",
    })))
    .await;
    let cli_bob = Running::start(sudoku_client_config(json!({
        "type": "sudoku",
        "tag": "sdk-out",
        "endpoint": srv_addr.to_string(),
        "key": split2,
        "aead_method": "aes-128-gcm",
        "padding_min": 5,
        "padding_max": 15,
        "table_type": "prefer_ascii",
        "enable_pure_downlink": false,
        "httpmask": {"disable": true},
    })))
    .await;

    let tcp_echo = Echo::tcp("127.0.0.1", false).await;
    let udp_echo = Echo::udp("127.0.0.1").await;

    // Concurrent TCP mux through alice
    let mut joins = Vec::new();
    for i in 0..4 {
        let addr_s = cli_alice.address;
        let target = tcp_echo.address;
        joins.push(tokio::spawn(async move {
            let (mut s, _) = socks(1, address(target), addr_s).await;
            let msg = format!("dubhe-mux-stream-{i}");
            exchange(&mut s, msg.as_bytes()).await
        }));
    }
    for j in joins {
        j.await??;
    }

    // UoT UDP through alice
    let (_ctrl, udp, relay) = socks5_udp_associate(cli_alice.address).await?;
    let rep = socks5_udp_exchange(&udp, relay, udp_echo.address, b"dubhe-uot-echo").await?;
    assert_eq!(rep, b"dubhe-uot-echo");
    drop(_ctrl);
    drop(udp);

    // Hot reload: revoke alice, keep bob
    let mut new_srv = srv_cfg_json.clone();
    new_srv["inbounds"][0]["users"] = json!([{"name": "bob", "password": split2}]);
    assert!(hot.reload(&Config::from_json(&new_srv.to_string())?)?);

    // New alice connection fails
    let alice_res = timeout(Duration::from_secs(3), async {
        let (mut s, _) = try_socks(1, address(tcp_echo.address), cli_alice.address).await?;
        s.write_all(b"revoked").await?;
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await?;
        Ok::<usize, std::io::Error>(n)
    })
    .await;
    assert!(matches!(alice_res, Ok(Ok(0)) | Ok(Err(_)) | Err(_)));

    // Bob still succeeds
    let (mut s, _) = socks(1, address(tcp_echo.address), cli_bob.address).await;
    exchange(&mut s, b"bob-still-ok").await?;

    cli_alice.shutdown().await;
    cli_bob.shutdown().await;
    stop.cancel();
    let _ = timeout(Duration::from_secs(5), srv_task).await;
    Ok(())
}

#[tokio::test]
async fn active_probe_fallback_replays_raw_http() -> Result<()> {
    let decoy = TcpListener::bind("127.0.0.1:0").await?;
    let decoy_addr = decoy.local_addr()?;
    let decoy_task = tokio::spawn(async move {
        let (mut sock, _) = decoy.accept().await?;
        let mut buf = [0u8; 1024];
        let n = sock.read(&mut buf).await?;
        let req = String::from_utf8_lossy(&buf[..n]).into_owned();
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\ndecoy-ok!",
        )
        .await?;
        Ok::<String, std::io::Error>(req)
    });

    let srv = Running::start(sudoku_server_config(json!({
        "type": "sudoku",
        "tag": "sdk-ws",
        "listen": "127.0.0.1:0",
        "key": PSK,
        "httpmask": {"mode": "ws", "path_root": "cdn3"},
        "fallbacks": [{"dest": decoy_addr.to_string()}],
    })))
    .await;

    let mut probe = TcpStream::connect(srv.address).await?;
    probe
        .write_all(b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nAuthorization: Bearer invalidtoken\r\n\r\n")
        .await?;
    let mut resp = Vec::new();
    timeout(Duration::from_secs(3), probe.read_to_end(&mut resp)).await??;
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.contains("decoy-ok!"), "got: {resp_str}");

    let received_req = timeout(Duration::from_secs(3), decoy_task).await???;
    assert!(received_req.starts_with("GET /ws HTTP/1.1\r\n"));
    assert!(received_req.contains("Authorization: Bearer invalidtoken"));

    srv.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn kip_handshake_failure_replays_to_fallback() -> Result<()> {
    // 1. 非 HTTP 随机/错密钥字节在禁用 HTTPMask 的 Sudoku 入站触发 KIP 失败 → 完整回放至诱饵站
    let decoy_raw = TcpListener::bind("127.0.0.1:0").await?;
    let decoy_raw_addr = decoy_raw.local_addr()?;
    let raw_payload = b"\x00\x9f\xde\xad\xbe\xefRANDOM-PROBE-BYTES!".to_vec();
    let expected_raw = raw_payload.clone();
    let decoy_raw_task = tokio::spawn(async move {
        let (mut sock, _) = decoy_raw.accept().await?;
        let mut buf = vec![0u8; expected_raw.len()];
        sock.read_exact(&mut buf).await?;
        sock.write_all(b"RAW-FALLBACK-OK").await?;
        Ok::<Vec<u8>, std::io::Error>(buf)
    });

    let srv_raw = Running::start(sudoku_server_config(json!({
        "type": "sudoku",
        "tag": "sdk-raw-fb",
        "listen": "127.0.0.1:0",
        "key": PSK,
        "httpmask": {"disable": true},
        "fallbacks": [{"dest": decoy_raw_addr.to_string()}],
    })))
    .await;

    let mut probe = TcpStream::connect(srv_raw.address).await?;
    probe.write_all(&raw_payload).await?;
    let mut resp = Vec::new();
    timeout(Duration::from_secs(3), probe.read_to_end(&mut resp)).await??;
    assert_eq!(resp, b"RAW-FALLBACK-OK");
    let received_raw = timeout(Duration::from_secs(3), decoy_raw_task).await???;
    assert_eq!(received_raw, raw_payload);
    srv_raw.shutdown().await;

    // 2. 普通无 X-Sudoku-Tunnel 头部的 HTTP 请求在 stream 模式入站直接回放至诱饵站
    let decoy_http = TcpListener::bind("127.0.0.1:0").await?;
    let decoy_http_addr = decoy_http.local_addr()?;
    let decoy_http_task = tokio::spawn(async move {
        let (mut sock, _) = decoy_http.accept().await?;
        let mut buf = [0u8; 1024];
        let n = sock.read(&mut buf).await?;
        sock.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nplain-http",
        )
        .await?;
        Ok::<String, std::io::Error>(String::from_utf8_lossy(&buf[..n]).into_owned())
    });

    let srv_http = Running::start(sudoku_server_config(json!({
        "type": "sudoku",
        "tag": "sdk-stream-fb",
        "listen": "127.0.0.1:0",
        "key": PSK,
        "httpmask": {"mode": "stream", "path_root": "cdn1"},
        "fallbacks": [{"dest": decoy_http_addr.to_string()}],
    })))
    .await;

    let mut http_probe = TcpStream::connect(srv_http.address).await?;
    http_probe
        .write_all(b"GET /index.html HTTP/1.1\r\nHost: decoy.example\r\nConnection: close\r\n\r\n")
        .await?;
    let mut http_resp = Vec::new();
    timeout(
        Duration::from_secs(3),
        http_probe.read_to_end(&mut http_resp),
    )
    .await??;
    assert!(
        String::from_utf8_lossy(&http_resp).contains("plain-http"),
        "got: {}",
        String::from_utf8_lossy(&http_resp)
    );
    let got_req = timeout(Duration::from_secs(3), decoy_http_task).await???;
    assert!(got_req.starts_with("GET /index.html HTTP/1.1\r\n"));
    srv_http.shutdown().await;

    Ok(())
}

async fn spawn_mihomo(
    yaml: &str,
    dir: &tempfile::TempDir,
    name: &str,
) -> Result<Option<(ChildGuard, SocketAddr)>> {
    let Some(mihomo) = resolve_mihomo_bin() else {
        if std::env::var_os("MIHOMO_INTEROP_REQUIRED").is_some() {
            bail!(
                "mihomo binary not found in MIHOMO_BIN or .test-artifacts/reference-clients.json"
            );
        }
        eprintln!("skipping sudoku mihomo interop ({name}): reference mihomo binary not present");
        return Ok(None);
    };
    let port = free_tcp_port()?;
    let socks_addr: SocketAddr = format!("127.0.0.1:{port}").parse()?;
    let full_yaml = yaml.replace("__MIXED_PORT__", &port.to_string());
    let cfg_path = dir.path().join(format!("{name}.yaml"));
    let log_path = dir.path().join(format!("{name}.log"));
    std::fs::write(&cfg_path, full_yaml)?;
    let log_file = std::fs::File::create(&log_path)?;
    let child = Command::new(&mihomo)
        .arg("-d")
        .arg(dir.path())
        .arg("-f")
        .arg(&cfg_path)
        .stdout(Stdio::from(log_file.try_clone()?))
        .stderr(Stdio::from(log_file))
        .spawn()
        .context("spawn mihomo")?;
    let mut guard = ChildGuard { child, log_path };
    wait_for_tcp(socks_addr, &mut guard).await?;
    Ok(Some((guard, socks_addr)))
}

#[tokio::test]
async fn mihomo_v1_19_35_full_matrix() -> Result<()> {
    if resolve_mihomo_bin().is_none() {
        if std::env::var_os("MIHOMO_INTEROP_REQUIRED").is_some() {
            bail!("mihomo binary not found");
        }
        eprintln!("skipping sudoku mihomo matrix: binary not found");
        return Ok(());
    }

    let tmp = tempfile::tempdir()?;
    let cert = Certificate::new();
    let tcp_echo = Echo::tcp("127.0.0.1", false).await;
    let udp_echo_1 = Echo::udp("127.0.0.1").await;
    let udp_echo_2 = Echo::udp("127.0.0.1").await;

    // Case 1: prefer_entropy + chacha20-poly1305 + pure_downlink + legacy + Ed25519 split key
    {
        let kp = dubhe::protocol::sudoku::keygen(None)?;
        let pub_key = kp["public_key"].as_str().unwrap();
        let split_key = kp["split_key"].as_str().unwrap();
        let srv = Running::start(sudoku_server_config(json!({
            "type": "sudoku",
            "tag": "sdk-1",
            "listen": "127.0.0.1:0",
            "key": pub_key,
            "aead_method": "chacha20-poly1305",
            "table_type": "prefer_entropy",
            "enable_pure_downlink": true,
            "httpmask": {"mode": "legacy"}
        })))
        .await;
        let yaml = format!(
            r#"
mixed-port: __MIXED_PORT__
allow-lan: false
mode: rule
log-level: debug
proxies:
  - name: s1
    type: sudoku
    server: 127.0.0.1
    port: {port}
    key: "{split_key}"
    aead-method: chacha20-poly1305
    table-type: prefer_entropy
    enable-pure-downlink: true
    httpmask:
      disable: false
      mode: legacy
rules:
  - MATCH,s1
"#,
            port = srv.address.port()
        );
        let (guard, socks_addr) = spawn_mihomo(&yaml, &tmp, "case1").await?.unwrap();
        let (mut s, _) = socks(1, address(tcp_echo.address), socks_addr).await;
        if let Err(e) = exchange(&mut s, b"case1-entropy-legacy-split").await {
            bail!("case1 tcp failed: {e}\nmihomo log:\n{}", guard.log());
        }
        drop(s);

        let (_ctrl, udp, relay) = socks5_udp_associate(socks_addr).await?;
        let r1 = socks5_udp_exchange(&udp, relay, udp_echo_1.address, b"c1-udp-1").await?;
        assert_eq!(r1, b"c1-udp-1", "{}", guard.log());
        let r2 = socks5_udp_exchange(&udp, relay, udp_echo_2.address, b"c1-udp-2").await?;
        assert_eq!(r2, b"c1-udp-2", "{}", guard.log());
        drop(_ctrl);
        drop(udp);
        drop(guard);

        // Wrong key rejected
        let bad_yaml = format!(
            r#"
mixed-port: __MIXED_PORT__
allow-lan: false
mode: rule
log-level: debug
proxies:
  - name: s1-bad
    type: sudoku
    server: 127.0.0.1
    port: {port}
    key: "wrong-key-value"
    aead-method: chacha20-poly1305
    table-type: prefer_entropy
    enable-pure-downlink: true
    httpmask:
      disable: false
      mode: legacy
rules:
  - MATCH,s1-bad
"#,
            port = srv.address.port()
        );
        let (bad_guard, bad_socks) = spawn_mihomo(&bad_yaml, &tmp, "case1-bad").await?.unwrap();
        let bad_res = timeout(Duration::from_secs(4), async {
            let (mut s, _) = try_socks(1, address(tcp_echo.address), bad_socks).await?;
            s.write_all(b"nope").await?;
            let mut buf = [0u8; 16];
            s.read(&mut buf).await
        })
        .await;
        ensure!(
            matches!(bad_res, Ok(Ok(0)) | Ok(Err(_)) | Err(_)),
            "wrong key should fail:\n{}",
            bad_guard.log()
        );
        drop(bad_guard);
        srv.shutdown().await;
    }

    // Case 2: prefer_ascii + aes-128-gcm + PackedDownlink + httpmask disable + multiplex: on
    {
        let srv = Running::start(sudoku_server_config(json!({
            "type": "sudoku",
            "tag": "sdk-2",
            "listen": "127.0.0.1:0",
            "key": PSK,
            "aead_method": "aes-128-gcm",
            "table_type": "prefer_ascii",
            "enable_pure_downlink": false,
            "httpmask": {"disable": true}
        })))
        .await;
        let yaml = format!(
            r#"
mixed-port: __MIXED_PORT__
allow-lan: false
mode: rule
log-level: debug
proxies:
  - name: s2
    type: sudoku
    server: 127.0.0.1
    port: {port}
    key: "{PSK}"
    aead-method: aes-128-gcm
    table-type: prefer_ascii
    enable-pure-downlink: false
    httpmask:
      disable: true
      multiplex: "on"
rules:
  - MATCH,s2
"#,
            port = srv.address.port()
        );
        let (guard, socks_addr) = spawn_mihomo(&yaml, &tmp, "case2").await?.unwrap();
        let mut joins = Vec::new();
        for i in 0..4 {
            let target = tcp_echo.address;
            joins.push(tokio::spawn(async move {
                let (mut s, _) = socks(1, address(target), socks_addr).await;
                let msg = format!("case2-ascii-mux-{i}");
                exchange(&mut s, msg.as_bytes()).await
            }));
        }
        for j in joins {
            j.await??;
        }
        let (_ctrl, udp, relay) = socks5_udp_associate(socks_addr).await?;
        let r = socks5_udp_exchange(&udp, relay, udp_echo_1.address, b"c2-udp").await?;
        assert_eq!(r, b"c2-udp", "{}", guard.log());
        drop(_ctrl);
        drop(udp);
        drop(guard);
        srv.shutdown().await;
    }

    // Case 3: custom_table "xpxvvpvv" + httpmask stream + path-root cdn1 + TLS
    {
        let srv = Running::start(sudoku_server_config(json!({
            "type": "sudoku",
            "tag": "sdk-3",
            "listen": "127.0.0.1:0",
            "key": PSK,
            "aead_method": "chacha20-poly1305",
            "table_type": "prefer_entropy",
            "custom_table": "xpxvvpvv",
            "enable_pure_downlink": true,
            "httpmask": {"mode": "stream", "path_root": "cdn1"},
            "security": {
                "type": "tls",
                "certificate": cert.dir.path().join("cert.pem"),
                "private_key": cert.dir.path().join("key.pem"),
            }
        })))
        .await;
        let cert_pem = std::fs::read_to_string(cert.dir.path().join("cert.pem"))?;
        let cert_yaml = cert_pem
            .lines()
            .map(|l| format!("      {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        let yaml = format!(
            r#"
mixed-port: __MIXED_PORT__
allow-lan: false
mode: rule
log-level: debug
tls:
  custom-certifactes:
    - |
{cert_yaml}
proxies:
  - name: s3
    type: sudoku
    server: 127.0.0.1
    port: {port}
    key: "{PSK}"
    aead-method: chacha20-poly1305
    table-type: prefer_entropy
    custom-table: "xpxvvpvv"
    enable-pure-downlink: true
    httpmask:
      disable: false
      mode: stream
      path-root: cdn1
      tls: true
      host: localhost
rules:
  - MATCH,s3
"#,
            port = srv.address.port()
        );
        let (guard, socks_addr) = spawn_mihomo(&yaml, &tmp, "case3").await?.unwrap();

        let (mut s, _) = socks(1, address(tcp_echo.address), socks_addr).await;
        if let Err(e) = exchange(&mut s, b"case3-custom-stream-tls").await {
            bail!("case3 tcp failed: {e}\nmihomo log:\n{}", guard.log());
        }
        drop(s);

        let (_ctrl, udp, relay) = socks5_udp_associate(socks_addr).await?;
        let r = socks5_udp_exchange(&udp, relay, udp_echo_1.address, b"c3-udp").await?;
        assert_eq!(r, b"c3-udp", "{}", guard.log());
        drop(_ctrl);
        drop(udp);
        drop(guard);
        srv.shutdown().await;
    }

    // Case 4: httpmask poll + path-root cdn2
    {
        let srv = Running::start(sudoku_server_config(json!({
            "type": "sudoku",
            "tag": "sdk-4",
            "listen": "127.0.0.1:0",
            "key": PSK,
            "httpmask": {"mode": "poll", "path_root": "cdn2"}
        })))
        .await;
        let yaml = format!(
            r#"
mixed-port: __MIXED_PORT__
allow-lan: false
mode: rule
log-level: debug
proxies:
  - name: s4
    type: sudoku
    server: 127.0.0.1
    port: {port}
    key: "{PSK}"
    httpmask:
      disable: false
      mode: poll
      path-root: cdn2
rules:
  - MATCH,s4
"#,
            port = srv.address.port()
        );
        let (guard, socks_addr) = spawn_mihomo(&yaml, &tmp, "case4").await?.unwrap();
        let (mut s, _) = socks(1, address(tcp_echo.address), socks_addr).await;
        if let Err(e) = exchange(&mut s, b"case4-poll-cdn2").await {
            bail!("case4 tcp failed: {e}\nmihomo log:\n{}", guard.log());
        }
        drop(s);
        drop(guard);
        srv.shutdown().await;
    }

    // Case 5a: mihomo v1.19.35 httpmask ws + path-root cdn3 (HMAC auth + X-Sudoku-Early + TCP + UDP)
    // 注：上游 mihomo v1.19.35 的 obfs/httpmask/tunnel_ws.go:161 直接构造裸 &tls.Config{}，
    // 未调用 ca.GetTLSConfig()，因此不读取 tls.custom-certifactes；WSS (tls: true) 由 Case 5b（Dubhe↔Dubhe）单独验证。
    {
        let srv = Running::start(sudoku_server_config(json!({
            "type": "sudoku",
            "tag": "sdk-5",
            "listen": "127.0.0.1:0",
            "key": PSK,
            "httpmask": {"mode": "ws", "path_root": "cdn3"}
        })))
        .await;
        let yaml = format!(
            r#"
mixed-port: __MIXED_PORT__
allow-lan: false
mode: rule
log-level: debug
proxies:
  - name: s5
    type: sudoku
    server: 127.0.0.1
    port: {port}
    key: "{PSK}"
    httpmask:
      disable: false
      mode: ws
      path-root: cdn3
      tls: false
rules:
  - MATCH,s5
"#,
            port = srv.address.port()
        );
        let (guard, socks_addr) = spawn_mihomo(&yaml, &tmp, "case5a").await?.unwrap();
        let (mut s, _) = socks(1, address(tcp_echo.address), socks_addr).await;
        if let Err(e) = exchange(&mut s, b"case5a-ws-cdn3").await {
            bail!("case5a tcp failed: {e}\nmihomo log:\n{}", guard.log());
        }
        drop(s);

        let (_ctrl, udp, relay) = socks5_udp_associate(socks_addr).await?;
        let r = socks5_udp_exchange(&udp, relay, udp_echo_2.address, b"c5a-udp").await?;
        assert_eq!(r, b"c5a-udp", "{}", guard.log());
        drop(_ctrl);
        drop(udp);
        drop(guard);
        srv.shutdown().await;
    }

    // Case 5b: Dubhe Client ↔ Dubhe Server WSS (httpmask ws + path-root cdn3 + TLS + HMAC + X-Sudoku-Early + TCP + UDP)
    {
        let srv = Running::start(sudoku_server_config(json!({
            "type": "sudoku",
            "tag": "sdk-5b",
            "listen": "127.0.0.1:0",
            "key": PSK,
            "httpmask": {"mode": "ws", "path_root": "cdn3"},
            "security": {
                "type": "tls",
                "certificate": cert.dir.path().join("cert.pem"),
                "private_key": cert.dir.path().join("key.pem"),
            }
        })))
        .await;
        let cli = Running::start(sudoku_client_config(json!({
            "type": "sudoku",
            "tag": "sdk-out",
            "endpoint": srv.address.to_string(),
            "key": PSK,
            "httpmask": {
                "disable": false,
                "mode": "ws",
                "path_root": "cdn3",
                "tls": true,
                "host": "localhost"
            },
            "security": {
                "type": "tls",
                "ca_file": cert.dir.path().join("cert.pem"),
                "server_name": "localhost"
            }
        })))
        .await;
        let (mut s, _) = socks(1, address(tcp_echo.address), cli.address).await;
        exchange(&mut s, b"case5b-dubhe-wss-cdn3").await?;
        drop(s);

        let (_ctrl, udp, relay) = socks5_udp_associate(cli.address).await?;
        let r = socks5_udp_exchange(&udp, relay, udp_echo_2.address, b"c5b-udp").await?;
        assert_eq!(r, b"c5b-udp");
        drop(_ctrl);
        drop(udp);
        cli.shutdown().await;
        srv.shutdown().await;
    }

    Ok(())
}
