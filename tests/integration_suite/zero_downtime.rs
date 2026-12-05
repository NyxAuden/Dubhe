//! Phase 5 端到端集成测试：
//! - 多用户热重载（SOCKS5 / VLESS）+ 删人/轮换凭据即时踢人 + 其余在线用户零中断；
//! - 入站 PROXY protocol v1/v2 真实源 IP 透传、非白名单/畸形头失败关闭、per-IP 握手限流按真实 IP 计数；
//! - `PersistentAdmin` 跨 Rebind 不中断 + `with_ready_signal` 事件驱动就绪通知。

use std::{net::SocketAddr, time::Duration};

use crate::common;
use common::Echo;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const API_TOKEN: &str = "phase5-test-token-0123456789";

fn parse(value: &serde_json::Value) -> dubhe::Config {
    dubhe::Config::from_json(&value.to_string()).unwrap()
}

async fn api_get(address: SocketAddr, path: &str, token: &str) -> (String, String) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(response).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_owned(), body.to_owned())
}

async fn socks5_user_connect(
    proxy: SocketAddr,
    target: SocketAddr,
    user: &str,
    password: &str,
) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    socks5_user_handshake(&mut stream, target, user, password).await?;
    Ok(stream)
}

async fn socks5_user_handshake(
    stream: &mut TcpStream,
    target: SocketAddr,
    user: &str,
    password: &str,
) -> std::io::Result<()> {
    // 认证方法协商：用户名/密码 (0x02)
    stream.write_all(&[5, 1, 2]).await?;
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await?;
    if choice != [5, 2] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("unexpected method choice: {choice:?}"),
        ));
    }
    // RFC 1929 用户名/密码子协商
    let mut auth = Vec::with_capacity(3 + user.len() + password.len());
    auth.push(1);
    auth.push(user.len() as u8);
    auth.extend_from_slice(user.as_bytes());
    auth.push(password.len() as u8);
    auth.extend_from_slice(password.as_bytes());
    stream.write_all(&auth).await?;
    let mut status = [0u8; 2];
    stream.read_exact(&mut status).await?;
    if status != [1, 0] {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("socks5 auth rejected: {status:?}"),
        ));
    }
    // CONNECT 请求
    let mut req = vec![5, 1, 0];
    req.extend_from_slice(&common::address(target));
    stream.write_all(&req).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0 {
        return Err(std::io::Error::other(format!(
            "socks5 connect failed: {}",
            head[1]
        )));
    }
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            usize::from(len[0]) + 2
        }
        other => return Err(std::io::Error::other(format!("bad atyp {other}"))),
    };
    let mut skip = vec![0u8; rest];
    stream.read_exact(&mut skip).await?;
    Ok(())
}

async fn assert_echo(stream: &mut TcpStream, msg: &[u8]) {
    stream.write_all(msg).await.unwrap();
    let mut buf = vec![0u8; msg.len()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, msg);
}

async fn assert_disconnected_promptly(stream: &mut TcpStream) {
    let mut buf = [0u8; 16];
    let result = timeout(Duration::from_secs(1), stream.read(&mut buf))
        .await
        .expect("被移除或轮换凭据的用户会话应在 1 秒内断开");
    match result {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("期望连接立即断开，却收到 {n} 字节"),
    }
}

#[tokio::test]
async fn socks5_multi_user_hot_reload_disconnects_removed_and_rotated_keeps_others() {
    let echo = Echo::tcp("127.0.0.1", false).await;
    let initial = json!({
        "version": 2,
        "api": {"listen": "127.0.0.1:0", "token": API_TOKEN},
        "inbounds": [{
            "type": "socks5",
            "tag": "socks-in",
            "listen": "127.0.0.1:0",
            "users": [
                {"name": "alice", "password": "pw-alice"},
                {"name": "bob", "password": "pw-bob"},
                {"name": "carol", "password": "pw-carol-1"}
            ]
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"default": "direct"}
    });
    let server = dubhe::Server::bind(parse(&initial)).await.unwrap();
    let proxy = server.local_addr("socks-in").unwrap();
    let api = server.api_addr().unwrap();
    let hot = server.hot_reload_handle();
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));

    let mut alice = socks5_user_connect(proxy, echo.address, "alice", "pw-alice")
        .await
        .unwrap();
    let mut bob = socks5_user_connect(proxy, echo.address, "bob", "pw-bob")
        .await
        .unwrap();
    let mut carol = socks5_user_connect(proxy, echo.address, "carol", "pw-carol-1")
        .await
        .unwrap();

    assert_echo(&mut alice, b"alice-1").await;
    assert_echo(&mut bob, b"bob-1").await;
    assert_echo(&mut carol, b"carol-1").await;

    // 校验 `/connections` 同时记录了 `user` 与 `peer`。
    let (head, body) = api_get(api, "/connections", API_TOKEN).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let conns: serde_json::Value = serde_json::from_str(&body).unwrap();
    let items = conns["connections"].as_array().unwrap();
    assert_eq!(items.len(), 3, "{conns}");
    for expected in ["alice", "bob", "carol"] {
        assert!(
            items
                .iter()
                .any(|c| c["user"] == expected && c["peer"].is_string()),
            "缺少用户 {expected} 的连接元数据: {conns}"
        );
    }

    // 热重载：删除 alice、轮换 carol 密码、保留 bob、新增 dave。
    let updated = json!({
        "version": 2,
        "api": {"listen": "127.0.0.1:0", "token": API_TOKEN},
        "inbounds": [{
            "type": "socks5",
            "tag": "socks-in",
            "listen": "127.0.0.1:0",
            "users": [
                {"name": "bob", "password": "pw-bob"},
                {"name": "carol", "password": "pw-carol-2"},
                {"name": "dave", "password": "pw-dave"}
            ]
        }],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"default": "direct"}
    });
    assert!(
        hot.reload(&parse(&updated)).unwrap(),
        "仅变更用户表必须走零停机热重载"
    );

    // alice 与旧密码 carol 的存量活跃连接立即被踢断。
    assert_disconnected_promptly(&mut alice).await;
    assert_disconnected_promptly(&mut carol).await;

    // bob 的存量连接零中断继续收发数据。
    assert_echo(&mut bob, b"bob-still-alive").await;

    // 旧凭据全部拒绝，新凭据立即生效。
    assert!(
        socks5_user_connect(proxy, echo.address, "alice", "pw-alice")
            .await
            .is_err()
    );
    assert!(
        socks5_user_connect(proxy, echo.address, "carol", "pw-carol-1")
            .await
            .is_err()
    );
    let mut carol_new = socks5_user_connect(proxy, echo.address, "carol", "pw-carol-2")
        .await
        .unwrap();
    assert_echo(&mut carol_new, b"carol-2").await;

    let mut dave = socks5_user_connect(proxy, echo.address, "dave", "pw-dave")
        .await
        .unwrap();
    assert_echo(&mut dave, b"dave-1").await;

    drop((alice, bob, carol, carol_new, dave));
    stop.cancel();
    let _ = timeout(Duration::from_secs(3), task).await;
}

#[cfg(feature = "vless")]
#[tokio::test]
async fn vless_multi_user_hot_reload_disconnects_removed_keeps_others() {
    let echo = Echo::tcp("127.0.0.1", false).await;
    let uuid_alice = "11111111-1111-4111-8111-111111111111";
    let uuid_bob = "22222222-2222-4222-8222-222222222222";
    let uuid_charlie = "33333333-3333-4333-8333-333333333333";

    let build_cfg = |users: serde_json::Value| {
        json!({
            "version": 2,
            "inbounds": [{
                "type": "vless",
                "tag": "vless-in",
                "listen": "127.0.0.1:0",
                "users": users
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"}
        })
    };

    let initial = build_cfg(json!([
        {"name": "alice", "uuid": uuid_alice},
        {"name": "bob", "uuid": uuid_bob}
    ]));
    let server = dubhe::Server::bind(parse(&initial)).await.unwrap();
    let proxy = server.local_addr("vless-in").unwrap();
    let hot = server.hot_reload_handle();
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));

    let connect_vless = |uuid_str: &str| {
        let uuid = dubhe::config::parse_uuid(uuid_str).unwrap();
        let target = echo.address;
        async move {
            let mut stream = TcpStream::connect(proxy).await?;
            let mut head = vec![0u8]; // version 0
            head.extend_from_slice(&uuid);
            head.push(0); // addons len
            head.push(1); // TCP command
            head.extend_from_slice(&target.port().to_be_bytes());
            match target.ip() {
                std::net::IpAddr::V4(ip) => {
                    head.push(1);
                    head.extend_from_slice(&ip.octets());
                }
                std::net::IpAddr::V6(ip) => {
                    head.push(3);
                    head.extend_from_slice(&ip.octets());
                }
            }
            stream.write_all(&head).await?;
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await?;
            if reply != [0, 0] {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "bad vless reply",
                ));
            }
            Ok::<_, std::io::Error>(stream)
        }
    };

    let mut alice = connect_vless(uuid_alice).await.unwrap();
    let mut bob = connect_vless(uuid_bob).await.unwrap();
    assert_echo(&mut alice, b"vless-alice").await;
    assert_echo(&mut bob, b"vless-bob").await;

    let updated = build_cfg(json!([
        {"name": "bob", "uuid": uuid_bob},
        {"name": "charlie", "uuid": uuid_charlie}
    ]));
    assert!(hot.reload(&parse(&updated)).unwrap());

    // alice 立即断开；bob 存量连接继续收发；charlie 立即可连；alice 无法重连。
    assert_disconnected_promptly(&mut alice).await;
    assert_echo(&mut bob, b"vless-bob-after").await;
    assert!(connect_vless(uuid_alice).await.is_err());
    let mut charlie = connect_vless(uuid_charlie).await.unwrap();
    assert_echo(&mut charlie, b"vless-charlie").await;

    drop((alice, bob, charlie));
    stop.cancel();
    let _ = timeout(Duration::from_secs(3), task).await;
}

fn encode_proxy_v2_ipv4(src: [u8; 4], src_port: u16, dst: [u8; 4], dst_port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    out.push(0x21); // v2 PROXY
    out.push(0x11); // AF_INET + STREAM
    out.extend_from_slice(&12u16.to_be_bytes());
    out.extend_from_slice(&src);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out
}

#[tokio::test]
async fn proxy_protocol_v1_v2_propagates_real_peer_and_enforces_whitelist_and_per_ip_limit() {
    let echo = Echo::tcp("127.0.0.1", false).await;
    let cfg = json!({
        "version": 2,
        "api": {"listen": "127.0.0.1:0", "token": API_TOKEN},
        "limits": {
            "max_handshakes": 8,
            "per_ip_handshakes": 1,
            "handshake_timeout_ms": 2000
        },
        "inbounds": [
            {
                "type": "socks5",
                "tag": "pp-trusted",
                "listen": "127.0.0.1:0",
                "proxy_protocol": {"trusted_proxies": ["127.0.0.1/32"]},
                "users": [{"name": "alice", "password": "pw"}]
            },
            {
                "type": "socks5",
                "tag": "pp-untrusted",
                "listen": "127.0.0.1:0",
                "proxy_protocol": {"trusted_proxies": ["10.0.0.0/8"]},
                "users": [{"name": "alice", "password": "pw"}]
            }
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"default": "direct"}
    });
    let server = dubhe::Server::bind(parse(&cfg)).await.unwrap();
    let trusted = server.local_addr("pp-trusted").unwrap();
    let untrusted = server.local_addr("pp-untrusted").unwrap();
    let api = server.api_addr().unwrap();
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));

    // 1. PROXY v1 正常透传真实客户端地址。
    let mut s1 = TcpStream::connect(trusted).await.unwrap();
    s1.write_all(b"PROXY TCP4 203.0.113.10 198.51.100.1 40001 1080\r\n")
        .await
        .unwrap();
    socks5_user_handshake(&mut s1, echo.address, "alice", "pw")
        .await
        .unwrap();
    assert_echo(&mut s1, b"pp-v1").await;

    // 2. PROXY v2 正常透传真实客户端地址。
    let mut s2 = TcpStream::connect(trusted).await.unwrap();
    s2.write_all(&encode_proxy_v2_ipv4(
        [198, 51, 100, 77],
        51234,
        [127, 0, 0, 1],
        1080,
    ))
    .await
    .unwrap();
    socks5_user_handshake(&mut s2, echo.address, "alice", "pw")
        .await
        .unwrap();
    assert_echo(&mut s2, b"pp-v2").await;

    // 校验 `/connections` 显示的是 PROXY 头里的真实源地址，而非 127.0.0.1。
    let (head, body) = api_get(api, "/connections", API_TOKEN).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let conns: serde_json::Value = serde_json::from_str(&body).unwrap();
    let items = conns["connections"].as_array().unwrap();
    assert!(
        items
            .iter()
            .any(|c| c["peer"] == "203.0.113.10:40001" && c["user"] == "alice"),
        "缺少 PROXY v1 真实源地址: {conns}"
    );
    assert!(
        items
            .iter()
            .any(|c| c["peer"] == "198.51.100.77:51234" && c["user"] == "alice"),
        "缺少 PROXY v2 真实源地址: {conns}"
    );

    // 3. 畸形 PROXY 头（直接发送 SOCKS5 字节）必须失败关闭。
    let mut bad = TcpStream::connect(trusted).await.unwrap();
    bad.write_all(&[5, 1, 2]).await.unwrap();
    assert_disconnected_promptly(&mut bad).await;

    // 4. 非白名单来源（127.0.0.1 不在 10.0.0.0/8）必须直接拒绝关闭。
    let mut rejected = TcpStream::connect(untrusted).await.unwrap();
    let _ = rejected
        .write_all(b"PROXY TCP4 203.0.113.99 10.0.0.1 5555 1080\r\n")
        .await;
    assert_disconnected_promptly(&mut rejected).await;

    // 5. `per_ip_handshakes = 1` 按真实客户端 IP 限流而非按 LB 的 127.0.0.1 限流：
    //    先占住 203.0.113.20 的 1 个未完成握手槽，再从同 LB 发起 203.0.113.21 应成功，
    //    但同 IP 203.0.113.20 的第 2 个并发握手必须被拒绝。
    let mut hold = TcpStream::connect(trusted).await.unwrap();
    hold.write_all(b"PROXY TCP4 203.0.113.20 198.51.100.1 41000 1080\r\n")
        .await
        .unwrap();
    // 给服务端一点时间解析 PROXY 头并登记 per-IP 握手名额。
    tokio::time::sleep(Duration::from_millis(40)).await;

    let mut other_ip = TcpStream::connect(trusted).await.unwrap();
    other_ip
        .write_all(b"PROXY TCP4 203.0.113.21 198.51.100.1 41001 1080\r\n")
        .await
        .unwrap();
    socks5_user_handshake(&mut other_ip, echo.address, "alice", "pw")
        .await
        .unwrap();
    assert_echo(&mut other_ip, b"other-ip-ok").await;

    let mut same_ip = TcpStream::connect(trusted).await.unwrap();
    same_ip
        .write_all(b"PROXY TCP4 203.0.113.20 198.51.100.1 41002 1080\r\n")
        .await
        .unwrap();
    let _ = same_ip.write_all(&[5, 1, 2]).await;
    assert_disconnected_promptly(&mut same_ip).await;

    drop((s1, s2, bad, rejected, hold, other_ip, same_ip));
    stop.cancel();
    let _ = timeout(Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn persistent_admin_and_ready_signal_survive_rebind_gap() {
    let cfg_a = parse(&json!({
        "version": 2,
        "api": {"listen": "127.0.0.1:0", "token": API_TOKEN},
        "inbounds": [{"type": "socks5", "tag": "s", "listen": "127.0.0.1:0"}],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"default": "direct"}
    }));
    let server_a = dubhe::Server::bind_without_api(cfg_a.clone(), false)
        .await
        .unwrap();
    let admin =
        dubhe::PersistentAdmin::start(cfg_a.api.as_ref().unwrap(), &server_a, None).unwrap();
    let api_addr = admin.local_addr();
    let (ready_tx_a, ready_rx_a) = tokio::sync::oneshot::channel();
    let stop_a = tokio_util::sync::CancellationToken::new();
    let task_a = tokio::spawn(server_a.with_ready_signal(ready_tx_a).run(stop_a.clone()));
    timeout(Duration::from_secs(2), ready_rx_a)
        .await
        .unwrap()
        .unwrap();

    let (head, body) = api_get(api_addr, "/healthz", API_TOKEN).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, r#"{"status":"ok"}"#);

    // 模拟 Rebind 停旧窗口：旧 Server 完全退出，此时管理 API 仍不断开且返回 200。
    stop_a.cancel();
    timeout(Duration::from_secs(3), task_a)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (head, _) = api_get(api_addr, "/healthz", API_TOKEN).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    // 启动新 Server B，通过 oneshot 就绪后原子切换 AdminBinding 与新 token。
    let new_token = "phase5-rotated-token-9876543210";
    let server_b = dubhe::Server::bind_without_api(cfg_a, false).await.unwrap();
    let binding_b = dubhe::PersistentAdmin::binding(&server_b);
    let (ready_tx_b, ready_rx_b) = tokio::sync::oneshot::channel();
    let stop_b = tokio_util::sync::CancellationToken::new();
    let task_b = tokio::spawn(server_b.with_ready_signal(ready_tx_b).run(stop_b.clone()));
    timeout(Duration::from_secs(2), ready_rx_b)
        .await
        .unwrap()
        .unwrap();
    admin.attach(binding_b, Some(new_token.to_owned()));

    let (head_old, _) = api_get(api_addr, "/stats", API_TOKEN).await;
    assert!(head_old.starts_with("HTTP/1.1 401"), "{head_old}");
    let (head_new, body_new) = api_get(api_addr, "/stats", new_token).await;
    assert!(head_new.starts_with("HTTP/1.1 200"), "{head_new}");
    let stats: serde_json::Value = serde_json::from_str(&body_new).unwrap();
    assert_eq!(stats["connections"], 0);

    stop_b.cancel();
    timeout(Duration::from_secs(3), task_b)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    admin.shutdown().await;
}
