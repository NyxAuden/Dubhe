//! 零停机配置热重载回环测试。

use crate::common;
use common::Echo;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

fn config(default: &str) -> serde_json::Value {
    json!({
        "version": 2,
        "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "reject", "tag": "reject"}
        ],
        "route": {"default": default}
    })
}

fn parse(value: &serde_json::Value) -> dubhe::Config {
    dubhe::Config::from_json(&value.to_string()).unwrap()
}

async fn connect_status(address: std::net::SocketAddr, echo: std::net::SocketAddr) -> u8 {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut choice = [0u8; 2];
    stream.read_exact(&mut choice).await.unwrap();
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&common::address(echo));
    stream.write_all(&request).await.unwrap();
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await.unwrap();
    head[1]
}

#[tokio::test]
async fn hot_reload_swaps_routing_without_dropping_existing_connections() {
    let echo = Echo::tcp("127.0.0.1", false).await;
    let start = config("direct");
    let server = dubhe::Server::bind(parse(&start)).await.unwrap();
    let address = server.local_addr("socks").unwrap();
    let hot = server.hot_reload_handle();
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));

    let (mut existing, _) = common::socks(1, common::address(echo.address), address).await;
    existing.write_all(b"before").await.unwrap();
    let mut echoed = [0u8; 6];
    existing.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"before");

    let mut reject = config("reject");
    reject["route"]["default"] = json!("reject");
    assert!(
        hot.reload(&parse(&reject)).unwrap(),
        "仅路由变化的配置应可热重载"
    );

    // 新连接使用新路由；已建立连接继续使用握手时的快照。
    assert_eq!(connect_status(address, echo.address).await, 2);
    existing.write_all(b"after!").await.unwrap();
    let mut echoed = [0u8; 6];
    existing.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"after!");

    drop(existing);
    stop.cancel();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), task).await;
}

/// 新配置无法构建路由时（这里是地理数据文件读不到，加载预算超限走同一
/// 错误路径），重载返回错误，旧路由继续生效。
#[tokio::test]
async fn failed_reload_keeps_old_routing() {
    let echo = Echo::tcp("127.0.0.1", false).await;
    let dir = tempfile::tempdir().unwrap();
    let rule_set = dir.path().join("rules.json");
    std::fs::write(
        &rule_set,
        json!({"version": 3, "rules": [{"domain": ["blocked.test"]}]}).to_string(),
    )
    .unwrap();

    let mut start = config("direct");
    start["geo"] = json!({"rule_sets": [{"tag": "geo", "path": rule_set}]});
    start["route"]["rules"] = json!([
        {"domains": ["rule_set:geo"], "outbound": "reject"}
    ]);
    let server = dubhe::Server::bind(parse(&start)).await.unwrap();
    let address = server.local_addr("socks").unwrap();
    let hot = server.hot_reload_handle();
    let stop = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));

    assert_eq!(connect_status(address, echo.address).await, 0);

    let broken = dir.path().join("missing.json");
    let mut next = start.clone();
    next["geo"] = json!({"rule_sets": [{"tag": "geo", "path": broken}]});
    assert!(
        hot.reload(&parse(&next)).is_err(),
        "数据文件读不到时重载应失败"
    );

    // 旧路由仍然生效。
    assert_eq!(connect_status(address, echo.address).await, 0);

    stop.cancel();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), task).await;
}

#[tokio::test]
async fn hot_reload_rejects_listener_affecting_changes() {
    let server = dubhe::Server::bind(parse(&config("direct"))).await.unwrap();
    let hot = server.hot_reload_handle();
    let mut changed = config("direct");
    changed["limits"] = json!({"max_connections": 16});
    assert!(!hot.reload(&parse(&changed)).unwrap());
}

#[tokio::test]
async fn hot_reload_still_blocks_dokodemo_udp_fixed_route() {
    let start = json!({
        "version": 2,
        "inbounds": [{
            "type": "dokodemo-door",
            "tag": "doko-udp",
            "listen": "127.0.0.1:0",
            "address": "127.0.0.1",
            "port": 9,
            "network": "udp"
        }],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "reject", "tag": "reject"}
        ],
        "route": {"default": "direct"}
    });
    let server = dubhe::Server::bind(parse(&start)).await.unwrap();
    let hot = server.hot_reload_handle();
    let mut next = start.clone();
    next["route"]["default"] = json!("reject");
    assert!(
        !hot.reload(&parse(&next)).unwrap(),
        "固定路由的 Dokodemo UDP 应继续 fail-closed 要求完整重启"
    );
}

#[cfg(feature = "hysteria2")]
#[tokio::test]
async fn hot_reload_works_for_hysteria2_quic_without_dropping_existing_stream() {
    let echo = Echo::tcp("127.0.0.1", false).await;
    let cert = common::Certificate::new();
    let hy2_server_config = |default: &str| {
        json!({
            "version": 2,
            "inbounds": [{
                "type": "hysteria2",
                "tag": "hy2",
                "listen": "127.0.0.1:0",
                "users": [{"name": "u", "password": common::PASSWORD}],
                "security": {
                    "type": "tls",
                    "certificate": cert.dir.path().join("cert.pem"),
                    "private_key": cert.dir.path().join("key.pem")
                }
            }],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "reject", "tag": "reject"}
            ],
            "route": {"default": default}
        })
    };

    let exit_server = dubhe::Server::bind(parse(&hy2_server_config("direct")))
        .await
        .unwrap();
    let exit_addr = exit_server.local_addr("hy2").unwrap();
    let exit_hot = exit_server.hot_reload_handle();
    let exit_stop = tokio_util::sync::CancellationToken::new();
    let exit_task = tokio::spawn(exit_server.run(exit_stop.clone()));

    let client_cfg = json!({
        "version": 2,
        "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
        "outbounds": [{
            "type": "hysteria2",
            "tag": "up",
            "endpoint": exit_addr.to_string(),
            "password": common::PASSWORD,
            "security": {
                "type": "tls",
                "server_name": "localhost",
                "ca_file": cert.dir.path().join("cert.pem")
            },
            "up_mbps": 100,
            "down_mbps": 100
        }],
        "route": {"default": "up"}
    });
    let client_server = dubhe::Server::bind(parse(&client_cfg)).await.unwrap();
    let socks_addr = client_server.local_addr("socks").unwrap();
    let client_stop = tokio_util::sync::CancellationToken::new();
    let client_task = tokio::spawn(client_server.run(client_stop.clone()));

    let (mut existing, _) = common::socks(1, common::address(echo.address), socks_addr).await;
    existing.write_all(b"before").await.unwrap();
    let mut echoed = [0u8; 6];
    existing.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"before");

    // 对 Hysteria2 QUIC/UDP 服务端执行零停机路由热重载。
    assert!(
        exit_hot
            .reload(&parse(&hy2_server_config("reject")))
            .unwrap(),
        "Hysteria2 QUIC 入站应支持路由零停机热重载"
    );

    // 同一 QUIC 隧道上已建立的流不受中断。
    existing.write_all(b"after!").await.unwrap();
    let mut echoed = [0u8; 6];
    existing.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"after!");

    // 同一已打开 QUIC 隧道上新建的流立即命中热重载后的 reject 路由。
    assert_ne!(
        connect_status(socks_addr, echo.address).await,
        0,
        "热重载后新流应立即被 reject 路由拒绝"
    );

    drop(existing);
    client_stop.cancel();
    exit_stop.cancel();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), client_task).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), exit_task).await;
}
