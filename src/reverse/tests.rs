use std::{
    io,
    sync::{Arc, Weak},
    time::Duration,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{MAX_CARRIERS, Registry};
use crate::{
    config::Config,
    forward::Context,
    session::{Host, Target},
};

fn portal_context() -> Arc<Context> {
    let config = Config::from_json(
        r#"{
            "version": 2,
            "inbounds": [{"type":"socks5","tag":"in","listen":"127.0.0.1:0"}],
            "outbounds": [
                {"type":"reverse","tag":"portal","domain":"v1.rvs.cool"},
                {"type":"direct","tag":"direct"}
            ],
            "route": {"default": "portal"}
        }"#,
    )
    .unwrap();
    Arc::new(Context::new(&config).unwrap())
}

fn bridge_context() -> Arc<Context> {
    let config = Config::from_json(
        r#"{
            "version": 2,
            "inbounds": [{"type":"socks5","tag":"in","listen":"127.0.0.1:0"}],
            "outbounds": [{"type":"direct","tag":"direct"}],
            "route": {"default": "direct"}
        }"#,
    )
    .unwrap();
    Arc::new(Context::new(&config).unwrap())
}

/// 载体对端读到首字节后不再读取：写侧背压时停机不能等它。
///
/// 只让 writer 的「取帧」响应取消还不够——`write_all` 也会一直等窗口。
#[tokio::test]
async fn shutdown_does_not_wait_for_a_stalled_carrier_write() {
    let ctx = portal_context();
    let (carrier, mut peer) = tokio::io::duplex(1);
    ctx.reverse().attach("portal", carrier, &ctx).unwrap();

    let client = ctx
        .reverse()
        .portals
        .get("portal")
        .unwrap()
        .clients
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter_map(Weak::upgrade)
        .next()
        .expect("载体应已注册");
    // 一帧 64 字节，管道只有 1 字节；对端读掉 1 字节后不再读。
    client.writer.send(vec![0xAB; 64]).await.unwrap();
    let mut first = [0u8; 1];
    peer.read_exact(&mut first).await.unwrap();
    assert_eq!(first, [0xAB]);
    tokio::time::sleep(Duration::from_millis(20)).await;

    ctx.shutdown.cancel();
    ctx.children.close();
    tokio::time::timeout(Duration::from_secs(2), ctx.children.wait())
        .await
        .expect("停机不应等对端读完");
}

/// 优雅关闭已经开始、正在 flush 时再强停：必须能打断。
///
/// 只在进入 `shutdown()` 前检查一次 `is_cancelled()` 会让已开始的刷新
/// 一直等到 `queue_timeout_ms`（默认 10 秒）。
#[tokio::test]
async fn shutdown_interrupts_an_in_progress_graceful_flush() {
    let ctx = portal_context();
    let (carrier, mut peer) = tokio::io::duplex(1);
    // BufWriter 让帧先进入缓冲，writer 才能在 flush 阶段阻塞。
    let buffered = tokio::io::BufWriter::with_capacity(4096, carrier);
    ctx.reverse().attach("portal", buffered, &ctx).unwrap();

    let client = ctx
        .reverse()
        .portals
        .get("portal")
        .unwrap()
        .clients
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter_map(Weak::upgrade)
        .next()
        .expect("载体应已注册");
    client.writer.send(vec![0xCD; 256]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 对端半关闭发送方向：reader 读到 EOF → close() → writer 进入
    // 优雅 shutdown；此时 flush 会阻塞在不再读取的对端上。
    peer.shutdown().await.unwrap();
    let mut first = [0u8; 1];
    peer.read_exact(&mut first).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    ctx.shutdown.cancel();
    ctx.children.close();
    tokio::time::timeout(Duration::from_secs(2), ctx.children.wait())
        .await
        .expect("强停应打断已开始的优雅 flush");
}

#[tokio::test]
async fn portal_session_relays_through_mux_server() {
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_address = echo.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await.unwrap();
        let (mut read, mut write) = stream.split();
        let _ = tokio::io::copy(&mut read, &mut write).await;
    });

    let ctx = portal_context();
    let registry = Registry::new(
        &Config::from_json(
            r#"{
            "version": 2,
            "inbounds": [{"type":"socks5","tag":"in","listen":"127.0.0.1:0"}],
            "outbounds": [
                {"type":"reverse","tag":"portal","domain":"v1.rvs.cool"},
                {"type":"direct","tag":"direct"}
            ],
            "route": {"default": "portal"}
        }"#,
        )
        .unwrap(),
    )
    .unwrap();
    let (client_side, server_side) = tokio::io::duplex(64 * 1024);
    let bridge = bridge_context();
    let bridge_task = tokio::spawn(crate::mux::serve(
        server_side,
        bridge,
        "bridge".into(),
        true,
        None,
    ));
    registry.attach("portal", client_side, &ctx).unwrap();

    let target = Target {
        host: Host::Ip("127.0.0.1".parse().unwrap()),
        port: echo_address.port(),
    };
    let mut upstream = registry.open("portal", &target).await.unwrap();
    upstream.write_all(b"reverse-mux").await.unwrap();
    let mut echoed = [0u8; 11];
    tokio::time::timeout(
        Duration::from_secs(3),
        tokio::io::AsyncReadExt::read_exact(&mut upstream, &mut echoed),
    )
    .await
    .expect("反向 Mux 回显超时")
    .unwrap();
    assert_eq!(&echoed, b"reverse-mux");

    drop(upstream);
    bridge_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn open_without_carrier_fails_closed() {
    let registry = Registry::new(
        &Config::from_json(
            r#"{
            "version": 2,
            "inbounds": [{"type":"socks5","tag":"in","listen":"127.0.0.1:0"}],
            "outbounds": [
                {"type":"reverse","tag":"portal","domain":"v1.rvs.cool"},
                {"type":"direct","tag":"direct"}
            ],
            "route": {"default": "portal"}
        }"#,
        )
        .unwrap(),
    )
    .unwrap();
    let target = Target {
        host: Host::Ip("127.0.0.1".parse().unwrap()),
        port: 9,
    };
    let error = registry.open("portal", &target).await.expect_err("应失败");
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
}

/// 载体数量到达上限时必须拒绝新载体，而不是让它挤进来。
#[tokio::test]
async fn carrier_limit_is_enforced() {
    let ctx = portal_context();
    // 先填满上限。
    let mut carriers = Vec::new();
    for _ in 0..MAX_CARRIERS {
        let (carrier, peer) = tokio::io::duplex(64);
        ctx.reverse().attach("portal", carrier, &ctx).unwrap();
        carriers.push(peer);
    }
    let (extra, _peer) = tokio::io::duplex(64);
    let error = ctx
        .reverse()
        .attach("portal", extra, &ctx)
        .expect_err("满额后必须拒绝");
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);

    // 释放一个名额后应重新接受。
    drop(carriers.pop());
    // 让被丢弃的载体任务观察到关闭，再触发惰性清理。
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (again, _peer2) = tokio::io::duplex(64);
    ctx.reverse()
        .attach("portal", again, &ctx)
        .expect("释放名额后应可再次接入");
}

/// 载体对端主动取消后，其名额必须可被回收。
///
/// 覆盖「拒绝、取消、排空」里的取消路径：对端断开后载体进入关闭状态，
/// 不应继续占位。
#[tokio::test]
async fn cancelled_carrier_frees_its_slot_for_a_new_one() {
    let ctx = portal_context();
    let (carrier, peer) = tokio::io::duplex(64);
    ctx.reverse().attach("portal", carrier, &ctx).unwrap();
    let clients = || {
        ctx.reverse()
            .portals
            .get("portal")
            .unwrap()
            .clients
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .filter_map(Weak::upgrade)
            .collect::<Vec<_>>()
    };
    assert_eq!(clients().len(), 1);

    drop(peer);
    tokio::time::sleep(Duration::from_millis(50)).await;
    // 断开后载体应被标记关闭，从而不计入名额。
    assert!(
        clients().iter().all(|client| client.is_closed()),
        "对端断开后载体应进入关闭状态"
    );

    let (next, _peer2) = tokio::io::duplex(64);
    ctx.reverse().attach("portal", next, &ctx).unwrap();
    let live = clients()
        .into_iter()
        .filter(|client| !client.is_closed())
        .count();
    assert_eq!(live, 1, "只应留下新载体");
}
/// 已关闭的载体不能继续占用 `MAX_CARRIERS` 名额。
///
/// 此前只清理 `strong_count == 0` 的端口项。载体 `close()` 之后仍被本地
/// 会话持有 `Arc`，`strong_count` 依然大于 0，于是在上限里持续占位，
/// 新载体被错误拒绝。
#[tokio::test]
async fn closed_carrier_releases_its_placement() {
    let ctx = portal_context();
    let (carrier, _peer) = tokio::io::duplex(64);
    ctx.reverse().attach("portal", carrier, &ctx).unwrap();

    let registry = ctx
        .reverse()
        .portals
        .get("portal")
        .unwrap()
        .clients
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .filter_map(Weak::upgrade)
        .next()
        .expect("载体应已注册");
    // 关闭载体，但保留一个 Arc：模拟本地会话仍未释放。
    registry.close();
    assert!(registry.is_closed());
    assert!(
        Arc::strong_count(&registry) > 0,
        "本测试要求载体在关闭后仍被引用"
    );

    let before = ctx
        .reverse()
        .portals
        .get("portal")
        .unwrap()
        .clients
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .len();
    let (second, _peer2) = tokio::io::duplex(64);
    ctx.reverse().attach("portal", second, &ctx).unwrap();
    let after = ctx
        .reverse()
        .portals
        .get("portal")
        .unwrap()
        .clients
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .len();
    assert!(
        after <= before,
        "关闭的载体应被清理，而不是与新载体一起计数"
    );

    // 已关闭的载体也不能被 `open` 选中。
    let target = Target {
        host: Host::Domain("example.com".to_owned()),
        port: 443,
    };
    assert!(
        ctx.reverse().open("portal", &target).await.is_ok(),
        "新载体应可被选作转发出口"
    );
}

mod runtime_tests {
    use std::{
        collections::HashMap,
        io,
        sync::{
            Arc, Mutex as StdMutex,
            atomic::{AtomicBool, AtomicU16, Ordering},
        },
        time::Duration,
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        sync::{Notify, Semaphore, mpsc},
    };
    use tokio_util::sync::CancellationToken;

    use super::super::{
        carrier::{ClientInner, Session, handle_frame},
        stream::SessionStream,
    };
    use crate::{config::Config, forward::Context, mux};

    const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn uuid_bytes() -> [u8; 16] {
        let hex: String = UUID.chars().filter(|ch| *ch != '-').collect();
        let mut bytes = [0u8; 16];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        bytes
    }

    #[tokio::test]
    async fn vless_command_four_registers_a_portal_tunnel() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_address = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let (mut read, mut write) = stream.split();
            let _ = tokio::io::copy(&mut read, &mut write).await;
        });

        let config = Config::from_json(&format!(
            r#"{{
                "version": 2,
                "inbounds": [
                    {{"type":"vless","tag":"vless","listen":"127.0.0.1:0",
                      "users":[{{"name":"u","uuid":"{UUID}"}}]}},
                    {{"type":"socks5","tag":"socks","listen":"127.0.0.1:0"}}
                ],
                "outbounds": [
                    {{"type":"reverse","tag":"portal","domain":"v1.rvs.cool","route_fallback":true}},
                    {{"type":"direct","tag":"direct"}}
                ],
                "route": {{
                    "default": "direct",
                    "rules": [
                        {{"domains": ["v1.rvs.cool"], "outbound": "portal"}},
                        {{"inbounds": ["socks"], "outbound": "portal"}}
                    ]
                }},
                "limits": {{"shutdown_timeout_ms": 100, "handshake_timeout_ms": 3000}}
            }}"#
        ))
        .unwrap();
        let server = crate::runtime::Server::bind(config).await.unwrap();
        let vless_address = server.local_addr("vless").unwrap();
        let socks_address = server.local_addr("socks").unwrap();
        let stop = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(server.run(stop.clone()));

        // 建立反向隧道：VLESS 命令 4。
        let mut carrier = TcpStream::connect(vless_address).await.unwrap();
        let mut header = vec![0u8];
        header.extend_from_slice(&uuid_bytes());
        header.push(0);
        header.push(4);
        carrier.write_all(&header).await.unwrap();
        let mut reply = [0u8; 2];
        carrier.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0, 0]);

        // 测试端充当 Bridge：在同一连接上运行 Mux 服务端。
        let bridge_config = Config::from_json(
            r#"{
                "version": 2,
                "inbounds": [{"type":"socks5","tag":"in","listen":"127.0.0.1:0"}],
                "outbounds": [{"type":"direct","tag":"direct"}],
                "route": {"default": "direct"}
            }"#,
        )
        .unwrap();
        let bridge_ctx = Arc::new(Context::new(&bridge_config).unwrap());
        let bridge = tokio::spawn(crate::mux::serve(
            carrier,
            bridge_ctx,
            "bridge".into(),
            true,
            None,
        ));

        // 通过 SOCKS5 入站的普通连接经 portal 的 mux 会话到达 echo。
        let mut socks = TcpStream::connect(socks_address).await.unwrap();
        socks.write_all(&[5, 1, 0]).await.unwrap();
        socks.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);
        let mut connect = vec![5, 1, 0, 1, 127, 0, 0, 1];
        connect.extend_from_slice(&echo_address.port().to_be_bytes());
        socks.write_all(&connect).await.unwrap();
        let mut head = [0u8; 3];
        socks.read_exact(&mut head).await.unwrap();
        assert_eq!(head, [5, 0, 0]);
        // ATYP(1) + IPv4(4) + 端口(2)；通配地址为 0.0.0.0:0。
        let mut bound = [0u8; 7];
        socks.read_exact(&mut bound).await.unwrap();

        socks.write_all(b"runtime-reverse").await.unwrap();
        let mut echoed = [0u8; 15];
        tokio::time::timeout(Duration::from_secs(3), socks.read_exact(&mut echoed))
            .await
            .expect("反向 Mux 运行时回显超时")
            .unwrap();
        assert_eq!(&echoed, b"runtime-reverse");

        drop(socks);
        bridge.abort();
        stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        echo_task.abort();
    }

    fn client_with(
        writer: mpsc::Sender<Vec<u8>>,
        sender: mpsc::Sender<Vec<u8>>,
        timeout_ms: u64,
    ) -> (Arc<ClientInner>, Arc<AtomicBool>) {
        let failed = Arc::new(AtomicBool::new(false));
        let client = Arc::new(ClientInner {
            writer,
            sessions: StdMutex::new(HashMap::from([(
                7u16,
                Session {
                    sender,
                    failed: failed.clone(),
                },
            )])),
            udp_sessions: StdMutex::new(HashMap::new()),
            next: AtomicU16::new(1),
            queue_timeout_ms: timeout_ms,
            shutdown: CancellationToken::new(),
            closed: StdMutex::new(false),
            closed_notify: Notify::new(),
        });
        (client, failed)
    }

    fn session_stream(
        client: &Arc<ClientInner>,
        incoming: mpsc::Receiver<Vec<u8>>,
        failed: Arc<AtomicBool>,
        timeout_ms: u64,
    ) -> SessionStream {
        SessionStream {
            id: 7,
            client: client.clone(),
            incoming,
            outgoing: None,
            buffer: Vec::new(),
            offset: 0,
            shutdown: false,
            failed,
            queue_timeout_ms: timeout_ms,
            shutdown_since: None,
        }
    }

    async fn keep_frame(payload: &[u8]) -> mux::Frame {
        keep_frame_for(7, payload).await
    }

    async fn keep_frame_for(id: u16, payload: &[u8]) -> mux::Frame {
        let budget = Arc::new(Semaphore::new(1024));
        let bytes = mux::encode_data(id, None, payload).unwrap();
        mux::read_frame(&mut &bytes[..], &budget)
            .await
            .unwrap()
            .unwrap()
    }

    /// 会话队列满、且消费者不动时必须**显式结束会话**。
    ///
    /// 改前这里丢弃整个分片后连接继续：对端只看到少了一段数据，没有错误、
    /// 没有断开，属于静默损坏。
    #[tokio::test]
    async fn backpressure_ends_the_session_instead_of_dropping_bytes() {
        let (sender, _rx) = mpsc::channel::<Vec<u8>>(1);
        sender.send(vec![0]).await.unwrap(); // 队列已满
        let (writer, mut frames) = mpsc::channel::<Vec<u8>>(8);
        let (client, failed) = client_with(writer, sender, 10);

        assert!(handle_frame(keep_frame(&[2]).await, &client).await);

        assert!(
            client
                .sessions
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .is_empty(),
            "投递失败后会话必须被移除"
        );
        assert!(failed.load(Ordering::Acquire), "会话必须被标记为异常终止");
        let end = frames.recv().await.expect("必须发出 End");
        assert_eq!(end[2..4], 7u16.to_be_bytes(), "End 必须带上会话 id");
        assert_eq!(end[4], 0x03, "帧类型应为 End");
        assert_eq!(end[5], 0x02, "必须以 error 标记，不能静默截断");
    }

    /// 会话队列与写队列**同时**满时：既投不进分片，也发不出 End。
    ///
    /// 改前读端会先拿到已排队的字节、然后收到正常 EOF——调用者只看到
    /// 「连接正常结束、数据少了一段」。现在必须返回错误，并且因为通知
    /// 不了 Portal，载体本身要被显式断开。
    #[tokio::test]
    async fn double_full_queues_end_with_an_error_not_a_clean_eof() {
        let (sender, incoming) = mpsc::channel::<Vec<u8>>(1);
        sender.send(vec![1]).await.unwrap(); // 会话队列已满
        let (writer, _frames) = mpsc::channel::<Vec<u8>>(1);
        writer.send(vec![0xff]).await.unwrap(); // 写队列也满
        let (client, failed) = client_with(writer, sender, 10);
        let mut stream = session_stream(&client, incoming, failed.clone(), 10);

        assert!(handle_frame(keep_frame(&[2]).await, &client).await);

        assert!(failed.load(Ordering::Acquire), "会话必须被标记为异常终止");
        let mut out = Vec::new();
        let error = tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut out)
            .await
            .expect_err("截断必须返回错误");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{error}");
        assert_eq!(out, vec![1], "已经交付的字节要保留");
        assert!(
            client.is_closed(),
            "End 帧发不出去时必须断开载体，不能让 Portal 留住半条会话"
        );
    }

    /// 载体已断开时 `shutdown` 必须报错，不能假装结束帧已送达。
    #[tokio::test]
    async fn shutdown_reports_broken_pipe_when_the_carrier_is_gone() {
        let (sender, incoming) = mpsc::channel::<Vec<u8>>(1);
        let (writer, frames) = mpsc::channel::<Vec<u8>>(1);
        drop(frames); // 写端已关闭
        let (client, failed) = client_with(writer, sender, 10);
        let mut stream = session_stream(&client, incoming, failed, 10);

        let error = tokio::io::AsyncWriteExt::shutdown(&mut stream)
            .await
            .expect_err("载体已断开时必须返回错误");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{error}");
    }

    /// 写队列暂时满、随后排空时，`shutdown` 必须等到 End 真正入队再成功。
    #[tokio::test]
    async fn shutdown_waits_for_a_full_queue_to_drain() {
        let (sender, incoming) = mpsc::channel::<Vec<u8>>(1);
        let (writer, mut frames) = mpsc::channel::<Vec<u8>>(1);
        writer.send(vec![1]).await.unwrap(); // 队列已满
        let (client, failed) = client_with(writer, sender, 3_000);
        let mut stream = session_stream(&client, incoming, failed, 3_000);

        let shutdown = tokio::spawn(async move { stream.shutdown().await });
        // 先让队列排空，shutdown 应随即完成而不是等到超时。
        assert_eq!(frames.recv().await.unwrap(), vec![1]);
        let end = tokio::time::timeout(Duration::from_secs(1), frames.recv())
            .await
            .expect("shutdown 应在队列排空后发送 End")
            .expect("应收到 End");
        assert_eq!(end[4], 0x03);
        tokio::time::timeout(Duration::from_secs(1), shutdown)
            .await
            .expect("shutdown 不应卡住")
            .unwrap()
            .expect("End 入队后应成功");
    }

    /// 同一条载体上，一条流因背压被终止不能影响另一条流。
    #[tokio::test]
    async fn one_failed_session_does_not_affect_another() {
        let (first_tx, _first_rx) = mpsc::channel::<Vec<u8>>(1);
        first_tx.send(vec![0]).await.unwrap(); // 流 7 的队列已满
        let (writer, mut frames) = mpsc::channel::<Vec<u8>>(8);
        let (client, first_failed) = client_with(writer, first_tx, 10);

        // 同一载体上的另一条流。
        let (second_tx, mut second_rx) = mpsc::channel::<Vec<u8>>(4);
        let second_failed = Arc::new(AtomicBool::new(false));
        client
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(
                8,
                Session {
                    sender: second_tx,
                    failed: second_failed.clone(),
                },
            );

        assert!(handle_frame(keep_frame_for(7, &[1]).await, &client).await);
        assert!(first_failed.load(Ordering::Acquire), "流 7 应被标记失败");

        assert!(handle_frame(keep_frame_for(8, &[2]).await, &client).await);
        assert_eq!(
            second_rx.recv().await.unwrap(),
            vec![2],
            "流 8 必须继续收到数据"
        );
        assert!(!second_failed.load(Ordering::Acquire), "流 8 不应被牵连");
        assert!(!client.is_closed(), "End 帧能入队时不应断开整条载体");

        // 流 7 的 End 已经发出。
        let end = frames.recv().await.expect("应发出流 7 的 End");
        assert_eq!(end[2..4], 7u16.to_be_bytes());
        assert_eq!(end[5], 0x02);
    }

    /// 消费者只是慢、还没超时，分片必须排队送达而不是被丢弃。
    #[tokio::test]
    async fn slow_session_still_receives_the_chunk() {
        let (sender, mut rx) = mpsc::channel::<Vec<u8>>(1);
        sender.send(vec![0]).await.unwrap();
        let (writer, _frames) = mpsc::channel::<Vec<u8>>(8);
        let (client, _failed) = client_with(writer, sender, 3_000);

        let handle = tokio::spawn({
            let client = client.clone();
            async move { handle_frame(keep_frame(&[2]).await, &client).await }
        });

        assert_eq!(rx.recv().await.unwrap(), vec![0]);
        assert_eq!(rx.recv().await.unwrap(), vec![2], "分片不能被丢弃");
        assert!(handle.await.unwrap());
        assert_eq!(
            client
                .sessions
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .len(),
            1,
            "正常投递不应结束会话"
        );
    }
}
