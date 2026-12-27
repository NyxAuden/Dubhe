use super::*;

/// TLS 接受了明文、但 flush 尚未完成。旧 duplex 的 flush 在这里直接返回 Ok。
#[tokio::test]
async fn tcp_flush_waits_for_tls_and_cancelled_full_queue_write_is_not_replayed() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Gate(Vec<u8>, Arc<AtomicBool>);
    impl AsyncWrite for Gate {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            b: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.extend_from_slice(b);
            Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            if self.1.load(Ordering::Relaxed) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }
    let (tx, mut rx) = mpsc::channel(2);
    let mut stream = PshWriter::new(9, tx.clone(), CancellationToken::new());
    let go = Arc::new(AtomicBool::new(false));
    let mut sink = Gate(vec![], go.clone());
    let mut cx = TaskContext::from_waker(std::task::Waker::noop());
    stream.write_all(b"first").await.unwrap();
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    // 同批取出 PSH 与屏障；即使 write_all 已完成也不得提前确认。
    {
        let mut writer = std::pin::pin!(write_frames(&mut sink, &mut rx));
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        go.store(true, Ordering::Relaxed);
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(sink.0, encode(COMMAND_PSH, 9, b"first"));
    sink.0.clear();
    go.store(false, Ordering::Relaxed);
    // 必须超过单帧上限才会出现「部分接受」，否则整块一次就被收下。
    let payload = vec![5; MAX_PSH + 4096];
    tx.send(control(COMMAND_SYNACK, 9, &[])).await.unwrap();
    assert_eq!(stream.write(&payload).await.unwrap(), MAX_PSH);
    assert!(futures_util::poll!(std::pin::pin!(stream.write(b"cancel"))).is_pending());
    {
        let mut writer = std::pin::pin!(write_frames(&mut sink, &mut rx));
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        stream.write_all(b"next").await.unwrap();
        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
        go.store(true, Ordering::Relaxed);
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        stream.flush().await.unwrap();
        assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
        assert!(writer.as_mut().poll(&mut cx).is_pending());
        stream.shutdown().await.unwrap();
        stream.shutdown().await.unwrap();
        drop((stream, tx));
        writer.await.unwrap();
    }
    assert_eq!(
        sink.0,
        [
            encode(COMMAND_SYNACK, 9, &[]),
            // 第一次写入被接受的字节数 = 单帧上限（见上方 assert_eq），
            // 其余随取消一起丢弃，绝不重投。
            encode(COMMAND_PSH, 9, &payload[..MAX_PSH]),
            encode(COMMAND_PSH, 9, b"next"),
            encode(COMMAND_FIN, 9, &[])
        ]
        .concat()
    );
}

#[test]
fn settings_version_uses_the_last_v_key() {
    assert_eq!(settings_version(b"v=2\nclient=sing-box\n"), 2);
    assert_eq!(settings_version(b"v=1\n"), 1);
    assert_eq!(settings_version(b"v=1\nv=2\n"), 2);
    assert_eq!(settings_version(b"client=x\n"), 0);
    assert_eq!(settings_version(b""), 0);
}

#[test]
fn settings_padding_md5_uses_the_last_known_key() {
    assert_eq!(
        settings_field(b"v=2\npadding-md5=0123456789abcdef\n", "padding-md5"),
        Some("0123456789abcdef")
    );
    assert_eq!(
        settings_field(b"padding-md5=old\npadding-md5=new\n", "padding-md5"),
        Some("new")
    );
    // Settings 只定义了 padding-md5；未知键不能冒充方案声明。
    assert_eq!(settings_field(b"v=2\n", "padding-md5"), None);
    assert_eq!(
        settings_field(b"padding-scheme=stop=1\n0=1-1\n", "padding-md5"),
        None
    );
    assert_eq!(settings_field(b"padding-md5\n", "padding-md5"), None);
}

/// 合批必须：按序输出、总字节不变、不丢帧、控制帧不被延后到后续批次。
#[tokio::test]
async fn write_frames_batches_in_order_without_losing_bytes() {
    let (tx, mut rx) = mpsc::channel(64);
    // 12 帧：其中夹着 FIN，验证它不会被跨批丢掉或重排。
    let frames: Vec<Vec<u8>> = (0..12u32)
        .map(|index| {
            if index == 7 {
                encode(COMMAND_FIN, index, &[])
            } else {
                encode(COMMAND_PSH, index, &[index as u8; 32])
            }
        })
        .collect();
    for frame in &frames {
        tx.send(Outgoing::Frame(bytes::Bytes::from(frame.clone())))
            .await
            .unwrap();
    }
    drop(tx);

    let mut sink = Vec::new();
    write_frames(&mut sink, &mut rx).await.unwrap();

    let expected: Vec<u8> = frames.concat();
    assert_eq!(sink, expected, "合批必须逐字节保持顺序与内容");
    let fin = encode(COMMAND_FIN, 7, &[]);
    let position = sink
        .windows(fin.len())
        .position(|window| window == fin.as_slice())
        .expect("FIN 必须存在");
    assert_eq!(position, frames[..7].concat().len(), "FIN 顺序被改变");
}

#[test]
fn default_padding_scheme_text_and_md5_match_upstream() {
    // 上游 defaultPaddingScheme 没有结尾换行；md5 按原始 UTF-8 字节计算。
    assert_eq!(DEFAULT_PADDING_SCHEME.len(), 137);
    assert!(!DEFAULT_PADDING_SCHEME.ends_with('\n'));
    assert!(!DEFAULT_PADDING_SCHEME.contains('\r'));
    assert_eq!(
        padding_scheme_md5(DEFAULT_PADDING_SCHEME),
        "75cff2ad89aadf5e257059ee571ebe11"
    );
}

#[test]
fn update_padding_scheme_frame_uses_standard_header() {
    let scheme = DEFAULT_PADDING_SCHEME.as_bytes();
    let frame = encode(COMMAND_UPDATE_PADDING_SCHEME, 0, scheme);
    let length = u16::try_from(scheme.len()).unwrap();

    assert_eq!(frame.len(), FRAME_OVERHEAD + scheme.len());
    assert_eq!(frame[0], COMMAND_UPDATE_PADDING_SCHEME);
    assert_eq!(&frame[1..5], &[0, 0, 0, 0], "控制帧 stream id 为 0");
    assert_eq!(&frame[5..7], &length.to_be_bytes(), "u16 大端长度");
    assert_eq!(&frame[7..], scheme, "载荷必须原样发送方案字符串");
}

#[test]
fn frame_control_round_trips_header_fields() {
    let frame = encode(COMMAND_PSH, 0x0102_0304, b"abc");
    assert_eq!(frame[0], COMMAND_PSH);
    assert_eq!(&frame[1..5], &[1, 2, 3, 4]);
    assert_eq!(&frame[5..7], &[0, 3]);
    assert_eq!(&frame[7..], b"abc");
}

/// 下行 PSH 必须能装到协议上限 65535，且绝不超出。
///
/// 旧实现把单帧限在 16 KiB，64 KiB 的 relay 块会被切成 4 帧。
#[test]
fn psh_payload_uses_full_protocol_limit_and_never_overflows() {
    assert_eq!(MAX_PSH, usize::from(u16::MAX));
    // 上限处编码正常，长度字段写得下。
    let frame = encode(COMMAND_PSH, 1, &vec![0x5a; MAX_PSH]);
    assert_eq!(frame.len(), FRAME_OVERHEAD + MAX_PSH);
    let encoded_len = u16::from_be_bytes([frame[5], frame[6]]);
    assert_eq!(usize::from(encoded_len), MAX_PSH);
    // 取 min 后不会越界：模拟 64 KiB 的使用方切片。
    let payload = vec![0u8; 64 * 1024];
    assert_eq!(payload.len().min(MAX_PSH), MAX_PSH);
}

#[test]
fn server_settings_payload_matches_upstream_exactly() {
    // 上游 settings.Bytes() 对单个 v=2 不追加换行。
    assert_eq!(SERVER_SETTINGS, b"v=2");
}

async fn parse_target(bytes: Vec<u8>) -> io::Result<Target> {
    let (sender, receiver) = mpsc::channel(1);
    sender.send(bytes::Bytes::from(bytes)).await.unwrap();
    drop(sender);
    let mut incoming = Incoming::new(receiver);
    read_target(&mut incoming).await
}

#[tokio::test]
async fn target_parser_matches_sing_socksaddr_categories() {
    // sing/common/metadata 的 SocksaddrSerializer：1=IPv4、4=IPv6、3=FQDN。
    let ipv4 = parse_target(vec![1, 192, 0, 2, 7, 0x01, 0xbb])
        .await
        .unwrap();
    assert_eq!(
        ipv4,
        Target {
            host: Host::Ip("192.0.2.7".parse().unwrap()),
            port: 443,
        }
    );

    let mut ipv6 = vec![4];
    ipv6.extend_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    ipv6.extend_from_slice(&[0x01, 0xbb]);
    assert_eq!(
        parse_target(ipv6).await.unwrap(),
        Target {
            host: Host::Ip("2001:db8::1".parse().unwrap()),
            port: 443,
        }
    );

    assert_eq!(
        parse_target(b"\x03\x0bexample.org\x01\xbb".to_vec())
            .await
            .unwrap(),
        Target {
            host: Host::Domain("example.org".into()),
            port: 443,
        }
    );

    // 未注册的类型码（含 0）、空域名与端口 0 都应拒绝。
    for invalid in [
        vec![2u8, 0, 80],
        vec![3u8, 0, 0, 80],
        vec![3u8, 1, b' ', 0, 80],
        vec![1u8, 192, 0, 2, 7, 0, 0],
    ] {
        assert!(parse_target(invalid).await.is_err());
    }
}

fn encode_socks_domain(domain: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + domain.len());
    out.push(3);
    out.push(domain.len() as u8);
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

fn encode_socks_ipv4(addr: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(7);
    out.push(1);
    out.extend_from_slice(&addr.octets());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

async fn read_one_frame(rx: &mut mpsc::Receiver<Outgoing>) -> (u8, u32, Vec<u8>) {
    let Some(Outgoing::Frame(bytes)) = rx.recv().await else {
        panic!("预期收到 Outgoing::Frame");
    };
    let command = bytes[0];
    let id = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
    let len = usize::from(u16::from_be_bytes([bytes[5], bytes[6]]));
    (command, id, bytes[7..7 + len].to_vec())
}

#[tokio::test]
async fn stalled_stream_does_not_head_of_line_block_session() {
    let stalled_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_addr = stalled_listener.local_addr().unwrap();
    let (stalled_accepted_tx, stalled_accepted_rx) = oneshot::channel::<()>();
    let stalled_server = tokio::spawn(async move {
        let (sock, _) = stalled_listener.accept().await.unwrap();
        let _ = stalled_accepted_tx.send(());
        // 保持连接打开但不回复 SOCKS5 握手，使流 A 稳定停滞在 ctx.connect 阶段。
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(sock);
    });

    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_server = tokio::spawn(async move {
        let (mut sock, _) = echo_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
    });

    let value = serde_json::json!({
        "version": 2,
        "inbounds": [{"type": "socks5", "tag": "anytls", "listen": "127.0.0.1:0"}],
        "outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "socks5", "tag": "stalled", "endpoint": stalled_addr.to_string()}
        ],
        "route": {
            "default": "direct",
            "rules": [{"outbound": "stalled", "domains": ["stalled.test"]}]
        },
        "limits": {
            "handshake_timeout_ms": 120,
            "dial_timeout_ms": 2000
        }
    });
    let ctx = Arc::new(
        Context::new(&crate::config::Config::from_json(&value.to_string()).unwrap()).unwrap(),
    );
    let scheme = super::super::anytls_padding::Scheme::parse(DEFAULT_PADDING_SCHEME).unwrap();
    let (mut client_write, server_read) = tokio::io::duplex(256 * 1024);
    let mut server_read = BufReader::with_capacity(32 * 1024, server_read);
    let (frames_tx, mut frames_rx) = mpsc::channel(64);
    let stop = CancellationToken::new();
    let force = CancellationToken::new();

    let loop_ctx = ctx.clone();
    let loop_stop = stop.clone();
    let loop_force = force.clone();
    let reader_task = tokio::spawn(async move {
        read_loop(
            &mut server_read,
            frames_tx,
            SessionParams {
                tag: "anytls",
                ctx: &loop_ctx,
                scheme: &scheme,
                user: "alice".into(),
                idle_session_timeout: None,
                stop: loop_stop,
                force: loop_force,
            },
        )
        .await
    });

    let settings = format!(
        "v=2\npadding-md5={}\n",
        padding_scheme_md5(DEFAULT_PADDING_SCHEME)
    );
    client_write
        .write_all(&encode(COMMAND_SETTINGS, 0, settings.as_bytes()))
        .await
        .unwrap();
    client_write
        .write_all(&encode(COMMAND_SYN, 1, &[]))
        .await
        .unwrap();
    client_write
        .write_all(&encode(
            COMMAND_PSH,
            1,
            &encode_socks_domain("stalled.test", 443),
        ))
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    tokio::time::timeout(Duration::from_secs(1), stalled_accepted_rx)
        .await
        .expect("流 A 应已进入 stalled 上游拨号")
        .unwrap();

    // 连续写入 STREAM_BUFFER + 1 帧，前 STREAM_BUFFER 帧塞满通道，最后一帧触发超时清理。
    for _ in 0..=STREAM_BUFFER {
        client_write
            .write_all(&encode(COMMAND_PSH, 1, b"stall"))
            .await
            .unwrap();
    }
    // 紧随其后发送心跳与健康流 B。
    client_write
        .write_all(&encode(COMMAND_HEART_REQUEST, 99, &[]))
        .await
        .unwrap();
    client_write
        .write_all(&encode(COMMAND_SYN, 2, &[]))
        .await
        .unwrap();
    client_write
        .write_all(&encode(
            COMMAND_PSH,
            2,
            &encode_socks_ipv4(Ipv4Addr::LOCALHOST, echo_addr.port()),
        ))
        .await
        .unwrap();
    client_write
        .write_all(&encode(COMMAND_PSH, 2, b"ping"))
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    let mut got_fin_a = false;
    let mut got_heart = false;
    let mut got_echo_b = false;
    tokio::time::timeout(Duration::from_millis(1500), async {
        while !(got_fin_a && got_heart && got_echo_b) {
            let (cmd, id, payload) = read_one_frame(&mut frames_rx).await;
            match (cmd, id) {
                (COMMAND_FIN, 1) => got_fin_a = true,
                (COMMAND_HEART_RESPONSE, 99) => got_heart = true,
                (COMMAND_PSH, 2) if payload == b"ping" => got_echo_b = true,
                _ => {}
            }
        }
    })
    .await
    .expect("慢消费流 A 不应阻塞心跳与健康流 B");

    assert!(got_fin_a);
    assert!(got_heart);
    assert!(got_echo_b);

    force.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(1), reader_task)
        .await
        .unwrap()
        .unwrap();
    stalled_server.abort();
    echo_server.abort();
}

#[test]
fn psh_writer_slab_is_lazy_and_fits_two_full_frames_without_realloc() {
    let (tx, _rx) = mpsc::channel(4);
    let mut writer = PshWriter::new(1, tx, CancellationToken::new());
    assert_eq!(writer.slab.capacity(), 0, "空闲流不应预分配大块 slab");

    let small = writer.encode_psh(&[0x11; 1024]);
    assert_eq!(small.len(), FRAME_OVERHEAD + 1024);
    assert!(
        writer.slab.capacity() <= SMALL_SLAB_SIZE,
        "小帧应使用 16 KiB 级起步 slab"
    );

    let full = vec![0x22; MAX_PSH];
    let first = writer.encode_psh(&full);
    assert_eq!(first.len(), MAX_FRAME_LEN);
    assert!(
        writer.slab.capacity() >= MAX_FRAME_LEN,
        "切出首帧后剩余容量必须还能完整装下第二帧，避免每帧重分配"
    );
    let second_ptr_before = writer.slab.as_ptr();
    let second = writer.encode_psh(&full);
    assert_eq!(second.len(), MAX_FRAME_LEN);
    assert_eq!(
        second.as_ptr(),
        second_ptr_before,
        "第二帧必须复用同一 slab 尾部，零额外分配"
    );
}
