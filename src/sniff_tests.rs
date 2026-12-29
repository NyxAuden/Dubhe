use super::*;

/// 截断在 ClientHello 字段边界上必须返回 Invalid，不能 panic。
#[test]
fn truncated_client_hello_fields_are_not_panics() {
    // record = handshake_type(1) + length(3) + body(34: version+random)
    let mut body = vec![0u8; 34];
    body[0] = 0x03;
    body[1] = 0x03;
    let mut record = vec![0x01, 0x00, 0x00, body.len() as u8];
    record.extend_from_slice(&body);
    let mut input = vec![0x16, 0x03, 0x01, 0x00, record.len() as u8];
    input.extend_from_slice(&record);
    assert_eq!(tls_server_name(&input), Sniffed::Invalid);

    // 更短的 body 也不能 panic。
    for cut in 0..body.len() {
        let mut record = vec![0x01, 0x00, 0x00, cut as u8];
        record.extend_from_slice(&body[..cut]);
        let mut input = vec![0x16, 0x03, 0x01, 0x00, record.len() as u8];
        input.extend_from_slice(&record);
        let _ = tls_server_name(&input);
    }
}

fn client_hello(server_name: &str) -> Vec<u8> {
    let mut entry = Vec::new();
    entry.push(0x00); // host_name
    entry.extend_from_slice(&(server_name.len() as u16).to_be_bytes());
    entry.extend_from_slice(server_name.as_bytes());
    let mut data = Vec::new();
    data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    data.extend_from_slice(&entry);
    let mut extension = Vec::new();
    extension.extend_from_slice(&[0x00, 0x00]); // server_name
    extension.extend_from_slice(&(data.len() as u16).to_be_bytes());
    extension.extend_from_slice(&data);
    let extensions = extension;

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x11; 32]);
    hello.push(0); // session id
    hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    hello.extend_from_slice(&[0x01, 0x00]); // compression
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    let length = hello.len() as u32;
    handshake.extend_from_slice(&length.to_be_bytes()[1..]);
    handshake.extend_from_slice(&hello);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[test]
fn tls_client_hello_sni_is_extracted() {
    let record = client_hello("sniffed.example");
    assert_eq!(
        tls_server_name(&record),
        Sniffed::Domain("sniffed.example".into())
    );
    for cut in [1, 5, record.len() - 1] {
        assert_eq!(tls_server_name(&record[..cut]), Sniffed::NeedMore);
    }
    let mut broken = record;
    broken[5] = 0x02;
    assert_eq!(tls_server_name(&broken), Sniffed::Invalid);
}

fn config(sniffing: &str) -> crate::config::Config {
    crate::config::Config::from_json(&format!(
        r#"{{"version":2,"inbounds":[{{"type":"socks5","tag":"in","listen":"127.0.0.1:0"}}],"outbounds":[{{"type":"direct","tag":"direct"}}],"route":{{"default":"direct"}},"sniffing":{sniffing}}}"#
    ))
    .unwrap()
}

#[tokio::test]
async fn read_payload_replays_every_consumed_byte() {
    let (mut client, server) = tokio::io::duplex(256);
    let record = client_hello("sniffed.example");
    let mut sent = record.clone();
    sent.extend_from_slice(b"payload");
    let written = sent.clone();
    tokio::spawn(async move {
        tokio::io::AsyncWriteExt::write_all(&mut client, &written)
            .await
            .unwrap();
        // 保持连接打开，验证解析完成即返回而不是等待 EOF。
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let mut server = server;
    let (sniffed, prefix) = read_payload(&mut server, Duration::from_millis(500)).await;
    assert_eq!(sniffed, Some((SniffKind::Tls, "sniffed.example".into())));
    assert!(prefix.starts_with(&record));
    // 已消费字节必须按原顺序完整回放，业务流不受嗅探影响。
    let mut stream = Prefixed::new(prefix.clone(), server);
    let mut rest = vec![0u8; sent.len() - prefix.len()];
    tokio::io::AsyncReadExt::read_exact(&mut stream, &mut rest)
        .await
        .unwrap();
    let mut replayed = prefix;
    replayed.extend_from_slice(&rest);
    assert_eq!(replayed, sent);
}

#[tokio::test]
async fn sniff_route_separates_routing_from_dial_target() {
    let target = Target {
        host: Host::Ip("127.0.0.1".parse().unwrap()),
        port: 443,
    };
    let record = client_hello("sniffed.example");

    let overriding = Context::new(&config(
        r#"{"enabled":true,"dest_override":["tls"],"timeout_ms":20}"#,
    ))
    .unwrap();
    let (_, route, dial) = sniff_route(&overriding, "in", tokio::io::duplex(256).1, &target).await;
    // 没有写入数据时回落到原目标。
    assert_eq!(route, target);
    assert_eq!(dial, target);

    let (mut client, server) = tokio::io::duplex(256);
    let writer = tokio::spawn(async move {
        tokio::io::AsyncWriteExt::write_all(&mut client, &record)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let (_, route, dial) = sniff_route(&overriding, "in", server, &target).await;
    assert_eq!(route.host, Host::Domain("sniffed.example".into()));
    assert_eq!(dial, route);
    writer.abort();

    let route_only = Context::new(&config(
        r#"{"enabled":true,"dest_override":["tls"],"route_only":true,"timeout_ms":20}"#,
    ))
    .unwrap();
    let record = client_hello("sniffed.example");
    let (mut client, server) = tokio::io::duplex(256);
    let writer = tokio::spawn(async move {
        tokio::io::AsyncWriteExt::write_all(&mut client, &record)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let (_, route, dial) = sniff_route(&route_only, "in", server, &target).await;
    assert_eq!(route.host, Host::Domain("sniffed.example".into()));
    assert_eq!(dial, target);
    writer.abort();
}

fn put_varint(output: &mut Vec<u8>, value: usize) {
    if value <= 63 {
        output.push(value as u8);
    } else if value <= 16_383 {
        output.push(0x40 | (value >> 8) as u8);
        output.push(value as u8);
    } else {
        unreachable!("测试载荷不超过两字节 varint");
    }
}

/// 按 RFC 9001 构造一个 v1 Initial 包，用于验证解密与 SNI 提取。
fn quic_initial_with_payload(payload: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::Aead as _;

    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let initial_secret = hkdf_extract(&QUIC_V1_SALT, &dcid);
    let client_secret = hkdf_expand_label(&initial_secret, b"client in", 32);
    let key = hkdf_expand_label(&client_secret, b"quic key", 16);
    let iv = hkdf_expand_label(&client_secret, b"quic iv", 12);
    let hp = hkdf_expand_label(&client_secret, b"quic hp", 16);

    let mut header = vec![0xc0u8, 0, 0, 0, 1, dcid.len() as u8];
    header.extend_from_slice(&dcid);
    header.push(0); // SCID 长度
    header.push(0); // token 长度
    put_varint(&mut header, 1 + payload.len() + 16);
    let pn_offset = header.len();
    header.push(1); // packet number

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    nonce[11] ^= 1;
    let nonce = aes_gcm::Nonce::try_from(nonce.as_slice()).unwrap();
    let ciphertext = Aes128Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(
            &nonce,
            Payload {
                msg: payload,
                aad: &header,
            },
        )
        .unwrap();
    let mut packet = header;
    packet.extend_from_slice(&ciphertext);

    let mut mask: [u8; 16] = packet[pn_offset + 4..pn_offset + 20].try_into().unwrap();
    let mask_block: &mut Block<aes::Aes128> = (&mut mask[..]).try_into().unwrap();
    aes::Aes128::new_from_slice(&hp)
        .unwrap()
        .encrypt_block(mask_block);
    packet[0] ^= mask[0] & 0x0f;
    packet[pn_offset] ^= mask[1];
    packet
}

fn quic_initial(server_name: &str) -> Vec<u8> {
    let record = client_hello(server_name);
    let handshake = &record[5..];
    let mut payload = Vec::new();
    payload.push(0x06); // RFC 9000 CRYPTO frame
    payload.push(0x00); // offset 0
    put_varint(&mut payload, handshake.len());
    payload.extend_from_slice(handshake);
    quic_initial_with_payload(&payload)
}

#[test]
fn multi_record_tls_client_hello_sni_is_extracted() {
    let single = client_hello("fragmented.example");
    let handshake = &single[5..];
    // 将单个 ClientHello 拆成 3 条 TLS 握手记录（含跨 4 字节握手头边界）。
    let cuts = [2usize, 24, handshake.len()];
    let mut multi = Vec::new();
    let mut prev = 0;
    for &end in &cuts {
        let chunk = &handshake[prev..end];
        multi.push(0x16);
        multi.extend_from_slice(&[0x03, 0x01]);
        multi.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        multi.extend_from_slice(chunk);
        prev = end;
    }
    assert_eq!(
        tls_server_name(&multi),
        Sniffed::Domain("fragmented.example".into())
    );
    // 仅到达前两条记录时返回 NeedMore，等待后续记录。
    let first_two_len = (5 + cuts[0]) + (5 + (cuts[1] - cuts[0]));
    assert_eq!(tls_server_name(&multi[..first_two_len]), Sniffed::NeedMore);

    // 超过 MAX_TLS_RECORDS 的碎记录泛洪直接返回 Invalid。
    let mut flood = Vec::new();
    for &byte in handshake.iter().take(MAX_TLS_RECORDS + 1) {
        flood.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x01, byte]);
    }
    assert_eq!(tls_server_name(&flood), Sniffed::Invalid);
}

#[test]
fn quic_initial_supports_padding_ping_and_split_out_of_order_crypto_frames() {
    let record = client_hello("multi-crypto.example");
    let handshake = &record[5..];
    let split = handshake.len() / 2;

    // 前置 PADDING(0x00) + PING(0x01) + 乱序两片 CRYPTO(0x06) 帧 + 尾部 PADDING。
    let mut payload = vec![0x00, 0x00, 0x01];
    // 后半片先到
    payload.push(0x06);
    put_varint(&mut payload, split);
    put_varint(&mut payload, handshake.len() - split);
    payload.extend_from_slice(&handshake[split..]);
    // 前半片后到
    payload.push(0x06);
    put_varint(&mut payload, 0);
    put_varint(&mut payload, split);
    payload.extend_from_slice(&handshake[..split]);
    payload.extend_from_slice(&[0x00; 16]);

    let packet = quic_initial_with_payload(&payload);
    assert_eq!(
        quic_server_name(&packet),
        Some("multi-crypto.example".into())
    );

    // 恶意极大 CRYPTO 偏移必须直接拒绝（不 OOM）。
    let mut dos = vec![0x06];
    put_varint(&mut dos, 10_000);
    put_varint(&mut dos, 4);
    dos.extend_from_slice(b"test");
    let dos_packet = quic_initial_with_payload(&dos);
    assert_eq!(quic_server_name(&dos_packet), None);

    // 存在缺口的 CRYPTO 帧不能用零填充伪造解析。
    let mut gapped = vec![0x06];
    put_varint(&mut gapped, 0);
    put_varint(&mut gapped, 4);
    gapped.extend_from_slice(&handshake[..4]);
    gapped.push(0x06);
    put_varint(&mut gapped, 8);
    put_varint(&mut gapped, handshake.len() - 8);
    gapped.extend_from_slice(&handshake[8..]);
    assert_eq!(crypto_frame_sni(&gapped), None);
}

#[test]
fn quic_initial_sni_is_extracted_and_garbage_is_ignored() {
    let packet = quic_initial("sniffed.example");
    assert_eq!(quic_server_name(&packet), Some("sniffed.example".into()));
    for cut in [0, 5, 10, packet.len() - 30] {
        assert_eq!(quic_server_name(&packet[..cut]), None, "截断 {cut}");
    }
    let mut broken = packet.clone();
    *broken.last_mut().unwrap() ^= 0xff;
    assert_eq!(quic_server_name(&broken), None, "AEAD 校验必须失败");
    assert_eq!(quic_server_name(b"plain http request"), None);
}

/// 构造一个没有 SNI 的长首部 0-RTT 包（类型 1），用于合并包测试。
fn quic_zero_rtt(payload: &[u8]) -> Vec<u8> {
    let dcid = [0x11u8; 8];
    let mut packet = vec![0xd0u8, 0, 0, 0, 1, dcid.len() as u8];
    packet.extend_from_slice(&dcid);
    packet.push(0); // SCID 长度
    let mut length = Vec::new();
    put_varint(&mut length, payload.len());
    packet.extend_from_slice(&length);
    packet.extend_from_slice(payload);
    packet
}

#[test]
fn coalesced_datagram_finds_a_later_initial_packet() {
    let initial = quic_initial("coalesced.example");
    let mut datagram = quic_zero_rtt(b"zero");
    datagram.extend_from_slice(&initial);
    assert_eq!(
        quic_server_name(&datagram),
        Some("coalesced.example".into())
    );

    // Initial 在前、后续短首部包在后时仍只读取 Initial。
    let mut leading = quic_initial("leading.example");
    leading.extend_from_slice(&[0x40, 0, 0, 0, 0]);
    assert_eq!(quic_server_name(&leading), Some("leading.example".into()));

    // 首个包长度字段声明超出数据报时停止，不越界读取。
    let mut truncated = quic_zero_rtt(b"zero");
    truncated.truncate(truncated.len() - 1);
    assert_eq!(quic_server_name(&truncated), None);
    // 超过合并包数量上限后放弃。
    let mut many = Vec::new();
    for _ in 0..=QUIC_MAX_COALESCED {
        many.extend_from_slice(&quic_zero_rtt(b"zero"));
    }
    assert_eq!(quic_server_name(&many), None);
}

#[tokio::test]
async fn udp_route_target_uses_quic_sni_only_for_routing() {
    let target = Target {
        host: Host::Ip("127.0.0.1".parse().unwrap()),
        port: 443,
    };
    let packet = quic_initial("quic.example");
    let enabled = Context::new(&config(r#"{"enabled":true}"#)).unwrap();
    let route = udp_route_target(&enabled, "in", &target, &packet);
    assert_eq!(route.host, Host::Domain("quic.example".into()));
    assert_eq!(route.port, 443);

    let disabled = Context::new(&config(r#"{"enabled":false}"#)).unwrap();
    assert_eq!(udp_route_target(&disabled, "in", &target, &packet), target);
    // 非 QUIC 载荷保持原目标。
    assert_eq!(
        udp_route_target(&enabled, "in", &target, b"not quic"),
        target
    );
}

#[test]
fn http_host_is_extracted_and_ip_literals_are_ignored() {
    let request = b"GET / HTTP/1.1\r\nHost: sniffed.example:8080\r\n\r\nbody";
    assert_eq!(
        http_host(request),
        Sniffed::Domain("sniffed.example".into())
    );
    assert_eq!(
        http_host(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
        Sniffed::Invalid
    );
    assert_eq!(http_host(b"GET / HTTP/1.1\r\n\r\n"), Sniffed::Invalid);
    assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: a"), Sniffed::NeedMore);
    assert_eq!(http_host(&[b'x'; MAX_SNIFF]), Sniffed::Invalid);
}

#[test]
fn http_host_ignores_host_header_in_body() {
    // 请求头无 Host，正文含伪造 Host 时不得误嗅探（对齐 Xray #7609）。
    let no_header_host = b"POST / HTTP/1.1\r\nContent-Length: 20\r\n\r\nHost: evil.example\r\n";
    assert_eq!(http_host(no_header_host), Sniffed::Invalid);

    // 请求头有 Host，正文也有 Host 时只返回请求头中的 Host。
    let with_header_host =
        b"POST / HTTP/1.1\r\nHost: real.example\r\nContent-Length: 20\r\n\r\nHost: evil.example\r\n";
    assert_eq!(
        http_host(with_header_host),
        Sniffed::Domain("real.example".into())
    );

    // 非 CRLF 边界的裸 \nHost: 也不应被当作独立请求头提取。
    let bare_lf = b"GET / HTTP/1.1\r\nX-A: 1\nHost: lf.example\r\n\r\n";
    assert_eq!(http_host(bare_lf), Sniffed::Invalid);
}

#[test]
fn quic_crypto_frame_with_offset_gap_returns_none() {
    let record = client_hello("gapped.example");
    let handshake = &record[5..];

    // 首帧偏移非 0（起始空洞）必须返回 None。
    let mut leading_gap = vec![0x06];
    put_varint(&mut leading_gap, 1);
    put_varint(&mut leading_gap, handshake.len());
    leading_gap.extend_from_slice(handshake);
    let packet = quic_initial_with_payload(&leading_gap);
    assert_eq!(quic_server_name(&packet), None);

    // 两帧之间存在空洞必须返回 None。
    let mut middle_gap = vec![0x06];
    put_varint(&mut middle_gap, 0);
    put_varint(&mut middle_gap, 6);
    middle_gap.extend_from_slice(&handshake[..6]);
    middle_gap.push(0x06);
    put_varint(&mut middle_gap, 10);
    put_varint(&mut middle_gap, handshake.len() - 10);
    middle_gap.extend_from_slice(&handshake[10..]);
    let packet = quic_initial_with_payload(&middle_gap);
    assert_eq!(quic_server_name(&packet), None);
}

#[test]
fn tls_sni_empty_hostname_is_invalid() {
    // 构造先空 host_name(name_len=0)、后合法 host_name 的 SNI 扩展，
    // 必须立即返回 Invalid（RFC 6066 §3，对齐 Xray #7292）。
    let valid = b"after.example";
    let mut entries = Vec::new();
    entries.push(0x00); // host_name
    entries.extend_from_slice(&0u16.to_be_bytes()); // name_len = 0
    entries.push(0x00); // host_name
    entries.extend_from_slice(&(valid.len() as u16).to_be_bytes());
    entries.extend_from_slice(valid);

    let mut sni_data = Vec::new();
    sni_data.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    sni_data.extend_from_slice(&entries);

    let mut extension = Vec::new();
    extension.extend_from_slice(&[0x00, 0x00]); // server_name
    extension.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
    extension.extend_from_slice(&sni_data);

    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x22; 32]);
    hello.push(0); // session id
    hello.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    hello.extend_from_slice(&[0x01, 0x00]); // compression
    hello.extend_from_slice(&(extension.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extension);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    let length = hello.len() as u32;
    handshake.extend_from_slice(&length.to_be_bytes()[1..]);
    handshake.extend_from_slice(&hello);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);

    assert_eq!(tls_server_name(&record), Sniffed::Invalid);
}

fn quic_v2_long_header(kind: u8, token: Option<&[u8]>, payload: &[u8]) -> Vec<u8> {
    let dcid = [0x22u8; 8];
    let mut packet = vec![0xc0u8 | (kind << 4)];
    packet.extend_from_slice(&0x6b33_43cfu32.to_be_bytes());
    packet.push(dcid.len() as u8);
    packet.extend_from_slice(&dcid);
    packet.push(0); // SCID length
    if let Some(token) = token {
        put_varint(&mut packet, token.len());
        packet.extend_from_slice(token);
    }
    put_varint(&mut packet, payload.len());
    packet.extend_from_slice(payload);
    packet
}

#[test]
fn quic_rejects_zero_fixed_bit() {
    let mut bad_initial = quic_initial("fixed-bit.example");
    bad_initial[0] &= !0x40;
    assert_eq!(quic_server_name(&bad_initial), None);

    let mut bad_zero_rtt = quic_zero_rtt(b"zero");
    bad_zero_rtt[0] &= !0x40;
    let mut coalesced = bad_zero_rtt;
    coalesced.extend_from_slice(&quic_initial("after-bad-fixed.example"));
    assert_eq!(quic_server_name(&coalesced), None);
}

#[test]
fn quic_v2_coalesced_packet_types_and_token() {
    let trailing = quic_initial("after-v2.example");

    // RFC 9369 §3.2: v2 Handshake 类型为 3，不能误判为 Retry。
    let mut hs_then_initial = quic_v2_long_header(3, None, b"handshake");
    hs_then_initial.extend_from_slice(&trailing);
    assert_eq!(
        quic_server_name(&hs_then_initial),
        Some("after-v2.example".into())
    );

    // RFC 9369 §3.2: v2 Initial 类型为 1，跳过前导包时必须跳过 token。
    let mut init_then_initial = quic_v2_long_header(1, Some(b"retry-token"), b"bad-init");
    init_then_initial.extend_from_slice(&trailing);
    assert_eq!(
        quic_server_name(&init_then_initial),
        Some("after-v2.example".into())
    );

    // RFC 9369 §3.2: v2 Retry 类型为 0，没有 Length 字段，必须停止。
    let mut retry_then_initial = quic_v2_long_header(0, None, b"retry-body");
    retry_then_initial.extend_from_slice(&trailing);
    assert_eq!(quic_server_name(&retry_then_initial), None);
}
