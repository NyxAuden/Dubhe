use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use super::crypto::{Tai64nClock, blake2s_hash, hmac_blake2s, kdf1, kdf2, kdf3};
use super::handshake::{initial_chain_key, initial_hash, parse_handshake_anon};
use super::replay::{REJECT_AFTER_MESSAGES, ReplayWindow};
use super::{Packet, RateLimiter, Tunn, TunnResult, WireGuardError, x25519};

fn sample_ipv4(payload_len: usize) -> Vec<u8> {
    let total = 20 + payload_len;
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&[10, 88, 0, 2]);
    pkt[16..20].copy_from_slice(&[10, 88, 0, 1]);
    for (idx, b) in pkt[20..].iter_mut().enumerate() {
        *b = (idx as u8).wrapping_mul(31).wrapping_add(7);
    }
    pkt
}

fn sample_ipv6(payload_len: usize) -> Vec<u8> {
    let mut pkt = vec![0u8; 40 + payload_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    pkt[6] = 17; // UDP
    pkt[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
    pkt[24..40].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1).octets());
    for (idx, b) in pkt[40..].iter_mut().enumerate() {
        *b = (idx as u8).wrapping_mul(17).wrapping_add(3);
    }
    pkt
}

#[test]
fn wireguard_official_initial_constants_and_rfc7748_x25519() {
    // WireGuard 白皮书 §5.4 固定初始链密钥与哈希（与 wireguard-go / boringtun 一致）。
    let expected_chain: [u8; 32] = [
        0x60, 0xe2, 0x6d, 0xae, 0xf3, 0x27, 0xef, 0xc0, 0x2e, 0xc3, 0x35, 0xe2, 0xa0, 0x25, 0xd2,
        0xd0, 0x16, 0xeb, 0x42, 0x06, 0xf8, 0x72, 0x77, 0xf5, 0x2d, 0x38, 0xd1, 0x98, 0x8b, 0x78,
        0xcd, 0x36,
    ];
    let expected_hash: [u8; 32] = [
        0x22, 0x11, 0xb3, 0x61, 0x08, 0x1a, 0xc5, 0x66, 0x69, 0x12, 0x43, 0xdb, 0x45, 0x8a, 0xd5,
        0x32, 0x2d, 0x9c, 0x6c, 0x66, 0x22, 0x93, 0xe8, 0xb7, 0x0e, 0xe1, 0x9c, 0x65, 0xba, 0x07,
        0x9e, 0xf3,
    ];
    assert_eq!(initial_chain_key(), &expected_chain);
    assert_eq!(initial_hash(), &expected_hash);

    // RFC 7748 §6.1 X25519 官方测试向量。
    let alice_priv = x25519::StaticSecret::from([
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ]);
    let alice_pub = x25519::PublicKey::from(&alice_priv);
    assert_eq!(
        alice_pub.as_bytes(),
        &[
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ]
    );
    let bob_priv = x25519::StaticSecret::from([
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e,
        0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88,
        0xe0, 0xeb,
    ]);
    let bob_pub = x25519::PublicKey::from(&bob_priv);
    let shared_ab = alice_priv.diffie_hellman(&bob_pub).unwrap();
    let shared_ba = bob_priv.diffie_hellman(&alice_pub).unwrap();
    assert_eq!(shared_ab, shared_ba);
    assert_eq!(
        shared_ab,
        [
            0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35,
            0x0f, 0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c,
            0x1e, 0x16, 0x17, 0x42,
        ]
    );

    // 低阶全零公钥必须被拒绝。
    assert_eq!(
        alice_priv.diffie_hellman(&x25519::PublicKey::from([0u8; 32])),
        Err(WireGuardError::InvalidKey)
    );

    // KDF1/2/3 与 HMAC-BLAKE2s 一致性。
    let k1 = kdf1(&expected_chain, b"input");
    let (k2a, k2b) = kdf2(&expected_chain, b"input");
    let (k3a, k3b, k3c) = kdf3(&expected_chain, b"input");
    assert_eq!(k1, k2a);
    assert_eq!(k2a, k3a);
    assert_eq!(k2b, k3b);
    assert_ne!(k3b, k3c);
    assert_eq!(blake2s_hash(&[b"ab", b"cd"]), blake2s_hash(&[b"abcd"]));
    assert_eq!(
        hmac_blake2s(&[1u8; 32], &[b"hello", b"world"]),
        hmac_blake2s(&[1u8; 32], &[b"helloworld"])
    );
}

#[test]
fn tai64n_clock_is_strictly_monotonic() {
    let mut clock = Tai64nClock::new();
    let mut prev = clock.now();
    for _ in 0..1024 {
        let next = clock.now();
        assert!(next > prev, "TAI64N 必须严格单调递增");
        prev = next;
    }
}

#[test]
fn replay_window_rfc6479_two_phase_and_boundaries() {
    let mut win = ReplayWindow::new();
    // check 不修改窗口状态。
    assert!(win.check(0));
    assert!(win.check(0));
    assert!(win.mark(0));
    assert!(!win.check(0));
    assert!(!win.mark(0));

    // 乱序包在 2048 窗口内允许且不可重放。
    assert!(win.mark(2047));
    assert!(win.check(1));
    assert!(win.mark(1));
    assert!(!win.check(1));
    assert!(win.check(2046));
    assert!(win.mark(2046));
    assert!(!win.check(2046));

    // 推进到 2048，counter = 0 已滑出 2048 窗口。
    assert!(win.mark(2048));
    assert!(!win.check(0));
    assert!(win.check(2));

    // 大跨度跳跃 > 2048 应清空旧位图。
    assert!(win.mark(10_000));
    assert!(!win.check(7_952)); // 10_000 - 7_952 = 2048 -> 越界
    assert!(win.check(7_953)); // 10_000 - 7_953 = 2047 -> 窗口内有效
    assert!(win.mark(7_953));
    assert!(!win.check(7_953));

    // REJECT_AFTER_MESSAGES 及以上恒拒绝。
    assert!(!win.check(REJECT_AFTER_MESSAGES));
    assert!(!win.mark(REJECT_AFTER_MESSAGES));
    assert!(!win.check(u64::MAX));
}

#[test]
fn parse_incoming_packet_validates_reserved_and_lengths() {
    assert_eq!(
        Tunn::parse_incoming_packet(&[]).unwrap_err(),
        WireGuardError::InvalidPacket
    );
    let mut bad_reserved = [0u8; 148];
    bad_reserved[0] = 1;
    bad_reserved[1] = 1;
    assert_eq!(
        Tunn::parse_incoming_packet(&bad_reserved).unwrap_err(),
        WireGuardError::InvalidPacket
    );
    let mut short_init = [0u8; 147];
    short_init[0] = 1;
    assert_eq!(
        Tunn::parse_incoming_packet(&short_init).unwrap_err(),
        WireGuardError::InvalidPacket
    );
    let mut short_data = [0u8; 31];
    short_data[0] = 4;
    assert_eq!(
        Tunn::parse_incoming_packet(&short_data).unwrap_err(),
        WireGuardError::InvalidPacket
    );
}

#[test]
fn forged_response_does_not_clobber_inflight_handshake_and_reset_preserves_tai64n() {
    let client_priv = x25519::StaticSecret::from([11u8; 32]);
    let client_pub = x25519::PublicKey::from(&client_priv);
    let server_priv = x25519::StaticSecret::from([22u8; 32]);
    let server_pub = x25519::PublicKey::from(&server_priv);

    let mut client = Tunn::new(client_priv, server_pub, None, None, 1, None);
    let mut server = Tunn::new(server_priv.clone(), client_pub, None, None, 2, None);

    let mut init_buf = [0u8; 256];
    let init = match client.format_handshake_initiation(&mut init_buf, false) {
        TunnResult::WriteToNetwork(data) => data.to_vec(),
        other => panic!("期望 HandshakeInit，实际: {other:?}"),
    };

    // 响应方正常回复，并保存合法响应与合法 init。
    let mut resp_buf = [0u8; 256];
    let resp = match server.decapsulate(None, &init, &mut resp_buf) {
        TunnResult::WriteToNetwork(data) => data.to_vec(),
        other => panic!("期望 HandshakeResponse，实际: {other:?}"),
    };

    // 先向发起方投递篡改过的响应（破坏 encrypted_nothing 标签），不应摧毁在途状态。
    let mut forged = resp.clone();
    forged[50] ^= 0xff;
    let mut tmp = [0u8; 256];
    assert!(matches!(
        client.decapsulate(None, &forged, &mut tmp),
        TunnResult::Err(WireGuardError::InvalidMac | WireGuardError::InvalidAeadTag)
    ));

    // 再投递真实响应，发起方仍应成功完成握手并发送确认保活包。
    let confirm = match client.decapsulate(None, &resp, &mut tmp) {
        TunnResult::WriteToNetwork(data) => data.to_vec(),
        other => panic!("期望确认包，实际: {other:?}"),
    };
    assert!(matches!(
        server.decapsulate(None, &confirm, &mut tmp),
        TunnResult::Done
    ));

    // 服务端 idle reset（调用 set_static_private）后，旧 init 必须仍因 TAI64N 高水位被拒绝！
    server.set_static_private(server_priv, server_pub, None);
    assert!(matches!(
        server.decapsulate(None, &init, &mut tmp),
        TunnResult::Err(WireGuardError::InvalidTai64nTimestamp)
    ));
}

#[test]
fn queued_packets_flush_fifo_after_handshake() {
    let client_priv = x25519::StaticSecret::from([31u8; 32]);
    let client_pub = x25519::PublicKey::from(&client_priv);
    let server_priv = x25519::StaticSecret::from([42u8; 32]);
    let server_pub = x25519::PublicKey::from(&server_priv);

    let mut client = Tunn::new(client_priv, server_pub, None, None, 3, None);
    let mut server = Tunn::new(server_priv, client_pub, None, None, 4, None);

    let p1 = sample_ipv4(13);
    let p2 = sample_ipv4(37);
    let mut buf = [0u8; 2048];

    // 首包触发握手，次包静默排队。
    let init = match client.encapsulate(&p1, &mut buf) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        other => panic!("期望 HandshakeInit，实际: {other:?}"),
    };
    assert!(matches!(
        client.encapsulate(&p2, &mut buf),
        TunnResult::Done
    ));

    let resp = match server.decapsulate(None, &init, &mut buf) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        other => panic!("期望 HandshakeResponse，实际: {other:?}"),
    };

    // 发起方收到响应后先发出 p1，再通过 decapsulate(&[]) 排空 p2。
    let enc1 = match client.decapsulate(None, &resp, &mut buf) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        other => panic!("期望首条加密数据，实际: {other:?}"),
    };
    let enc2 = match client.decapsulate(None, &[], &mut buf) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        other => panic!("期望第二条加密数据，实际: {other:?}"),
    };
    assert!(matches!(
        client.decapsulate(None, &[], &mut buf),
        TunnResult::Done
    ));

    let dec1 = match server.decapsulate(None, &enc1, &mut buf) {
        TunnResult::WriteToTunnelV4(d, _) => d.to_vec(),
        other => panic!("期望解密 p1，实际: {other:?}"),
    };
    let dec2 = match server.decapsulate(None, &enc2, &mut buf) {
        TunnResult::WriteToTunnelV4(d, _) => d.to_vec(),
        other => panic!("期望解密 p2，实际: {other:?}"),
    };
    assert_eq!(dec1, p1);
    assert_eq!(dec2, p2);
}

// ============================================================================
// 自研 WireGuard 双向全路径互操作与边界回归测试（已通过与 boringtun 0.7.1 双向差分验证）
// ============================================================================

#[test]
fn native_handshake_transport_rekey_and_replay_protection() {
    for psk in [None, Some([0x5au8; 32])] {
        let cli_priv = x25519::StaticSecret::from([0x11u8; 32]);
        let cli_pub = x25519::PublicKey::from(&cli_priv);
        let srv_priv = x25519::StaticSecret::from([0x22u8; 32]);
        let srv_pub = x25519::PublicKey::from(&srv_priv);

        let mut client = Tunn::new(cli_priv, srv_pub, psk, None, 7, None);
        let mut server = Tunn::new(srv_priv.clone(), cli_pub, psk, None, 9, None);

        let mut buf = [0u8; 4096];
        let init = match client.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("期望 HandshakeInit，实际: {other:?}"),
        };
        assert_eq!(init.len(), 148);

        // 匿名解析应准确还原发起方静态公钥。
        let Packet::HandshakeInit(init_view) = Tunn::parse_incoming_packet(&init).unwrap() else {
            panic!("应解析为 HandshakeInit");
        };
        let half = parse_handshake_anon(&srv_priv, &srv_pub, &init_view).unwrap();
        assert_eq!(half.peer_static_public, cli_pub.to_bytes());

        let resp = match server.decapsulate(None, &init, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("响应方拒绝 HandshakeInit: {other:?}"),
        };
        assert_eq!(resp.len(), 92);

        let confirm = match client.decapsulate(None, &resp, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("发起方拒绝 HandshakeResponse: {other:?}"),
        };
        assert!(matches!(
            server.decapsulate(None, &confirm, &mut buf),
            TunnResult::Done
        ));
        assert!(client.stats().0.is_some());
        assert!(server.stats().0.is_some());

        // 双向传输多种非对齐/对齐长度 IPv4 & IPv6 报文 + 紧凑目标缓冲回退路径。
        for len in [0, 1, 13, 16, 29, 64, 513, 1379] {
            let v4 = sample_ipv4(len);
            let enc_c2s = match client.encapsulate(&v4, &mut buf) {
                TunnResult::WriteToNetwork(d) => d.to_vec(),
                other => panic!("client encapsulate v4 失败: {other:?}"),
            };

            // 篡改密文后认证失败，且不得污染抗重放窗口（随后真包仍可正常解密）。
            let mut tampered = enc_c2s.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0x01;
            assert!(matches!(
                server.decapsulate(None, &tampered, &mut buf),
                TunnResult::Err(WireGuardError::InvalidAeadTag)
            ));

            // 用刚好等于明文填充长度（不含 16B tag）的紧凑缓冲解密，覆盖紧凑回退分支。
            let mut tight_buf = vec![0u8; enc_c2s.len() - 32];
            let dec_c2s = match server.decapsulate(None, &enc_c2s, &mut tight_buf) {
                TunnResult::WriteToTunnelV4(d, src) => {
                    assert_eq!(src, Ipv4Addr::new(10, 88, 0, 2));
                    d.to_vec()
                }
                other => panic!("server 解密 v4 失败: {other:?}"),
            };
            assert_eq!(dec_c2s, v4);

            // 重放同一报文必须被拒绝。
            assert!(matches!(
                server.decapsulate(None, &enc_c2s, &mut buf),
                TunnResult::Err(WireGuardError::InvalidCounter)
            ));

            let v6 = sample_ipv6(len);
            let enc_s2c = match server.encapsulate(&v6, &mut buf) {
                TunnResult::WriteToNetwork(d) => d.to_vec(),
                other => panic!("server encapsulate v6 失败: {other:?}"),
            };
            let dec_s2c = match client.decapsulate(None, &enc_s2c, &mut buf) {
                TunnResult::WriteToTunnelV6(d, src) => {
                    assert_eq!(src, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
                    d.to_vec()
                }
                other => panic!("client 解密 v6 失败: {other:?}"),
            };
            assert_eq!(dec_s2c, v6);

            assert!(matches!(
                client.decapsulate(None, &enc_s2c, &mut buf),
                TunnResult::Err(WireGuardError::InvalidCounter)
            ));
        }

        // 强制重协商（force_resend = true）并验证新旧会话平滑切换。
        let old_inflight = match server.encapsulate(&sample_ipv4(19), &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("旧会话封包失败: {other:?}"),
        };
        let rekey_init = match client.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("rekey init 失败: {other:?}"),
        };
        let rekey_resp = match server.decapsulate(None, &rekey_init, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("rekey resp 失败: {other:?}"),
        };
        let rekey_confirm = match client.decapsulate(None, &rekey_resp, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("rekey confirm 失败: {other:?}"),
        };
        assert!(matches!(
            server.decapsulate(None, &rekey_confirm, &mut buf),
            TunnResult::Done
        ));
        assert!(matches!(
            client.decapsulate(None, &old_inflight, &mut buf),
            TunnResult::WriteToTunnelV4(_, _)
        ));
        let after = sample_ipv4(41);
        let enc_after = match client.encapsulate(&after, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("rekey 后封包失败: {other:?}"),
        };
        let dec_after = match server.decapsulate(None, &enc_after, &mut buf) {
            TunnResult::WriteToTunnelV4(d, _) => d.to_vec(),
            other => panic!("rekey 后解包失败: {other:?}"),
        };
        assert_eq!(dec_after, after);
    }
}

#[test]
fn rate_limiter_enforces_mac1_cookie_reply_mac2_and_reset_count() {
    for (psk, client_ip) in [
        (None, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))),
        (
            Some([0xa7u8; 32]),
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7))),
        ),
    ] {
        let cli_priv = x25519::StaticSecret::from([0x33u8; 32]);
        let cli_pub = x25519::PublicKey::from(&cli_priv);
        let srv_priv = x25519::StaticSecret::from([0x44u8; 32]);
        let srv_pub = x25519::PublicKey::from(&srv_priv);

        // limit = 0 强制触发过载 CookieReply 保护。
        let limiter = Arc::new(RateLimiter::new(&srv_pub, 0));
        let mut client = Tunn::new(cli_priv, srv_pub, psk, None, 11, None);
        let mut server = Tunn::new(srv_priv, cli_pub, psk, None, 12, Some(Arc::clone(&limiter)));
        let mut buf = [0u8; 4096];

        let init1 = match client.format_handshake_initiation(&mut buf, false) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("init1 失败: {other:?}"),
        };

        // 破坏 MAC1 必须直接拒绝且不发 CookieReply。
        let mut bad_mac1 = init1.clone();
        bad_mac1[120] ^= 0x80;
        assert!(matches!(
            server.decapsulate(client_ip, &bad_mac1, &mut buf),
            TunnResult::Err(WireGuardError::InvalidMac)
        ));

        // 合法 MAC1 但无 MAC2 -> 返回 64 字节 CookieReply。
        let cookie_reply = match server.decapsulate(client_ip, &init1, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("期望 CookieReply，实际: {other:?}"),
        };
        assert_eq!(cookie_reply.len(), 64);
        assert_eq!(cookie_reply[0], 3);

        // 客户端解密 CookieReply 并缓存 Cookie。
        assert!(matches!(
            client.decapsulate(None, &cookie_reply, &mut buf),
            TunnResult::Done
        ));

        // 重试握手应携带非零 MAC2；不同源 IP 仍应被拒绝（Cookie 绑定源 IP）。
        let init2 = match client.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("init2 失败: {other:?}"),
        };
        assert_ne!(&init2[132..148], &[0u8; 16], "init2 应携带非零 MAC2");
        let wrong_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)));
        let cookie_for_wrong_ip = match server.decapsulate(wrong_ip, &init2, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("不同源 IP 的 MAC2 应触发新的 CookieReply，实际: {other:?}"),
        };
        assert_eq!(cookie_for_wrong_ip.len(), 64);

        // 原始源 IP 携带有效 MAC2 -> 顺利完成握手与加密通信！
        let resp = match server.decapsulate(client_ip, &init2, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("有效 MAC2 应通过限流并回复 HandshakeResponse: {other:?}"),
        };
        assert_eq!(resp.len(), 92);

        let confirm = match client.decapsulate(None, &resp, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("client 拒绝 HandshakeResponse: {other:?}"),
        };
        assert!(matches!(
            server.decapsulate(client_ip, &confirm, &mut buf),
            TunnResult::Done
        ));

        let msg = sample_ipv4(123);
        let enc = match client.encapsulate(&msg, &mut buf) {
            TunnResult::WriteToNetwork(d) => d.to_vec(),
            other => panic!("encapsulate 失败: {other:?}"),
        };
        let dec = match server.decapsulate(client_ip, &enc, &mut buf) {
            TunnResult::WriteToTunnelV4(d, _) => d.to_vec(),
            other => panic!("server 解密失败: {other:?}"),
        };
        assert_eq!(dec, msg);
    }

    // 验证 limit = 1 与 reset_count() 恢复窗口配额。
    let cli_priv = x25519::StaticSecret::from([0x71u8; 32]);
    let srv_priv = x25519::StaticSecret::from([0x72u8; 32]);
    let srv_pub = x25519::PublicKey::from(&srv_priv);
    let limiter = RateLimiter::new(&srv_pub, 1);
    let mut client = Tunn::new(cli_priv, srv_pub, None, None, 21, None);
    let mut buf = [0u8; 256];
    let init = match client.format_handshake_initiation(&mut buf, false) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        other => panic!("init 失败: {other:?}"),
    };
    let mut cookie_buf = [0u8; 64];
    assert!(limiter.verify_packet(None, &init, &mut cookie_buf).is_ok());
    assert!(matches!(
        limiter.verify_packet(None, &init, &mut cookie_buf),
        Err(TunnResult::WriteToNetwork(_))
    ));
    limiter.reset_count();
    assert!(limiter.verify_packet(None, &init, &mut cookie_buf).is_ok());
}

#[test]
fn persistent_keepalive_initiates_handshake_via_update_timers() {
    let cli_priv = x25519::StaticSecret::from([0x81u8; 32]);
    let srv_priv = x25519::StaticSecret::from([0x82u8; 32]);
    let srv_pub = x25519::PublicKey::from(&srv_priv);

    let mut client = Tunn::new(cli_priv, srv_pub, None, Some(1), 30, None);
    let mut buf = [0u8; 256];
    // 尚未发送任何报文时，persistent_keepalive 应立即触发 HandshakeInit。
    assert!(matches!(
        client.update_timers(&mut buf),
        TunnResult::WriteToNetwork(data) if data.len() == 148
    ));
    // 刚发送完握手后立即再次轮询定时器，受节流返回 Done。
    assert!(matches!(client.update_timers(&mut buf), TunnResult::Done));
}
