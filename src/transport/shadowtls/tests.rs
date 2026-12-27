use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

// `DuplexStream` 已在 `dubhe-core` 中实现 `DetourStream`。

fn user(name: &str, password: &str) -> User {
    User {
        name: name.to_owned(),
        password: password.as_bytes().to_vec(),
        key: Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes()),
    }
}

fn build_client_hello(password: &str) -> Vec<u8> {
    // ClientHello 记录：5 字节记录头 + 1 字节握手类型 + 3 字节长度
    // + 2 字节版本 + 32 字节随机 + session_id 长度与 32 字节内容。
    let mut frame = vec![0u8; CLIENT_HELLO_MIN_LEN + 4];
    frame[0] = TLS_RECORD_HANDSHAKE;
    frame[1] = 3;
    frame[2] = 1;
    let body = u16::try_from(frame.len() - TLS_HEADER_SIZE).unwrap();
    frame[3..5].copy_from_slice(&body.to_be_bytes());
    frame[5] = TLS_HANDSHAKE_CLIENT_HELLO;
    let handshake_len = u16::try_from(frame.len() - 9).unwrap().to_be_bytes();
    frame[6] = 0;
    frame[7] = handshake_len[0];
    frame[8] = handshake_len[1];
    frame[9] = 3;
    frame[10] = 3;
    frame[SESSION_ID_LENGTH_INDEX] = TLS_SESSION_ID_SIZE as u8;
    let mut context = HmacContext::with_key(&Key::new(
        HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        password.as_bytes(),
    ));
    context.update(&frame[TLS_HEADER_SIZE..CLIENT_HELLO_HMAC_INDEX]);
    context.update(&[0, 0, 0, 0]);
    context.update(&frame[CLIENT_HELLO_HMAC_INDEX + HMAC_SIZE..]);
    let tag = context.sign();
    frame[CLIENT_HELLO_HMAC_INDEX..CLIENT_HELLO_HMAC_INDEX + HMAC_SIZE]
        .copy_from_slice(&tag.as_ref()[..HMAC_SIZE]);
    frame
}

fn build_server_hello(random: [u8; TLS_RANDOM_SIZE], version: Option<u16>) -> Vec<u8> {
    // TLS 1.2 外观的 ServerHello：无 session_id、单套件、单压缩方法。
    let mut frame = vec![0u8; SESSION_ID_LENGTH_INDEX + 1 + 3];
    frame[0] = TLS_RECORD_HANDSHAKE;
    frame[1] = 3;
    frame[2] = 3;
    frame[5] = TLS_HANDSHAKE_SERVER_HELLO;
    frame[SERVER_RANDOM_INDEX..SERVER_RANDOM_INDEX + TLS_RANDOM_SIZE].copy_from_slice(&random);
    frame[SESSION_ID_LENGTH_INDEX] = 0;
    let extension_len = if version.is_some() { 6u16 } else { 0 };
    frame.extend_from_slice(&extension_len.to_be_bytes());
    if let Some(version) = version {
        frame.extend_from_slice(&43u16.to_be_bytes());
        frame.extend_from_slice(&2u16.to_be_bytes());
        frame.extend_from_slice(&version.to_be_bytes());
    }
    let body = u16::try_from(frame.len() - TLS_HEADER_SIZE).unwrap();
    frame[3..5].copy_from_slice(&body.to_be_bytes());
    frame
}

fn prepared_for(wildcard: WildcardSni, mapping: &[(&str, &str, u16)]) -> Prepared {
    Prepared {
        tag: "shadowtls".into(),
        users: vec![user("alice", "secret")],
        handshake: Target {
            host: crate::session::Host::Domain("default.test".into()),
            port: 443,
        },
        handshake_for_server_name: mapping
            .iter()
            .map(|(name, host, port)| {
                (
                    (*name).to_owned(),
                    Target {
                        host: crate::session::Host::Domain((*host).to_owned()),
                        port: *port,
                    },
                )
            })
            .collect(),
        strict_mode: true,
        wildcard_sni: wildcard,
    }
}

#[test]
fn handshake_target_prefers_mapping_then_wildcard_mode() {
    let default = Target {
        host: crate::session::Host::Domain("default.test".into()),
        port: 443,
    };
    let off = prepared_for(
        WildcardSni::Off,
        &[("mapped.test", "mapped.internal", 8443)],
    );
    assert_eq!(handshake_target(&off, None, true), default);
    assert_eq!(handshake_target(&off, Some("other.test"), true), default);
    assert_eq!(
        handshake_target(&off, Some("mapped.test"), false),
        Target {
            host: crate::session::Host::Domain("mapped.internal".into()),
            port: 8443
        }
    );

    let authed = prepared_for(WildcardSni::Authed, &[]);
    assert_eq!(
        handshake_target(&authed, Some("sni.test"), true),
        Target {
            host: crate::session::Host::Domain("sni.test".into()),
            port: 443
        }
    );
    assert_eq!(handshake_target(&authed, Some("sni.test"), false), default);
    assert_eq!(handshake_target(&authed, None, true), default);

    let all = prepared_for(WildcardSni::All, &[]);
    for authenticated in [false, true] {
        assert_eq!(
            handshake_target(&all, Some("sni.test"), authenticated),
            Target {
                host: crate::session::Host::Domain("sni.test".into()),
                port: 443
            }
        );
    }
    assert_eq!(handshake_target(&all, None, true), default);
}

#[test]
fn client_hello_hmac_matches_only_the_configured_password() {
    let users = vec![user("alice", "secret"), user("bob", "other-secret")];
    assert_eq!(
        verify_client_hello(&build_client_hello("secret"), &users),
        Some(0)
    );
    assert_eq!(
        verify_client_hello(&build_client_hello("other-secret"), &users),
        Some(1)
    );
    assert_eq!(
        verify_client_hello(&build_client_hello("unknown"), &users),
        None
    );
    // 破坏 session_id 末 4 字节后必须拒绝。
    let mut frame = build_client_hello("secret");
    frame[CLIENT_HELLO_HMAC_INDEX] ^= 0xff;
    assert_eq!(verify_client_hello(&frame, &users), None);
}

#[test]
fn server_hello_extracts_random_and_detects_tls13() {
    let random = [9u8; TLS_RANDOM_SIZE];
    let frame = build_server_hello(random, Some(0x0304));
    assert_eq!(extract_server_random(&frame), Some(random));
    assert!(server_hello_supports_tls13(&frame));

    let old = build_server_hello([1u8; TLS_RANDOM_SIZE], None);
    assert_eq!(extract_server_random(&old), Some([1u8; TLS_RANDOM_SIZE]));
    assert!(!server_hello_supports_tls13(&old));
    assert!(!server_hello_supports_tls13(&[0u8; 10]));
}

#[tokio::test]
async fn verified_stream_reads_and_writes_authenticated_records() {
    let (mut peer, server) = duplex(4096);
    let password = b"shadowtls-test-password";
    let key = Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, password);
    let server_random = b"0123456789abcdef0123456789abcdef";

    let mut read_state = HmacContext::with_key(&key);
    read_state.update(server_random);
    read_state.update(b"C");
    let mut write_state = HmacContext::with_key(&key);
    write_state.update(server_random);
    write_state.update(b"S");

    // 模拟握手期已消费的首个合法客户端记录。
    let mut first_state = read_state.clone();
    first_state.update(b"first");
    let first_tag = first_state.clone().sign();
    read_state.update(b"first");
    read_state.update(&first_tag.as_ref()[..HMAC_SIZE]);
    let mut verified = Verified::new(server, read_state, write_state, b"first".to_vec());

    let mut first = [0u8; 5];
    tokio::io::AsyncReadExt::read_exact(&mut verified, &mut first)
        .await
        .unwrap();
    assert_eq!(&first, b"first");

    // 客户端方向的下一记录沿用同一 HMAC 链。
    let mut peer_state = HmacContext::with_key(&key);
    peer_state.update(server_random);
    peer_state.update(b"C");
    peer_state.update(b"first");
    peer_state.update(&first_tag.as_ref()[..HMAC_SIZE]);
    let payload = b"second";
    let mut check = peer_state.clone();
    check.update(payload);
    let tag = check.sign();
    let mut record = vec![TLS_RECORD_APPLICATION_DATA, 3, 3];
    record.extend_from_slice(
        &u16::try_from(payload.len() + HMAC_SIZE)
            .unwrap()
            .to_be_bytes(),
    );
    record.extend_from_slice(&tag.as_ref()[..HMAC_SIZE]);
    record.extend_from_slice(payload);
    peer.write_all(&record).await.unwrap();

    let mut second = [0u8; 6];
    tokio::io::AsyncReadExt::read_exact(&mut verified, &mut second)
        .await
        .unwrap();
    assert_eq!(&second, b"second");

    // 服务端写方向独立链：先 payload 再补自身前 4 字节 HMAC。
    verified.write_all(b"reply").await.unwrap();
    let mut written = vec![0u8; TLS_HMAC_HEADER_SIZE + 5];
    peer.read_exact(&mut written).await.unwrap();
    assert_eq!(
        &written[..5],
        &[TLS_RECORD_APPLICATION_DATA, 3, 3, 0, 9][..]
    );
    let mut expected = HmacContext::with_key(&key);
    expected.update(server_random);
    expected.update(b"S");
    expected.update(b"reply");
    let expected_tag = expected.sign();
    assert_eq!(&written[5..9], &expected_tag.as_ref()[..HMAC_SIZE]);
    assert_eq!(&written[9..], b"reply");
}

#[tokio::test]
async fn verified_stream_rejects_tampered_records() {
    let (mut peer, server) = duplex(4096);
    let key = Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, b"pw");
    let mut read_state = HmacContext::with_key(&key);
    read_state.update(b"sr");
    read_state.update(b"C");
    let mut write_state = HmacContext::with_key(&key);
    write_state.update(b"sr");
    write_state.update(b"S");
    let mut verified = Verified::new(server, read_state, write_state, Vec::new());

    let mut record = vec![TLS_RECORD_APPLICATION_DATA, 3, 3];
    record.extend_from_slice(&4u16.to_be_bytes());
    record.extend_from_slice(&[0, 0, 0, 0]);
    peer.write_all(&record).await.unwrap();
    let mut buf = [0u8; 1];
    let error = tokio::io::AsyncReadExt::read_exact(&mut verified, &mut buf)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn verified_stream_handles_fragmented_pending_record_reads() {
    struct SlowByteReader {
        data: Vec<u8>,
        pos: usize,
        yield_next: bool,
    }
    impl AsyncRead for SlowByteReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos >= self.data.len() {
                return Poll::Ready(Ok(()));
            }
            if self.yield_next {
                self.yield_next = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.yield_next = true;
            buf.put_slice(&[self.data[self.pos]]);
            self.pos += 1;
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for SlowByteReader {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let key = Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, b"pw");
    let server_random = b"server-random-32-bytes-012345678";
    let mut read_state = HmacContext::with_key(&key);
    read_state.update(server_random);
    read_state.update(b"C");
    let mut write_state = HmacContext::with_key(&key);
    write_state.update(server_random);
    write_state.update(b"S");

    let payload = b"fragmented-shadowtls-record-payload";
    let mut signer = read_state.clone();
    signer.update(payload);
    let tag = signer.sign();
    let mut wire = vec![TLS_RECORD_APPLICATION_DATA, 3, 3];
    wire.extend_from_slice(&((HMAC_SIZE + payload.len()) as u16).to_be_bytes());
    wire.extend_from_slice(&tag.as_ref()[..HMAC_SIZE]);
    wire.extend_from_slice(payload);

    let reader = SlowByteReader {
        data: wire,
        pos: 0,
        yield_next: true,
    };
    let mut verified = Verified::new(reader, read_state, write_state, Vec::new());
    let mut out = vec![0u8; payload.len()];
    tokio::io::AsyncReadExt::read_exact(&mut verified, &mut out)
        .await
        .unwrap();
    assert_eq!(out, payload);
}
