use super::*;
use crate::transport::shadowtls::{
    HMAC_SIZE, MAX_WRITE_RECORD, TLS_HANDSHAKE_SERVER_HELLO, TLS_HEADER_SIZE, TLS_RANDOM_SIZE,
    TLS_RECORD_ALERT, TLS_RECORD_APPLICATION_DATA, TLS_RECORD_HANDSHAKE,
};
use aws_lc_rs::hmac::{Context as HmacContext, Key, sign as hmac_sign};
use std::{io, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

fn password_key(password: &[u8]) -> Key {
    Key::new(HMAC_SHA1_FOR_LEGACY_USE_ONLY, password)
}

fn zero_hello(session_id_len: u8, extra: usize) -> Vec<u8> {
    // 4 字节握手头 + 2 字节版本 + 32 字节 random + 1 字节 SID 长度 + 32 字节 SID。
    let mut hello = vec![0u8; CLIENT_HELLO_MIN_LEN + extra];
    hello[0] = 1;
    let handshake_len = u16::try_from(hello.len() - 4).unwrap();
    hello[1..3].copy_from_slice(&handshake_len.to_be_bytes());
    hello[4] = 3;
    hello[5] = 3;
    for (index, byte) in hello[6..SESSION_ID_LENGTH_INDEX].iter_mut().enumerate() {
        *byte = 0x11u8.wrapping_add(index as u8);
    }
    hello[SESSION_ID_LENGTH_INDEX] = session_id_len;
    for (index, byte) in hello[SESSION_ID_START + SESSION_ID_SIZE..]
        .iter_mut()
        .enumerate()
    {
        *byte = 0x80u8.wrapping_add(index as u8);
    }
    hello
}

fn server_hello(random: [u8; TLS_RANDOM_SIZE], tls13: bool) -> Vec<u8> {
    let extension_len = if tls13 { 6usize } else { 0 };
    let total = 49 + extension_len;
    let mut frame = vec![0u8; total];
    frame[0] = TLS_RECORD_HANDSHAKE;
    frame[1] = 3;
    frame[2] = 3;
    let record_len = u16::try_from(total - TLS_HEADER_SIZE).unwrap();
    frame[3..5].copy_from_slice(&record_len.to_be_bytes());
    frame[5] = TLS_HANDSHAKE_SERVER_HELLO;
    let handshake_len = u32::try_from(total - 9).unwrap();
    frame[6..9].copy_from_slice(&handshake_len.to_be_bytes()[1..]);
    frame[9] = 3;
    frame[10] = 3;
    frame[11..43].copy_from_slice(&random);
    frame[43] = 0;
    if tls13 {
        frame[47..49].copy_from_slice(&6u16.to_be_bytes());
        frame[49..51].copy_from_slice(&43u16.to_be_bytes());
        frame[51..53].copy_from_slice(&2u16.to_be_bytes());
        frame[53..55].copy_from_slice(&0x0304u16.to_be_bytes());
    }
    frame
}

fn application_record(payload: &[u8], tag: &[u8]) -> Vec<u8> {
    let mut record = vec![TLS_RECORD_APPLICATION_DATA, 3, 3];
    let length = u16::try_from(payload.len() + tag.len()).unwrap();
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(tag);
    record.extend_from_slice(payload);
    record
}

fn shadow_wire(payload: &[u8], server_random: &[u8; TLS_RANDOM_SIZE], password: &[u8]) -> Vec<u8> {
    let mut wire = payload.to_vec();
    xor(&mut wire, &kdf(password, server_random));
    wire
}

fn client_verified(
    capacity: usize,
    key: &Key,
    server_random: [u8; TLS_RANDOM_SIZE],
    hmac_ignore: Option<HmacContext>,
) -> (DuplexStream, ClientVerified<DuplexStream>) {
    let (peer, inner) = duplex(capacity);
    (
        peer,
        ClientVerified::new(inner, key.clone(), server_random, hmac_ignore),
    )
}

fn read_chain(key: &Key, server_random: &[u8; TLS_RANDOM_SIZE]) -> HmacContext {
    let mut chain = HmacContext::with_key(key);
    chain.update(server_random);
    chain.update(b"S");
    chain
}

fn write_chain(key: &Key, server_random: &[u8; TLS_RANDOM_SIZE]) -> HmacContext {
    let mut chain = HmacContext::with_key(key);
    chain.update(server_random);
    chain.update(b"C");
    chain
}

async fn read_wire_record<R: AsyncRead + Unpin>(reader: &mut R) -> (Vec<u8>, Vec<u8>) {
    let mut header = [0u8; TLS_HEADER_SIZE];
    reader.read_exact(&mut header).await.unwrap();
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).await.unwrap();
    (header.to_vec(), body)
}

#[test]
fn sid_builder_matches_manual_hmac_and_rejects_bad_shape() {
    let password = b"shadowtls-client-password";
    let builder = SidBuilder::new(Arc::from(&password[..]));
    let hello = zero_hello(32, 7);

    let sid = builder.sid_for(&hello).unwrap();
    assert!(
        sid[..SESSION_ID_SIZE - HMAC_SIZE]
            .iter()
            .any(|byte| *byte != 0),
        "28 字节随机部分不得全零"
    );

    let mut input = Vec::new();
    input.extend_from_slice(&hello[..SESSION_ID_START]);
    input.extend_from_slice(&sid[..SESSION_ID_SIZE - HMAC_SIZE]);
    input.extend_from_slice(&[0u8; HMAC_SIZE]);
    input.extend_from_slice(&hello[SESSION_ID_START + SESSION_ID_SIZE..]);
    let expected = hmac_sign(&password_key(password), &input);
    assert_eq!(
        &sid[SESSION_ID_SIZE - HMAC_SIZE..],
        &expected.as_ref()[..HMAC_SIZE]
    );

    let mut short = zero_hello(32, 0);
    short.truncate(CLIENT_HELLO_MIN_LEN - 1);
    assert!(builder.sid_for(&short).is_err());
    assert!(builder.sid_for(&zero_hello(31, 7)).is_err());
    assert!(builder.sid_for(&zero_hello(32, 0)).is_ok());
}

#[tokio::test]
async fn shadow_stream_seeds_once_and_unwraps_application_data() {
    let (mut peer, inner) = duplex(65536);
    let password: Arc<[u8]> = Arc::from(&b"stream-password"[..]);
    let mut stream = ShadowTlsStream::new(inner, password.clone());
    let server_random = [0x42u8; TLS_RANDOM_SIZE];
    let hello = server_hello(server_random, true);
    peer.write_all(&hello).await.unwrap();
    let mut passthrough = vec![0u8; hello.len()];
    stream.read_exact(&mut passthrough).await.unwrap();
    assert_eq!(passthrough, hello);

    let mut chain = HmacContext::with_key(&password_key(&password));
    chain.update(&server_random);
    let plaintext = b"encrypted-tls-record";
    let wire = shadow_wire(plaintext, &server_random, &password);
    let mut check = chain.clone();
    check.update(&wire);
    let tag = check.sign();
    chain.update(&wire);
    let record = application_record(&wire, &tag.as_ref()[..HMAC_SIZE]);
    peer.write_all(&record).await.unwrap();
    let mut output = vec![0u8; TLS_HEADER_SIZE + plaintext.len()];
    stream.read_exact(&mut output).await.unwrap();
    assert_eq!(
        &output[..TLS_HEADER_SIZE],
        &[
            TLS_RECORD_APPLICATION_DATA,
            3,
            3,
            u16::try_from(plaintext.len()).unwrap().to_be_bytes()[0],
            u16::try_from(plaintext.len()).unwrap().to_be_bytes()[1],
        ]
    );
    assert_eq!(&output[TLS_HEADER_SIZE..], plaintext);

    // 第二个 ServerHello（例如 HRR 后的真实 ServerHello）不得重置读取链。
    let second_hello = server_hello([0x24u8; TLS_RANDOM_SIZE], true);
    peer.write_all(&second_hello).await.unwrap();
    let mut passthrough = vec![0u8; second_hello.len()];
    stream.read_exact(&mut passthrough).await.unwrap();
    assert_eq!(passthrough, second_hello);

    let second_plaintext = b"second-payload";
    let second_wire = shadow_wire(second_plaintext, &server_random, &password);
    let mut check = chain.clone();
    check.update(&second_wire);
    let second_tag = check.sign();
    let second_record = application_record(&second_wire, &second_tag.as_ref()[..HMAC_SIZE]);
    peer.write_all(&second_record).await.unwrap();
    let mut output = vec![0u8; TLS_HEADER_SIZE + second_plaintext.len()];
    stream.read_exact(&mut output).await.unwrap();
    assert_eq!(&output[TLS_HEADER_SIZE..], second_plaintext);

    let (_inner, state) = stream.finish().unwrap();
    assert!(state.is_tls13);
    assert!(state.authorized);
    assert_eq!(state.server_random, Some(server_random));
    assert!(state.read_hmac.is_some());
}

#[tokio::test]
async fn shadow_stream_rejects_tampered_application_data() {
    let (mut peer, inner) = duplex(4096);
    let password: Arc<[u8]> = Arc::from(&b"pw"[..]);
    let mut stream = ShadowTlsStream::new(inner, password.clone());
    let server_random = [0x11u8; TLS_RANDOM_SIZE];
    let hello = server_hello(server_random, true);
    peer.write_all(&hello).await.unwrap();
    let mut passthrough = vec![0u8; hello.len()];
    stream.read_exact(&mut passthrough).await.unwrap();

    let wire = shadow_wire(b"data", &server_random, &password);
    let record = application_record(&wire, &[0u8; HMAC_SIZE]);
    peer.write_all(&record).await.unwrap();
    let mut output = [0u8; 1];
    let error = stream.read_exact(&mut output).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[tokio::test]
async fn tls12_server_hello_is_rejected_after_wrapper_auth() {
    let (mut peer, inner) = duplex(4096);
    let password: Arc<[u8]> = Arc::from(&b"pw"[..]);
    let mut stream = ShadowTlsStream::new(inner, password);
    let hello = server_hello([0x31u8; TLS_RANDOM_SIZE], false);
    peer.write_all(&hello).await.unwrap();
    let mut passthrough = vec![0u8; hello.len()];
    stream.read_exact(&mut passthrough).await.unwrap();
    let (_inner, state) = stream.finish().unwrap();
    // streamWrapper 在非 TLS 1.3 ServerHello 上会把 authorized 置真，
    // 但客户端策略仍必须拒绝 TLS 1.2 外层。
    assert!(!state.is_tls13);
    assert!(state.authorized);
    let error = take_authenticated(state).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);

    let unauthorized = HandshakeState {
        read_hmac: None,
        server_random: Some([0u8; TLS_RANDOM_SIZE]),
        is_tls13: true,
        authorized: false,
    };
    let error = take_authenticated(unauthorized).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn verified_read_uses_read_chain() {
    let key = password_key(b"verified-password");
    let server_random = [0x5Au8; TLS_RANDOM_SIZE];
    let (mut peer, mut verified) = client_verified(8192, &key, server_random, None);
    let mut chain = read_chain(&key, &server_random);

    let first = b"first";
    let mut check = chain.clone();
    check.update(first);
    let first_tag = check.sign();
    chain.update(first);
    chain.update(&first_tag.as_ref()[..HMAC_SIZE]);
    peer.write_all(&application_record(first, &first_tag.as_ref()[..HMAC_SIZE]))
        .await
        .unwrap();
    let mut got = vec![0u8; first.len()];
    verified.read_exact(&mut got).await.unwrap();
    assert_eq!(&got[..], &first[..]);

    let second = b"second-record";
    let mut check = chain.clone();
    check.update(second);
    let second_tag = check.sign();
    peer.write_all(&application_record(
        second,
        &second_tag.as_ref()[..HMAC_SIZE],
    ))
    .await
    .unwrap();
    let mut got = vec![0u8; second.len()];
    verified.read_exact(&mut got).await.unwrap();
    assert_eq!(&got[..], &second[..]);
}

#[tokio::test]
async fn verified_ignores_consecutive_old_chain_records() {
    let key = password_key(b"ignore-password");
    let server_random = [0x77u8; TLS_RANDOM_SIZE];
    let mut ignore = HmacContext::with_key(&key);
    ignore.update(&server_random);
    let (mut peer, mut verified) = client_verified(8192, &key, server_random, Some(ignore));
    let mut chain = read_chain(&key, &server_random);
    let mut stale_chain = HmacContext::with_key(&key);
    stale_chain.update(&server_random);

    // 两张连续的握手期残留记录（例如 TLS 1.3 NewSessionTicket）都必须
    // 由旧链丢弃，旧链跨记录继续推进，不能只丢第一张。
    let stale_first = b"handshake-record-1";
    stale_chain.update(stale_first);
    let stale_first_tag = stale_chain.clone().sign();
    let stale_second = b"handshake-record-2";
    stale_chain.update(stale_second);
    let stale_second_tag = stale_chain.sign();
    let fresh = b"post-auth";
    let mut check = chain.clone();
    check.update(fresh);
    let fresh_tag = check.sign();
    chain.update(fresh);
    chain.update(&fresh_tag.as_ref()[..HMAC_SIZE]);

    peer.write_all(&application_record(
        stale_first,
        &stale_first_tag.as_ref()[..HMAC_SIZE],
    ))
    .await
    .unwrap();
    peer.write_all(&application_record(
        stale_second,
        &stale_second_tag.as_ref()[..HMAC_SIZE],
    ))
    .await
    .unwrap();
    peer.write_all(&application_record(fresh, &fresh_tag.as_ref()[..HMAC_SIZE]))
        .await
        .unwrap();
    let mut got = vec![0u8; fresh.len()];
    verified.read_exact(&mut got).await.unwrap();
    assert_eq!(&got[..], &fresh[..]);
}

#[tokio::test]
async fn verified_write_uses_write_chain_and_chunks_at_16k() {
    let key = password_key(b"write-password");
    let server_random = [0x19u8; TLS_RANDOM_SIZE];
    let (mut peer, mut verified) = client_verified(131072, &key, server_random, None);
    let mut chain = write_chain(&key, &server_random);

    verified.write_all(b"reply").await.unwrap();
    let (header, body) = read_wire_record(&mut peer).await;
    assert_eq!(&header, &[TLS_RECORD_APPLICATION_DATA, 3, 3, 0, 9]);
    let mut check = chain.clone();
    check.update(b"reply");
    let tag = check.sign();
    assert_eq!(&body[..HMAC_SIZE], &tag.as_ref()[..HMAC_SIZE]);
    assert_eq!(&body[HMAC_SIZE..], b"reply");
    chain.update(b"reply");
    chain.update(&tag.as_ref()[..HMAC_SIZE]);

    verified.write_all(b"next").await.unwrap();
    let (header, body) = read_wire_record(&mut peer).await;
    assert_eq!(&header, &[TLS_RECORD_APPLICATION_DATA, 3, 3, 0, 8]);
    let mut check = chain.clone();
    check.update(b"next");
    let tag = check.sign();
    assert_eq!(&body[..HMAC_SIZE], &tag.as_ref()[..HMAC_SIZE]);
    assert_eq!(&body[HMAC_SIZE..], b"next");
    chain.update(b"next");
    chain.update(&tag.as_ref()[..HMAC_SIZE]);

    // 大段写入必须拆成 16384 字节的记录，且链跨记录推进。
    let data = vec![0xA5u8; 20_000];
    verified.write_all(&data).await.unwrap();
    let mut expected = chain;
    let mut check = expected.clone();
    check.update(&data[..MAX_WRITE_RECORD]);
    let first_tag = check.sign();
    expected.update(&data[..MAX_WRITE_RECORD]);
    expected.update(&first_tag.as_ref()[..HMAC_SIZE]);
    let (first_header, first_body) = read_wire_record(&mut peer).await;
    assert_eq!(
        &first_header,
        &[
            TLS_RECORD_APPLICATION_DATA,
            3,
            3,
            u16::try_from(MAX_WRITE_RECORD + HMAC_SIZE)
                .unwrap()
                .to_be_bytes()[0],
            u16::try_from(MAX_WRITE_RECORD + HMAC_SIZE)
                .unwrap()
                .to_be_bytes()[1],
        ]
    );
    assert_eq!(&first_body[..HMAC_SIZE], &first_tag.as_ref()[..HMAC_SIZE]);
    assert_eq!(&first_body[HMAC_SIZE..], &data[..MAX_WRITE_RECORD]);

    let rest = &data[MAX_WRITE_RECORD..];
    let mut check = expected.clone();
    check.update(rest);
    let second_tag = check.sign();
    let (second_header, second_body) = read_wire_record(&mut peer).await;
    assert_eq!(
        &second_header,
        &[
            TLS_RECORD_APPLICATION_DATA,
            3,
            3,
            u16::try_from(rest.len() + HMAC_SIZE).unwrap().to_be_bytes()[0],
            u16::try_from(rest.len() + HMAC_SIZE).unwrap().to_be_bytes()[1],
        ]
    );
    assert_eq!(&second_body[..HMAC_SIZE], &second_tag.as_ref()[..HMAC_SIZE]);
    assert_eq!(&second_body[HMAC_SIZE..], rest);
}

#[tokio::test]
async fn verified_rejects_bad_tag_type_and_alert() {
    let key = password_key(b"error-password");
    let server_random = [0x66u8; TLS_RANDOM_SIZE];

    // 坏 tag。
    let (mut peer, mut verified) = client_verified(4096, &key, server_random, None);
    let mut record = application_record(b"x", &[0u8; HMAC_SIZE]);
    record[TLS_HEADER_SIZE] ^= 0xff;
    peer.write_all(&record).await.unwrap();
    let mut output = [0u8; 1];
    let error = verified.read_exact(&mut output).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);

    // 非 application_data 的明文记录。
    let (mut peer, mut verified) = client_verified(4096, &key, server_random, None);
    peer.write_all(&[TLS_RECORD_HANDSHAKE, 3, 3, 0, HMAC_SIZE as u8, 0, 0, 0, 0])
        .await
        .unwrap();
    let error = verified.read_exact(&mut output).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);

    // alert 不能被当作正常 EOF。
    let (mut peer, mut verified) = client_verified(4096, &key, server_random, None);
    peer.write_all(&[TLS_RECORD_ALERT, 3, 3, 0, 2, 1, 0])
        .await
        .unwrap();
    let error = verified.read_exact(&mut output).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
}

#[test]
fn client_password_bounds_and_debug_redaction() {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let tls = Arc::new(ClientTls {
        config: Arc::new(config),
        server_name: crate::tls::parse_server_name("example.com").unwrap(),
    });
    assert!(ShadowTlsClient::new("", tls.clone()).is_err());
    assert!(ShadowTlsClient::new(&"a".repeat(4097), tls.clone()).is_err());
    let client = ShadowTlsClient::new("super-secret", tls).unwrap();
    assert!(!format!("{client:?}").contains("super-secret"));
}
