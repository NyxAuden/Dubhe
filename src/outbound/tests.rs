use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::config::OutboundKind;

fn proxy(kind: OutboundKind, credentials: Option<(&str, &str)>) -> ProxyOutbound {
    let credentials =
        credentials.map(|(user, password)| (Arc::<str>::from(user), Arc::<str>::from(password)));
    let driver: Arc<dyn crate::plugin::OutboundDriver> = match kind {
        OutboundKind::Socks5 => Arc::new(drivers::Socks5Driver { credentials }),
        OutboundKind::Http => Arc::new(drivers::HttpDriver { credentials }),
        _ => Arc::new(drivers::VlessDriver {
            uuid: None,
            flow: crate::config::VlessFlow::None,
            encryption: None,
        }),
    };
    ProxyOutbound {
        kind,
        endpoint: "127.0.0.1:1080"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
        transport: None,
        xhttp_download: None,
        #[cfg(feature = "transport-kcp")]
        kcp: None,
        #[cfg(feature = "quic")]
        quic: None,
        tls: None,
        tls_connector: None,
        reality: None,
        via: None,
        driver,
    }
}

#[tokio::test]
async fn skip_prefix_discards_fixed_response_header_before_body() {
    let (mut peer, inner) = tokio::io::duplex(64);
    let mut wire = vec![0x5au8; 38];
    wire.push(b'Z');
    peer.write_all(&wire).await.unwrap();
    let mut stream = SkipPrefix::new(inner, 38);
    let mut output = [0u8; 1];
    stream.read_exact(&mut output).await.unwrap();
    assert_eq!(&output, b"Z");

    let (mut peer, inner) = tokio::io::duplex(16);
    peer.write_all(&[0u8; 4]).await.unwrap();
    drop(peer);
    let mut stream = SkipPrefix::new(inner, 38);
    let error = stream.read_exact(&mut output).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn vless_response_header_is_consumed_lazily_and_addons_are_skipped() {
    let (mut peer, inner) = tokio::io::duplex(64);
    peer.write_all(&[0, 2, b'a', b'b', b'X']).await.unwrap();
    let mut stream = VlessResponse::new(inner);
    let mut output = [0u8; 1];
    stream.read_exact(&mut output).await.unwrap();
    assert_eq!(&output, b"X");

    let (mut peer, inner) = tokio::io::duplex(64);
    peer.write_all(&[1, 0]).await.unwrap();
    let mut stream = VlessResponse::new(inner);
    let error = stream.read_exact(&mut output).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

fn target(host: Host, port: u16) -> Target {
    Target { host, port }
}

#[test]
fn socks5_request_encodes_domain_and_port() {
    let request = socks5_request(&target(Host::Domain("example.com".into()), 443)).unwrap();
    assert_eq!(&request[..5], &[0x05, 0x01, 0x00, 0x03, 11]);
    assert_eq!(&request[5..16], b"example.com");
    assert_eq!(&request[16..], &[0x01, 0xbb]);
}

#[test]
fn socks5_request_encodes_ipv6() {
    let request = socks5_request(&target(Host::Ip("2001:db8::1".parse().unwrap()), 53)).unwrap();
    assert_eq!(&request[..4], &[0x05, 0x01, 0x00, 0x04]);
    assert_eq!(request.len(), 4 + 16 + 2);
}

#[test]
fn socks5_udp_datagram_round_trips_domain_and_ip() {
    for target in [
        Target {
            host: Host::Domain("example.com".into()),
            port: 53,
        },
        Target {
            host: Host::Ip("192.0.2.1".parse().unwrap()),
            port: 443,
        },
        Target {
            host: Host::Ip("2001:db8::1".parse().unwrap()),
            port: 8443,
        },
    ] {
        let datagram = socks5_udp_encode(&target, b"payload").unwrap();
        assert_eq!(&datagram[..3], &[0x00, 0x00, 0x00], "RSV/FRAG 固定为 0");
        let (parsed, payload) = socks5_udp_parse(&datagram).unwrap();
        assert_eq!(parsed, target);
        assert_eq!(payload, b"payload");
    }
}

#[test]
fn socks5_udp_parse_rejects_fragments_and_truncation() {
    let target = Target {
        host: Host::Ip("192.0.2.1".parse().unwrap()),
        port: 53,
    };
    let mut datagram = socks5_udp_encode(&target, b"x").unwrap();
    datagram[2] = 0x01;
    assert!(socks5_udp_parse(&datagram).is_none(), "分片必须丢弃");
    assert!(socks5_udp_parse(&datagram[..6]).is_none(), "截断必须丢弃");
}

#[test]
fn http_authority_brackets_ipv6() {
    let value = authority(&target(Host::Ip("2001:db8::1".parse().unwrap()), 443));
    assert_eq!(value, "[2001:db8::1]:443");
}

#[tokio::test]
async fn socks5_handshake_completes_and_keeps_stream_usable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05, 0x00]).await.unwrap();
        let mut request = [0u8; 10];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[..4], &[0x05, 0x01, 0x00, 0x01]);
        // 跳过 BND.ADDR/BND.PORT。
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        stream.write_all(b"proxy-payload").await.unwrap();
    });
    let mut stream = TcpStream::connect(address).await.unwrap();
    socks5_connect(
        &mut stream,
        &proxy(OutboundKind::Socks5, None),
        &target(Host::Ip("192.0.2.1".parse().unwrap()), 80),
    )
    .await
    .unwrap();
    let mut payload = [0u8; 13];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"proxy-payload");
    server.await.unwrap();
}

#[tokio::test]
async fn http_connect_sends_basic_auth_and_accepts_success() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8(head).unwrap();
        assert!(head.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(head.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        stream.write_all(b"tunneled").await.unwrap();
    });
    let mut stream = TcpStream::connect(address).await.unwrap();
    let leftover = http_connect(
        &mut stream,
        &proxy(OutboundKind::Http, Some(("user", "pass"))),
        &target(Host::Domain("example.com".into()), 443),
    )
    .await
    .unwrap();
    let mut stream = PrependStream {
        prefix: leftover,
        offset: 0,
        inner: stream,
    };
    let mut payload = [0u8; 8];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"tunneled");
    server.await.unwrap();
}

fn grpc_proxy(address: std::net::SocketAddr, value: serde_json::Value) -> ProxyOutbound {
    let mut proxy = proxy(OutboundKind::Vless, None);
    proxy.endpoint = address.into();
    proxy.transport = Some(serde_json::from_value(value).unwrap());
    proxy
}

fn grpc_frame_bytes(data: &[u8]) -> bytes::Bytes {
    grpc_frame(false, data).into()
}

async fn grpc_client(
    address: std::net::SocketAddr,
    value: serde_json::Value,
) -> impl AsyncRead + AsyncWrite + Unpin {
    let proxy = grpc_proxy(address, value);
    let upstream = Upstream::new_send(TcpStream::connect(address).await.unwrap(), None);
    wrap_transport(upstream, &proxy).await.unwrap()
}

async fn start_grpc_server(
    listener: TcpListener,
) -> (
    h2::server::Connection<TcpStream, bytes::Bytes>,
    h2::server::SendResponse<bytes::Bytes>,
) {
    let (io, _) = listener.accept().await.unwrap();
    let mut connection = h2::server::handshake::<TcpStream>(io).await.unwrap();
    let (_request, respond) = connection.accept().await.unwrap().unwrap();
    (connection, respond)
}

#[tokio::test]
async fn grpc_outbound_requires_zero_status_trailers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut connection, mut respond) = start_grpc_server(listener).await;
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        send.send_data(grpc_frame_bytes(b"ok"), false).unwrap();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        send.send_trailers(trailers).unwrap();
        while connection.accept().await.is_some() {}
    });
    let mut stream = grpc_client(
        address,
        serde_json::json!({"type": "grpc", "path": "/GunService/Tun"}),
    )
    .await;
    let mut data = [0u8; 16];
    let read = stream.read(&mut data).await.unwrap();
    assert_eq!(&data[..read], b"ok");
    assert_eq!(stream.read(&mut data).await.unwrap(), 0);
    drop(stream);
    server.abort();
}

#[tokio::test]
async fn grpc_outbound_rejects_nonzero_status_and_decodes_message() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut connection, mut respond) = start_grpc_server(listener).await;
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        send.send_data(grpc_frame_bytes(b"ok"), false).unwrap();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "16".parse().unwrap());
        trailers.insert("grpc-message", "auth%20failed".parse().unwrap());
        send.send_trailers(trailers).unwrap();
        while connection.accept().await.is_some() {}
    });
    let mut stream = grpc_client(
        address,
        serde_json::json!({"type": "grpc", "path": "/GunService/Tun"}),
    )
    .await;
    let mut data = [0u8; 16];
    let read = stream.read(&mut data).await.unwrap();
    assert_eq!(&data[..read], b"ok");
    let error = stream.read(&mut data).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("grpc-status 16"), "{error}");
    assert!(error.to_string().contains("auth failed"), "{error}");
    drop(stream);
    server.abort();
}

#[tokio::test]
async fn grpc_outbound_rejects_missing_trailers_and_trailers_only_errors() {
    // END_STREAM 但不发送 trailers：不得当作成功 EOF。
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut connection, mut respond) = start_grpc_server(listener).await;
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        send.send_data(grpc_frame_bytes(b"ok"), true).unwrap();
        while connection.accept().await.is_some() {}
    });
    let mut stream = grpc_client(
        address,
        serde_json::json!({"type": "grpc", "path": "/GunService/Tun"}),
    )
    .await;
    let mut data = [0u8; 16];
    let read = stream.read(&mut data).await.unwrap();
    assert_eq!(&data[..read], b"ok");
    let error = stream.read(&mut data).await.unwrap_err();
    assert!(error.to_string().contains("trailers 缺失"), "{error}");
    drop(stream);
    server.abort();

    // Trailers-Only：grpc-status 放在初始 HEADERS，且无 DATA。
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut connection, mut respond) = start_grpc_server(listener).await;
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .header("grpc-status", "16")
            .header("grpc-message", "bad%20identity")
            .body(())
            .unwrap();
        let _ = respond.send_response(response, true).unwrap();
        while connection.accept().await.is_some() {}
    });
    let mut stream = grpc_client(
        address,
        serde_json::json!({"type": "grpc", "path": "/GunService/Tun"}),
    )
    .await;
    let error = stream.read(&mut data).await.unwrap_err();
    assert!(error.to_string().contains("grpc-status 16"), "{error}");
    assert!(error.to_string().contains("bad identity"), "{error}");
    drop(stream);
    server.abort();
}

#[tokio::test]
async fn grpc_outbound_sends_configured_authority_and_user_agent() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (io, _) = listener.accept().await.unwrap();
        let mut connection = h2::server::handshake::<TcpStream>(io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(request.method(), http::Method::POST);
        assert_eq!(request.uri().path(), "/GunService/Tun");
        assert_eq!(request.uri().authority().unwrap(), "front.example");
        assert_eq!(
            request.headers().get("content-type").unwrap(),
            "application/grpc"
        );
        assert_eq!(request.headers().get("te").unwrap(), "trailers");
        assert_eq!(
            request.headers().get("user-agent").unwrap(),
            "custom-ua/1.0"
        );
        let response = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let mut send = respond.send_response(response, false).unwrap();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().unwrap());
        send.send_trailers(trailers).unwrap();
        while connection.accept().await.is_some() {}
    });
    let stream = grpc_client(
        address,
        serde_json::json!({
            "type": "grpc", "path": "/GunService/Tun",
            "authority": "front.example", "user_agent": "custom-ua/1.0"
        }),
    )
    .await;
    drop(stream);
    server.abort();
}

#[tokio::test]
async fn http_connect_rejects_non_2xx() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        stream
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
    });
    let mut stream = TcpStream::connect(address).await.unwrap();
    let error = http_connect(
        &mut stream,
        &proxy(OutboundKind::Http, None),
        &target(Host::Domain("example.com".into()), 443),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    server.await.unwrap();
}
