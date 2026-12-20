//! Hysteria2 出站（TCP 与多路复用 UDP）。
//!
//! 每个出站共享一条 QUIC 连接；先用 HTTP/3 `POST https://hysteria/auth`
//! 完成密码认证，之后每个 TCP 目标打开一条 QUIC 双向流（0x401 帧），
//! 每个 UDP 关联也在同一条共享 QUIC 连接上分配唯一非零 `session_id`
//! 复用 DATAGRAM 通道，实现 0-RTT UDP 会话开启与单连接 GSO 摊薄。

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use bytes::Bytes;
use quinn::{Endpoint, RecvStream, SendStream};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::forward::{Context, Upstream};
use crate::session::Target;

use super::brutal::{Bandwidth, BrutalControl, BrutalFactory, FallbackCongestion};
use super::socket::{ObfsMode, ObfsUdpSocket};
use super::wire;

const AUTH_STATUS: u16 = 233;
const KEEP_ALIVE: Duration = Duration::from_secs(10);
const DATAGRAM_BUFFER: usize = 2 << 20;
const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const CONNECTION_RECEIVE_WINDOW: u32 = 20 * 1024 * 1024;

pub(crate) struct ClientPrepared {
    endpoint: Target,
    tls: Arc<ClientConfig>,
    server_name: String,
    password: String,
    obfs: Option<ObfsMode>,
    bandwidth: Bandwidth,
    congestion_control: FallbackCongestion,
    disable_loss_compensation: bool,
    state: Mutex<Option<Arc<State>>>,
}

/// 单会话有界 DATAGRAM 缓冲槽；满时丢弃新包，防止单个慢会话拖垮共享接收循环。
const UDP_SESSION_CHANNEL: usize = 256;

struct UdpDemux {
    sessions: Arc<super::client_udp::DemuxMap>,
    started: AtomicBool,
    cancel: CancellationToken,
}

impl UdpDemux {
    fn new() -> Self {
        Self {
            sessions: Arc::new(StdMutex::new(HashMap::new())),
            started: AtomicBool::new(false),
            cancel: CancellationToken::new(),
        }
    }

    fn open_session(
        &self,
        connection: quinn::Connection,
    ) -> io::Result<(
        super::client_udp::UdpSessionSender,
        super::client_udp::UdpSessionReceiver,
    )> {
        let (session_id, rx) = {
            let mut map = self
                .sessions
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let mut attempts = 0usize;
            let session_id = loop {
                let candidate = super::client_udp::random_session_id()?;
                if !map.contains_key(&candidate) {
                    break candidate;
                }
                attempts += 1;
                if attempts >= 64 {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "Hysteria2 UDP 会话 ID 耗尽",
                    ));
                }
            };
            let (tx, rx) = mpsc::channel(UDP_SESSION_CHANNEL);
            map.insert(session_id, tx);
            (session_id, rx)
        };
        if !self.started.swap(true, Ordering::AcqRel) {
            let weak_sessions = Arc::downgrade(&self.sessions);
            let cancel = self.cancel.clone();
            let conn = connection.clone();
            tokio::spawn(async move {
                loop {
                    let datagram = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => break,
                        received = conn.read_datagram() => match received {
                            Ok(datagram) => datagram,
                            Err(_) => break,
                        },
                    };
                    if datagram.len() < 4 {
                        continue;
                    }
                    let sid =
                        u32::from_be_bytes([datagram[0], datagram[1], datagram[2], datagram[3]]);
                    let Some(sessions) = weak_sessions.upgrade() else {
                        break;
                    };
                    let tx = {
                        let guard = sessions.lock().unwrap_or_else(|error| error.into_inner());
                        guard.get(&sid).cloned()
                    };
                    if let Some(tx) = tx {
                        let _ = tx.try_send(datagram);
                    }
                }
                if let Some(sessions) = weak_sessions.upgrade() {
                    sessions
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .clear();
                }
            });
        }
        let sender = super::client_udp::UdpSessionSender::with_session_id(connection, session_id)?;
        let guard =
            super::client_udp::SessionGuard::new(Arc::downgrade(&self.sessions), session_id);
        let receiver = super::client_udp::UdpSessionReceiver::from_channel(session_id, rx, guard)?;
        Ok((sender, receiver))
    }
}

struct State {
    connection: quinn::Connection,
    /// h3 控制连接必须存活；Drop 会关闭整个 QUIC 连接。
    _h3: Mutex<h3::client::Connection<h3_quinn::Connection, Bytes>>,
    _endpoint: Endpoint,
    udp: bool,
    /// 客户端上行为 Brutal 控制器；`None` 表示未配置 `up_mbps`。
    _brutal: Option<Arc<BrutalControl>>,
    udp_demux: UdpDemux,
}

impl Drop for State {
    fn drop(&mut self) {
        self.udp_demux.cancel.cancel();
        self.connection.close(quinn::VarInt::from_u32(0), b"");
    }
}

/// 共享 QUIC 连接的 UDP 会话保活句柄。
#[derive(Clone)]
pub(crate) struct UdpKeepalive(#[allow(dead_code)] Arc<State>);

/// 专用 UDP 连接的发送端、接收端与连接保活句柄。
pub(crate) struct UdpParts {
    pub(crate) sender: super::client_udp::UdpSessionSender,
    pub(crate) receiver: super::client_udp::UdpSessionReceiver,
    keepalive: UdpKeepalive,
}

impl UdpParts {
    pub(crate) fn keepalive(&self) -> UdpKeepalive {
        self.keepalive.clone()
    }
}

impl ClientPrepared {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        endpoint: Target,
        tls: Arc<ClientConfig>,
        server_name: String,
        password: String,
        obfs: Option<ObfsMode>,
        bandwidth: Bandwidth,
        congestion_control: FallbackCongestion,
        disable_loss_compensation: bool,
    ) -> Self {
        Self {
            endpoint,
            tls,
            server_name,
            password,
            obfs,
            bandwidth,
            congestion_control,
            disable_loss_compensation,
            state: Mutex::new(None),
        }
    }

    pub(crate) fn close(self: &Arc<Self>) {
        if let Ok(mut guard) = self.state.try_lock() {
            let state = guard.take();
            drop(guard);
            drop(state);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let me = Arc::clone(self);
            handle.spawn(async move {
                let state = me.state.lock().await.take();
                drop(state);
            });
        }
    }

    pub(crate) async fn connect(&self, context: &Context, target: &Target) -> io::Result<Upstream> {
        let state = self.state(context).await?;
        let (send, recv) = state
            .connection
            .open_bi()
            .await
            .map_err(|error| io::Error::other(format!("Hysteria2 打开流失败: {error}")))?;
        let mut stream = Hysteria2Stream {
            send,
            recv,
            _state: state,
        };
        let destination = destination(target);
        stream
            .send
            .write_all(&wire::encode_tcp_request(&destination, &[])?)
            .await?;
        stream.send.flush().await?;
        read_tcp_reply(&mut stream.recv).await?;
        Ok(Upstream::new(Box::new(stream), None))
    }

    /// 在共享 QUIC 连接上按唯一 `session_id` 打开一条多路复用 UDP 会话。
    pub(crate) async fn open_udp(&self, context: &Context) -> io::Result<UdpParts> {
        let state = self.state(context).await?;
        if !state.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Hysteria2 服务端未启用 UDP",
            ));
        }
        let (sender, receiver) = state
            .udp_demux
            .open_session(state.connection.clone())
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("Hysteria2 UDP 会话初始化失败: {error}"),
                )
            })?;
        Ok(UdpParts {
            sender,
            receiver,
            keepalive: UdpKeepalive(state),
        })
    }

    async fn state(&self, context: &Context) -> io::Result<Arc<State>> {
        let mut guard = self.state.lock().await;
        if let Some(state) = guard.as_ref()
            && state.connection.close_reason().is_none()
        {
            return Ok(state.clone());
        }
        let state = Arc::new(self.start(context).await?);
        *guard = Some(state.clone());
        Ok(state)
    }

    async fn start(&self, context: &Context) -> io::Result<State> {
        tokio::time::timeout(
            Duration::from_millis(context.limits.dial_timeout_ms),
            self.start_inner(context),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Hysteria2 建连超时"))?
    }

    async fn start_inner(&self, context: &Context) -> io::Result<State> {
        let addresses = context.dns.resolve(&self.endpoint).await?;
        let attempt = Duration::from_millis(context.limits.dial_attempt_timeout_ms);
        self.start_addresses(&addresses, attempt).await
    }

    async fn start_addresses(
        &self,
        addresses: &[std::net::SocketAddr],
        attempt: Duration,
    ) -> io::Result<State> {
        crate::forward::try_addresses(
            addresses,
            attempt,
            "Hysteria2 服务端无可用地址",
            "Hysteria2 候选地址建连超时",
            |peer| self.start_peer(peer),
        )
        .await
    }

    async fn start_peer(&self, peer: std::net::SocketAddr) -> io::Result<State> {
        let bind: std::net::SocketAddr = if peer.is_ipv4() {
            "0.0.0.0:0".parse().expect("IPv4 通配地址")
        } else {
            "[::]:0".parse().expect("IPv6 通配地址")
        };
        let socket = UdpSocket::bind(bind).await?;
        crate::util::prepare_quic_udp_buffers(&socket);
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(self.tls.clone())
            .map_err(|error| io::Error::other(format!("Hysteria2 TLS 配置无效: {error}")))?;
        let mut client = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(KEEP_ALIVE));
        transport.stream_receive_window(quinn::VarInt::from_u32(STREAM_RECEIVE_WINDOW));
        transport.receive_window(quinn::VarInt::from_u32(CONNECTION_RECEIVE_WINDOW));
        transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER));
        transport.datagram_send_buffer_size(DATAGRAM_BUFFER);
        let brutal = (self.bandwidth.tx_bytes_per_sec() > 0).then(BrutalControl::new);
        if let Some(control) = &brutal {
            transport.congestion_controller_factory(BrutalFactory::new(
                control.clone(),
                self.congestion_control,
                self.disable_loss_compensation,
            ));
        } else {
            transport.congestion_controller_factory(self.congestion_control.build_factory());
        }
        client.transport_config(Arc::new(transport));
        // 整个出站共享一条 QUIC 连接与单 endpoint，无混淆时直接走原生 quinn socket 恢复 Linux GSO。
        let mut endpoint = ObfsUdpSocket::endpoint(socket, self.obfs.clone(), None)?;
        endpoint.set_default_client_config(client);
        let connection = endpoint
            .connect(peer, &self.server_name)
            .map_err(|error| io::Error::other(format!("Hysteria2 连接失败: {error}")))?
            .await
            .map_err(|error| io::Error::other(format!("Hysteria2 QUIC 握手失败: {error}")))?;

        let (h3, mut send_request) = h3::client::builder()
            .enable_datagram(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(|error| io::Error::other(format!("Hysteria2 HTTP/3 初始化失败: {error}")))?;
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://hysteria/auth")
            .header(wire::HEADER_AUTH, &self.password)
            .header(
                wire::HEADER_CC_RX,
                self.bandwidth.rx_bytes_per_sec().to_string(),
            )
            .body(())
            .map_err(|error| io::Error::other(format!("Hysteria2 认证请求失败: {error}")))?;
        let mut stream = send_request
            .send_request(request)
            .await
            .map_err(|error| io::Error::other(format!("Hysteria2 认证请求失败: {error}")))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|error| io::Error::other(format!("Hysteria2 认证应答失败: {error}")))?;
        if response.status().as_u16() != AUTH_STATUS {
            connection.close(quinn::VarInt::from_u32(0), b"auth failed");
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Hysteria2 认证失败: {}", response.status()),
            ));
        }
        let udp = response
            .headers()
            .get(wire::HEADER_UDP)
            .and_then(|value| value.to_str().ok())
            == Some("true");
        let (server_rx, rx_auto) = response
            .headers()
            .get(wire::HEADER_CC_RX)
            .and_then(|value| value.to_str().ok())
            .map_or((0, false), |value| {
                if value == "auto" {
                    (0, true)
                } else {
                    (value.parse::<u64>().unwrap_or(0), false)
                }
            });
        let send_bps = self.bandwidth.tx_bytes_per_sec();
        let actual_tx = if server_rx == 0 || server_rx > send_bps {
            send_bps
        } else {
            server_rx
        };
        if let (Some(control), false, true) = (&brutal, rx_auto, actual_tx > 0) {
            control.set_rate(actual_tx);
        }
        Ok(State {
            connection,
            _h3: Mutex::new(h3),
            _endpoint: endpoint,
            udp,
            _brutal: brutal,
            udp_demux: UdpDemux::new(),
        })
    }
}

/// 先验证对端声明长度，再分配有界缓冲；绝不直接按 QUIC varint 分配。
async fn read_tcp_reply<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<()> {
    let status = stream.read_u8().await?;
    let message_len = wire::read_varint(stream).await?;
    if message_len > wire::MAX_MESSAGE_LENGTH as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Hysteria2 响应消息超出上限",
        ));
    }
    let mut message = vec![0; message_len as usize];
    stream.read_exact(&mut message).await?;
    let padding_len = wire::read_varint(stream).await?;
    if padding_len > wire::MAX_PADDING_LENGTH as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Hysteria2 响应 padding 超出上限",
        ));
    }
    let mut padding = vec![0; padding_len as usize];
    stream.read_exact(&mut padding).await?;
    std::str::from_utf8(&message)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Hysteria2 响应消息不是 UTF-8"))?;
    if status != 0 {
        // 不把对端可控消息插入日志/终端，也不把业务字节误当响应。
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "Hysteria2 目标连接被拒绝",
        ));
    }
    Ok(())
}

fn destination(target: &Target) -> String {
    match &target.host {
        crate::session::Host::Ip(std::net::IpAddr::V6(ip)) => format!("[{ip}]:{}", target.port),
        crate::session::Host::Ip(ip) => format!("{ip}:{}", target.port),
        crate::session::Host::Domain(domain) => format!("{domain}:{}", target.port),
    }
}

/// 一条 Hysteria2 TCP 流：QUIC 双向流加响应头已消费后的正文。
pub(crate) struct Hysteria2Stream {
    send: SendStream,
    recv: RecvStream,
    _state: Arc<State>,
}

impl AsyncRead for Hysteria2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hysteria2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

#[cfg(test)]
mod reply_tests {
    use super::*;

    #[tokio::test]
    async fn oversized_response_lengths_fail_before_reading_the_declared_body() {
        for (message_len, padding_len) in [
            (wire::MAX_MESSAGE_LENGTH as u64 + 1, None),
            (0, Some(wire::MAX_PADDING_LENGTH as u64 + 1)),
            (wire::MAX_VARINT, None),
        ] {
            let mut bytes = vec![0];
            wire::encode_varint(message_len, &mut bytes).unwrap();
            if let Some(padding) = padding_len {
                wire::encode_varint(padding, &mut bytes).unwrap();
            }
            let error = read_tcp_reply(&mut bytes.as_slice()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    #[tokio::test]
    async fn bounded_response_preserves_business_tail_and_rejects_truncation() {
        let mut bytes = wire::encode_tcp_response(true, "", b"tail").unwrap();
        let mut reader = bytes.as_slice();
        read_tcp_reply(&mut reader).await.unwrap();
        assert_eq!(reader, b"tail");
        bytes.truncate(1);
        assert_eq!(
            read_tcp_reply(&mut bytes.as_slice())
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    fn loopback_tls_pair() -> (Arc<ClientConfig>, Arc<rustls::ServerConfig>) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h3".to_vec()];
        let mut server = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server.alpn_protocols = vec![b"h3".to_vec()];
        (Arc::new(client), Arc::new(server))
    }

    async fn loopback_state(
        client_tls: Arc<ClientConfig>,
        server_tls: Arc<rustls::ServerConfig>,
    ) -> (Arc<State>, quinn::Connection, Endpoint) {
        let server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
        let server_ep = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap();
        let mut client_ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(client_crypto)));

        let (client_conn, server_conn) = tokio::join!(
            async {
                client_ep
                    .connect(server_addr, "localhost")
                    .unwrap()
                    .await
                    .unwrap()
            },
            async { server_ep.accept().await.unwrap().await.unwrap() },
        );
        let (h3, _send) = h3::client::builder()
            .enable_datagram(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(client_conn.clone()))
            .await
            .unwrap();
        let state = Arc::new(State {
            connection: client_conn,
            _h3: Mutex::new(h3),
            _endpoint: client_ep,
            udp: true,
            _brutal: None,
            udp_demux: UdpDemux::new(),
        });
        (state, server_conn, server_ep)
    }

    #[tokio::test]
    async fn close_drains_active_state_and_closes_idle_state_immediately() {
        let (client_tls, server_tls) = loopback_tls_pair();

        // 1. 空闲状态：close() 摘除最后一个 Arc<State> 后立即触发 State::drop 关闭 QUIC 连接。
        let (idle_state, idle_server_conn, _ep1) =
            loopback_state(client_tls.clone(), server_tls.clone()).await;
        let idle_conn = idle_state.connection.clone();
        let prepared = Arc::new(ClientPrepared {
            endpoint: Target::from("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap()),
            tls: client_tls.clone(),
            server_name: "localhost".into(),
            password: "pw".into(),
            obfs: None,
            bandwidth: Bandwidth::default(),
            congestion_control: FallbackCongestion::Cubic,
            disable_loss_compensation: false,
            state: Mutex::new(Some(idle_state)),
        });
        prepared.close();
        assert!(prepared.state.lock().await.is_none());
        assert!(
            idle_conn.close_reason().is_some(),
            "空闲状态 close() 后必须立即关闭连接"
        );
        drop(idle_server_conn);

        // 2. 存在活跃持有者：close() 仅摘除缓存，不强杀存量连接；释放最后一个 Arc 后自动关闭。
        let (active_state, active_server_conn, _ep2) =
            loopback_state(client_tls.clone(), server_tls).await;
        let active_conn = active_state.connection.clone();
        let active_holder = Arc::clone(&active_state);
        *prepared.state.lock().await = Some(active_state);
        prepared.close();
        assert!(prepared.state.lock().await.is_none());
        assert!(
            active_conn.close_reason().is_none(),
            "仍有活跃流/保活句柄时 close() 不得强杀连接"
        );
        drop(active_holder);
        assert!(
            active_conn.close_reason().is_some(),
            "最后一个活跃句柄释放后必须自动关闭连接"
        );
        drop(active_server_conn);
    }

    #[tokio::test]
    async fn start_respects_dial_timeout_ms() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let (client_tls, _server_tls) = loopback_tls_pair();
        let prepared = ClientPrepared::new(
            Target::from(silent_addr),
            client_tls,
            "localhost".into(),
            "pw".into(),
            None,
            Bandwidth::default(),
            FallbackCongestion::Cubic,
            false,
        );
        let config = crate::config::Config::from_json(
            &serde_json::json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "s", "listen": "127.0.0.1:0"}],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"default": "direct"},
                "dns": {"servers": ["127.0.0.1:53"]},
                "limits": {"dial_timeout_ms": 80}
            })
            .to_string(),
        )
        .unwrap();
        let ctx = Context::new(&config).unwrap();
        let started = std::time::Instant::now();
        let err = match prepared.start(&ctx).await {
            Ok(_) => panic!("无应答端点必须超时"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "start() 必须受 dial_timeout_ms 约束，实际耗时 {:?}",
            started.elapsed()
        );
        drop(silent);
    }

    #[tokio::test]
    async fn start_addresses_falls_back_from_silent_peer_to_live_server() {
        let (client_tls, server_tls) = loopback_tls_pair();
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();

        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let config = crate::config::Config::from_json(
            &serde_json::json!({
                "version": 2,
                "inbounds": [{"type": "socks5", "tag": "hy2-in", "listen": "127.0.0.1:0"}],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "route": {"default": "direct"},
                "dns": {"servers": ["127.0.0.1:53"]},
                "limits": {"dial_timeout_ms": 2000, "dial_attempt_timeout_ms": 80}
            })
            .to_string(),
        )
        .unwrap();
        let ctx = Arc::new(Context::new(&config).unwrap());
        let shared = crate::forward::SharedContext::new();
        shared.replace(ctx.clone());
        let stop = CancellationToken::new();
        let force = CancellationToken::new();
        let options = super::super::Options::with_bandwidth(
            "hy2-in".into(),
            &[crate::config::User {
                name: "u".into(),
                password: "pw".into(),
            }],
            None,
            None,
            true,
            Bandwidth::default(),
            true,
            Duration::from_secs(30),
        )
        .unwrap();
        let server_stop = stop.clone();
        let server_force = force.clone();
        let server = tokio::spawn(async move {
            super::super::serve(
                server_socket,
                server_tls,
                options,
                ctx,
                shared,
                server_stop,
                server_force,
            )
            .await
        });

        let prepared = ClientPrepared::new(
            Target::from(server_addr),
            client_tls,
            "localhost".into(),
            "pw".into(),
            None,
            Bandwidth::default(),
            FallbackCongestion::Cubic,
            false,
        );
        let started = std::time::Instant::now();
        let state = tokio::time::timeout(
            Duration::from_secs(2),
            prepared.start_addresses(&[silent_addr, server_addr], Duration::from_millis(80)),
        )
        .await
        .expect("多地址回退应在 2 秒内完成")
        .expect("应成功回退到第二个 Hysteria2 服务端地址");
        assert_eq!(state.connection.remote_address(), server_addr);
        assert!(started.elapsed() < Duration::from_secs(2));

        drop(state);
        stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        drop(silent);
    }
}
