//! 上游代理出站（SOCKS5 / HTTP CONNECT / VLESS / Trojan / Shadowsocks）。
//!
//! 这里只做握手；握手完成后仍在同一条流上继续承载业务字节（可能是明文
//! TCP，也可能由调用方先完成到上游的 TLS）。Shadowsocks 需要记录层包装，
//! 因此该路径返回新的 `Upstream`；其余协议原地写入请求头。上游代理本身
//! 不参与本内核的统计与限额，限额在进入转发层之前已经结算。

#[cfg(any(feature = "vless", feature = "transport-http"))]
use std::sync::Arc;
#[cfg(feature = "shadowsocks")]
use std::sync::OnceLock;
use std::task::{Context as TaskContext, Poll};
#[cfg(feature = "transport-http")]
use std::time::Duration;
use std::{io, net::IpAddr, pin::Pin};

use base64::Engine as _;
#[cfg(feature = "transport-http")]
use futures_util::{Sink, Stream};
#[cfg(feature = "transport-http")]
use prost::Message as ProstMessage;
#[cfg(feature = "shadowsocks")]
use shadowsocks::{
    config::{ServerAddr, ServerConfig, ServerType},
    context::{Context as ShadowsocksContext, SharedContext},
    relay::{Address as ShadowsocksAddress, tcprelay::ProxyClientStream},
};
use tokio::io::ReadBuf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    forward::Upstream,
    session::{Host, Target},
};

pub(crate) mod drivers;
mod proxy;

pub use proxy::ProxyOutbound;
pub(crate) use proxy::XhttpDownloadPrepared;

/// HTTP CONNECT 响应头上限；正常代理只返回数百字节。
const MAX_HTTP_HEADER: usize = 8 * 1024;

/// 在已连接到上游代理的流上完成握手，使随后写入的字节直达 `target`。
///
/// Shadowsocks 会在记录层包装底层流，因此返回新的 `Upstream`；其余协议
/// 复用原流。返回值的本地地址与管理接口句柄保持不变。
pub async fn connect(
    stream: Upstream,
    proxy: &ProxyOutbound,
    target: &Target,
) -> io::Result<Upstream> {
    if proxy
        .transport
        .as_ref()
        .is_some_and(|transport| transport.uses_udp_socket())
    {
        // KCP/QUIC/H3 必须先由 Context 建立底层连接，不能把普通 TCP 假装成承载。
        return Err(protocol_error("该出站传输需要内核连接工厂"));
    }
    if let Some(reality) = &proxy.reality {
        let local = stream.local_addr().ok();
        let wrapped = reality
            .connect_stream(stream, crate::forward::transport_alpn(proxy))
            .await?;
        let stream = Upstream::new(Box::new(wrapped), local);
        let stream = wrap_transport(stream, proxy).await?;
        return connect_prepared(stream, proxy, target).await;
    }
    let stream = wrap_transport(stream, proxy).await?;
    connect_prepared(stream, proxy, target).await
}

/// 承载/TLS/HTTP 包装已由连接工厂完成；这里只处理代理协议。
pub(crate) fn connect_prepared<'a>(
    stream: Upstream,
    proxy: &'a ProxyOutbound,
    target: &'a Target,
) -> Pin<Box<dyn std::future::Future<Output = io::Result<Upstream>> + Send + 'a>> {
    // 仅在建连边界分配；多协议握手不能逐层内联到所有入口/测试的默认线程栈。
    proxy.driver.handshake_prepared(stream, proxy, target)
}

#[cfg(feature = "vless")]
mod vless;
#[cfg(all(test, feature = "vless", feature = "vmess", feature = "transport-http"))]
use vless::VlessResponse;
#[cfg(feature = "vless")]
use vless::{vless_connect, vless_vision_connect};

/// 在首次读取时丢弃固定长度的服务器应答头（VMess 固定 38 字节）。
#[cfg(feature = "vmess")]
struct SkipPrefix<S> {
    inner: S,
    remaining: usize,
}

#[cfg(feature = "vmess")]
impl<S> SkipPrefix<S> {
    fn new(inner: S, remaining: usize) -> Self {
        Self { inner, remaining }
    }
}

#[cfg(feature = "vmess")]
impl<S: AsyncRead + Unpin> AsyncRead for SkipPrefix<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        while this.remaining > 0 {
            let mut scratch = [0u8; 64];
            let limit = this.remaining.min(scratch.len());
            let mut read = ReadBuf::new(&mut scratch[..limit]);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            let count = read.filled().len();
            if count == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "VMess 出站应答头截断",
                )));
            }
            this.remaining -= count;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

#[cfg(feature = "vmess")]
impl<S: AsyncWrite + Unpin> AsyncWrite for SkipPrefix<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(feature = "vless")]
#[allow(unused_imports)]
pub(crate) use vless::{vless_reverse_connect, vless_udp_connect, wrap_vless_encryption};

/// Trojan UDP（命令 3）：认证头与任意目标地址，随后逐包携带目标。
#[cfg(feature = "trojan")]
pub(crate) async fn trojan_udp_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyOutbound,
) -> io::Result<()> {
    let digest = proxy
        .driver::<drivers::TrojanDriver>()
        .map(|d| &d.digest)
        .ok_or_else(|| protocol_error("Trojan 出站缺少 password"))?;
    let mut header = Vec::with_capacity(64);
    header.extend_from_slice(digest);
    header.extend_from_slice(b"\r\n");
    header.push(3); // UDP ASSOCIATE
    let wildcard = Target {
        host: Host::Ip(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        port: 0,
    };
    header.extend_from_slice(&crate::protocol::address::encode(&wildcard)?);
    header.extend_from_slice(b"\r\n");
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(())
}

/// Shadowsocks UDP 客户端配置；返回 vendor 客户端的共享上下文与服务器配置。
#[cfg(feature = "shadowsocks")]
pub(crate) fn shadowsocks_udp_config(
    proxy: &ProxyOutbound,
) -> io::Result<(SharedContext, ServerConfig)> {
    let driver = proxy
        .driver::<drivers::ShadowsocksDriver>()
        .ok_or_else(|| protocol_error("Shadowsocks 出站缺少配置"))?;
    let method = driver.method;
    let password = driver.password.as_ref();
    let server_addr = match &proxy.endpoint.host {
        Host::Ip(IpAddr::V4(ip)) => {
            ServerAddr::SocketAddr(std::net::SocketAddr::new((*ip).into(), proxy.endpoint.port))
        }
        Host::Ip(IpAddr::V6(ip)) => {
            ServerAddr::SocketAddr(std::net::SocketAddr::new((*ip).into(), proxy.endpoint.port))
        }
        Host::Domain(domain) => ServerAddr::DomainName(domain.clone(), proxy.endpoint.port),
    };
    let config = ServerConfig::new(server_addr, password.to_owned(), method.cipher())
        .map_err(|error| protocol_error(format!("Shadowsocks 出站配置无效: {error}")))?;
    Ok((shadowsocks_context(), config))
}

/// Trojan 请求头：SHA-224 小写十六进制、CRLF、CONNECT 与目标地址、CRLF。
#[cfg(feature = "trojan")]
async fn trojan_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyOutbound,
    target: &Target,
) -> io::Result<()> {
    let digest = proxy
        .driver::<drivers::TrojanDriver>()
        .map(|d| &d.digest)
        .ok_or_else(|| protocol_error("Trojan 出站缺少 password"))?;
    let mut header = Vec::with_capacity(56 + 2 + 1 + 259 + 2);
    header.extend_from_slice(digest);
    header.extend_from_slice(b"\r\n");
    header.push(1);
    header.extend_from_slice(&crate::protocol::address::encode(target)?);
    header.extend_from_slice(b"\r\n");
    stream.write_all(&header).await?;
    stream.flush().await?;
    Ok(())
}

/// Shadowsocks 客户端记录层；包装失败时不建立任何上游业务流。
#[cfg(feature = "shadowsocks")]
pub(crate) fn shadowsocks_connect(
    stream: Upstream,
    proxy: &ProxyOutbound,
    target: &Target,
) -> io::Result<Upstream> {
    let driver = proxy
        .driver::<drivers::ShadowsocksDriver>()
        .ok_or_else(|| protocol_error("Shadowsocks 出站缺少配置"))?;
    let method = driver.method;
    let password = driver.password.as_ref();
    let server_addr = match &proxy.endpoint.host {
        Host::Ip(IpAddr::V4(ip)) => {
            ServerAddr::SocketAddr(std::net::SocketAddr::new((*ip).into(), proxy.endpoint.port))
        }
        Host::Ip(IpAddr::V6(ip)) => {
            ServerAddr::SocketAddr(std::net::SocketAddr::new((*ip).into(), proxy.endpoint.port))
        }
        Host::Domain(domain) => ServerAddr::DomainName(domain.clone(), proxy.endpoint.port),
    };
    let config = ServerConfig::new(server_addr, password.to_owned(), method.cipher())
        .map_err(|error| protocol_error(format!("Shadowsocks 出站配置无效: {error}")))?;
    let address = match &target.host {
        Host::Ip(ip) => {
            ShadowsocksAddress::SocketAddress(std::net::SocketAddr::new(*ip, target.port))
        }
        Host::Domain(domain) => ShadowsocksAddress::DomainNameAddress(domain.clone(), target.port),
    };
    let (inner, local_addr, session) = stream.into_parts();
    let wrapped: ProxyClientStream<_> =
        ProxyClientStream::from_stream(shadowsocks_context(), inner, &config, address);
    Ok(Upstream::from_parts(Box::new(wrapped), local_addr, session))
}

/// 仅当 HTTP 响应与后续协议数据在同一 TCP 段到达时前置回放剩余字节。
pub(super) struct PrependStream<S> {
    pub(super) prefix: Vec<u8>,
    pub(super) offset: usize,
    pub(super) inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrependStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.offset < this.prefix.len() {
            let take = (this.prefix.len() - this.offset).min(buf.remaining());
            buf.put_slice(&this.prefix[this.offset..this.offset + take]);
            this.offset += take;
            if this.offset == this.prefix.len() {
                this.prefix = Vec::new();
                this.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrependStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

/// 在协议握手之前应用出站传输包装（WS/gRPC/HTTPUpgrade）。
#[cfg(feature = "transport-http")]
pub(crate) async fn wrap_transport(
    stream: Upstream,
    proxy: &ProxyOutbound,
) -> io::Result<Upstream> {
    let Some(transport) = &proxy.transport else {
        return Ok(stream);
    };
    match transport {
        // 底层承载已由 Context 的工厂建立，不再额外封装协议。
        crate::config::OutboundTransport::Kcp(_) | crate::config::OutboundTransport::Quic(_) => {
            Ok(stream)
        }
        crate::config::OutboundTransport::Xhttp(xhttp) => {
            let options = crate::transport::xhttp_client::ClientOptions {
                path: xhttp.path.clone().unwrap_or_else(|| "/".into()),
                host: Some(
                    xhttp
                        .host
                        .clone()
                        .unwrap_or_else(|| match &proxy.endpoint.host {
                            Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", proxy.endpoint.port),
                            Host::Ip(ip) => format!("{ip}:{}", proxy.endpoint.port),
                            Host::Domain(domain) => format!("{domain}:{}", proxy.endpoint.port),
                        }),
                ),
                mode: xhttp.mode.unwrap_or_default(),
                h3: xhttp.http_version() == crate::config::OutboundHttpVersion::Http3,
                headers: xhttp.headers.clone(),
                x_padding: xhttp.x_padding,
                max_post_bytes: xhttp.max_post_bytes.unwrap_or(64 * 1024),
            };
            let local = stream.local_addr().ok();
            let stream = match xhttp.http_version() {
                crate::config::OutboundHttpVersion::Http1 => {
                    crate::transport::xhttp_client::connect_h1(stream, &options).await?
                }
                crate::config::OutboundHttpVersion::Http2 => {
                    crate::transport::xhttp_client::connect_h2(stream, &options).await?
                }
                crate::config::OutboundHttpVersion::Http3 => {
                    return Err(protocol_error("XHTTP/3 必须由 QUIC 连接工厂建立"));
                }
            };
            Ok(Upstream::new_send(stream, local))
        }
        crate::config::OutboundTransport::Ws(ws) => {
            let host = ws
                .host
                .clone()
                .unwrap_or_else(|| match &proxy.endpoint.host {
                    Host::Ip(ip) => ip.to_string(),
                    Host::Domain(domain) => domain.clone(),
                });
            let authority = if host.starts_with('[') {
                format!("{host}:{}", proxy.endpoint.port)
            } else if host.contains(':') {
                format!("[{host}]:{}", proxy.endpoint.port)
            } else {
                format!("{host}:{}", proxy.endpoint.port)
            };
            let path = ws.path.as_deref().unwrap_or("/");
            let request = format!("ws://{authority}{path}");
            let (inner, local_addr, session) = stream.into_parts();
            let (socket, response) = tokio_tungstenite::client_async(request, inner)
                .await
                .map_err(|error| protocol_error(format!("WebSocket 握手失败: {error}")))?;
            if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
                return Err(protocol_error(format!(
                    "WebSocket 上游返回状态 {}",
                    response.status()
                )));
            }
            Ok(Upstream::from_parts(
                Box::new(WsStream::new(socket)),
                local_addr,
                session,
            ))
        }
        crate::config::OutboundTransport::HttpUpgrade(hu) => {
            let host = hu
                .host
                .clone()
                .unwrap_or_else(|| match &proxy.endpoint.host {
                    Host::Ip(ip) => ip.to_string(),
                    Host::Domain(domain) => domain.clone(),
                });
            let authority = format!("{host}:{}", proxy.endpoint.port);
            let path = hu.path.as_deref().unwrap_or("/");
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
            );
            let (inner, local_addr, session) = stream.into_parts();
            let mut inner = inner;
            inner.write_all(request.as_bytes()).await?;
            inner.flush().await?;
            let (mut raw, end) =
                crate::util::read_http_head(&mut inner, 8192, 1024, "HTTPUpgrade ").await?;
            let leftover = raw.split_off(end);
            let head = raw;
            if !head.starts_with(b"HTTP/1.1 101") && !head.starts_with(b"HTTP/1.0 101") {
                return Err(protocol_error(format!(
                    "HTTPUpgrade 上游返回非 101 状态: {}",
                    String::from_utf8_lossy(&head)
                )));
            }
            let stream = if leftover.is_empty() {
                Upstream::from_parts(inner, local_addr, session)
            } else {
                Upstream::from_parts(
                    Box::new(PrependStream {
                        prefix: leftover,
                        offset: 0,
                        inner,
                    }),
                    local_addr,
                    session,
                )
            };
            Ok(stream)
        }
        crate::config::OutboundTransport::Grpc(grpc) => {
            let path = grpc.path.clone();
            let multi = grpc.multi.unwrap_or(false);
            let authority = grpc_authority(grpc, proxy);
            let uri = format!("http://{authority}{path}");
            let (inner, local_addr, session) = stream.into_parts();
            let mut builder = h2::client::Builder::new();
            if let Some(size) = grpc.initial_windows_size.filter(|size| *size > 0) {
                builder.initial_window_size(size);
            }
            let (mut send_request, mut connection) = builder
                .handshake::<_, bytes::Bytes>(inner)
                .await
                .map_err(|error| protocol_error(format!("gRPC h2 握手失败: {error}")))?;
            let ping_pong = grpc
                .idle_timeout
                .is_some_and(|seconds| seconds > 0)
                .then(|| connection.ping_pong())
                .flatten();
            // GrpcStream drop时显式结束连接任务，避免keepalive任务把连接留到下一次失败。
            let (close_tx, close_rx) = tokio::sync::oneshot::channel();
            if let Some(mut ping_pong) = ping_pong {
                let (fail_tx, fail_rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = connection => {}
                        _ = close_rx => {}
                        _ = fail_rx => {}
                    }
                });
                // 与 grpc-go 客户端一致：keepalive 间隔下限 10 秒，未配置应答
                // 超时时使用 20 秒。当前每条 h2 连接只承载一个 RPC，
                // permit_without_stream 不改变该模型下的行为。
                let interval =
                    Duration::from_secs(u64::from(grpc.idle_timeout.unwrap_or(10)).max(10));
                let ack = Duration::from_secs(u64::from(
                    grpc.health_check_timeout
                        .filter(|seconds| *seconds > 0)
                        .unwrap_or(20),
                ));
                let mut fail_tx = fail_tx;
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = fail_tx.closed() => break,
                            _ = tokio::time::sleep(interval) => {}
                        }
                        let ping = tokio::select! {
                            biased;
                            _ = fail_tx.closed() => break,
                            result = tokio::time::timeout(ack, ping_pong.ping(h2::Ping::opaque())) => result,
                        };
                        match ping {
                            Ok(Ok(_)) => {}
                            _ => {
                                let _ = fail_tx.send(());
                                break;
                            }
                        }
                    }
                });
            } else {
                tokio::spawn(async move {
                    tokio::select! {
                        _ = connection => {}
                        _ = close_rx => {}
                    }
                });
            }
            let mut request = http::Request::builder()
                .method("POST")
                .uri(uri.as_str())
                .header("content-type", "application/grpc")
                .header("te", "trailers");
            if let Some(user_agent) = grpc_user_agent(grpc.user_agent.as_deref()) {
                request = request.header("user-agent", user_agent);
            }
            let request = request
                .body(())
                .map_err(|_| protocol_error("gRPC 请求头无效"))?;
            let (response, send) = send_request
                .send_request(request, false)
                .map_err(|error| protocol_error(format!("gRPC 建流失败: {error}")))?;
            // 不在此处等待响应头：上游可能直到收到首个 Hunk 才发送初始 metadata。
            // 首次读取时再等待并校验状态，避免与 VLESS 请求写入形成等待环。
            Ok(Upstream::from_parts(
                Box::new(GrpcStream::new(send, response, multi, close_tx)),
                local_addr,
                session,
            ))
        }
    }
}

/// Xray 的浏览器别名使用自身随机化版本；这里固定为对当前官方构建的静态快照，
/// 避免在无浏览器指纹实现时假装动态生成。自定义值原样发送。
#[cfg(not(feature = "transport-http"))]
pub(crate) async fn wrap_transport(
    stream: Upstream,
    proxy: &ProxyOutbound,
) -> io::Result<Upstream> {
    let Some(transport) = &proxy.transport else {
        return Ok(stream);
    };
    match transport {
        crate::config::OutboundTransport::Kcp(_) | crate::config::OutboundTransport::Quic(_) => {
            Ok(stream)
        }
        _ => Err(protocol_error(
            "当前构建未启用 transport-http 功能（编译时需启用 --features transport-http）",
        )),
    }
}

#[cfg(feature = "transport-http")]
mod http_transport_streams {
    use super::*;

    const GRPC_CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36";
    const GRPC_FIREFOX_UA: &str =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:155.0) Gecko/20100101 Firefox/155.0";
    const GRPC_EDGE_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36Edg/151.0.0.0";

    pub(super) fn grpc_user_agent(configured: Option<&str>) -> Option<&str> {
        match configured {
            // 官方构建在未配置 user_agent 时不发送该头；golang 别名同样不伪装。
            None | Some("") | Some("golang") => None,
            Some("chrome") => Some(GRPC_CHROME_UA),
            Some("firefox") => Some(GRPC_FIREFOX_UA),
            Some("edge") => Some(GRPC_EDGE_UA),
            Some(custom) => Some(custom),
        }
    }

    fn grpc_endpoint_authority(endpoint: &Target) -> String {
        match &endpoint.host {
            Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", endpoint.port),
            Host::Ip(ip) => format!("{ip}:{}", endpoint.port),
            Host::Domain(domain) => format!("{domain}:{}", endpoint.port),
        }
    }

    /// 按 Xray 语义选择 `:authority`：显式配置 > TLS server_name > 明文域名
    /// （不带端口）> 端点地址；REALITY 未显式配置时回落到端点地址。
    pub(super) fn grpc_authority(
        transport: &crate::config::GrpcClientTransport,
        proxy: &ProxyOutbound,
    ) -> String {
        if let Some(authority) = transport.authority.as_deref() {
            return authority.to_owned();
        }
        if let Some(tls) = &proxy.tls {
            return tls.server_name.to_str().into_owned();
        }
        if proxy.reality.is_none()
            && let Host::Domain(domain) = &proxy.endpoint.host
        {
            return domain.clone();
        }
        grpc_endpoint_authority(&proxy.endpoint)
    }

    #[derive(Clone, PartialEq, prost::Message)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) struct GrpcHunk {
        #[prost(bytes = "vec", tag = "1")]
        data: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) struct GrpcMultiHunk {
        #[prost(bytes = "vec", repeated, tag = "1")]
        data: Vec<Vec<u8>>,
    }

    const GRPC_MAX_MESSAGE: usize = 1024 * 1024;

    pub(super) fn grpc_frame(multi: bool, data: &[u8]) -> Vec<u8> {
        let payload = if multi {
            GrpcMultiHunk {
                data: vec![data.to_vec()],
            }
            .encode_to_vec()
        } else {
            GrpcHunk {
                data: data.to_vec(),
            }
            .encode_to_vec()
        };
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.push(0);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    fn grpc_payload(payload: &[u8], multi: bool) -> io::Result<Vec<u8>> {
        if multi {
            Ok(GrpcMultiHunk::decode(payload)
                .map_err(|_| protocol_error("gRPC MultiHunk 解码失败"))?
                .data
                .concat())
        } else {
            Ok(GrpcHunk::decode(payload)
                .map_err(|_| protocol_error("gRPC Hunk 解码失败"))?
                .data)
        }
    }

    /// h2 双向流上的 gRPC 字节流适配器。
    pub(super) struct GrpcStream {
        send: h2::SendStream<bytes::Bytes>,
        /// 初始响应尚未到达；首次读取时再等待，允许先发送业务 Hunk。
        response: Option<h2::client::ResponseFuture>,
        recv: Option<h2::RecvStream>,
        multi: bool,
        buffer: Vec<u8>,
        offset: usize,
        wire: Vec<u8>,
        /// 请求方向的DATA已结束，随后必须校验trailers。
        data_done: bool,
        /// 已收到合法grpc-status并确认成功，后续读取直接EOF。
        finished: bool,
        /// Trailers-Only响应或重复metadata中可能出现在初始响应头里。
        initial_status: Option<u32>,
        /// 流销毁时通知h2连接任务退出。
        close: Option<tokio::sync::oneshot::Sender<()>>,
    }

    impl GrpcStream {
        pub(super) fn new(
            send: h2::SendStream<bytes::Bytes>,
            response: h2::client::ResponseFuture,
            multi: bool,
            close: tokio::sync::oneshot::Sender<()>,
        ) -> Self {
            Self {
                send,
                response: Some(response),
                recv: None,
                multi,
                buffer: Vec::new(),
                offset: 0,
                wire: Vec::new(),
                data_done: false,
                finished: false,
                initial_status: None,
                close: Some(close),
            }
        }
    }

    impl Drop for GrpcStream {
        fn drop(&mut self) {
            if let Some(close) = self.close.take() {
                let _ = close.send(());
            }
        }
    }

    /// 读取一个单值 `grpc-status`；缺省返回 None，重复或非十进制即失败。
    fn grpc_status(headers: &http::HeaderMap) -> io::Result<Option<u32>> {
        let mut values = headers.get_all("grpc-status").iter();
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(protocol_error("gRPC 含重复 grpc-status"));
        }
        let text = value
            .to_str()
            .map_err(|_| protocol_error("gRPC grpc-status 非ASCII"))?;
        Ok(Some(text.trim().parse().map_err(|_| {
            protocol_error("gRPC grpc-status 不是十进制数字")
        })?))
    }

    /// 按 gRPC 规范解码百分号转义的 `grpc-message`，并限制错误文本长度。
    fn grpc_message(headers: &http::HeaderMap) -> Option<String> {
        let value = headers.get("grpc-message")?.to_str().ok()?;
        fn nibble(byte: u8) -> Option<u8> {
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            }
        }
        let bytes = value.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%'
                && index + 2 < bytes.len()
                && let (Some(high), Some(low)) =
                    (nibble(bytes[index + 1]), nibble(bytes[index + 2]))
            {
                decoded.push(high << 4 | low);
                index += 3;
            } else {
                decoded.push(bytes[index]);
                index += 1;
            }
        }
        Some(
            String::from_utf8_lossy(&decoded)
                .chars()
                .take(512)
                .collect::<String>(),
        )
    }

    fn grpc_status_error(status: u32, headers: &http::HeaderMap) -> io::Error {
        match grpc_message(headers).filter(|message| !message.is_empty()) {
            Some(message) => {
                protocol_error(format!("gRPC 上游返回 grpc-status {status}: {message}"))
            }
            None => protocol_error(format!("gRPC 上游返回 grpc-status {status}")),
        }
    }

    /// 客户端不支持任何压缩；响应头出现压缩或重复 content-type 时失败关闭。
    fn validate_grpc_response_headers(headers: &http::HeaderMap) -> io::Result<()> {
        let content_type = headers.get_all("content-type").iter().collect::<Vec<_>>();
        if content_type.len() != 1 {
            return Err(protocol_error("gRPC 响应 content-type 数量非法"));
        }
        let base = content_type[0]
            .to_str()
            .map_err(|_| protocol_error("gRPC 响应 content-type 非ASCII"))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let lower = base.to_ascii_lowercase();
        if lower != "application/grpc" && !lower.starts_with("application/grpc+") {
            return Err(protocol_error("gRPC 响应 content-type 非法"));
        }
        if headers.contains_key("content-encoding") {
            return Err(protocol_error("gRPC 响应不允许 content-encoding"));
        }
        if let Some(encoding) = headers.get("grpc-encoding")
            && !encoding
                .to_str()
                .is_ok_and(|value| value.trim().eq_ignore_ascii_case("identity"))
        {
            return Err(protocol_error("gRPC 响应压缩不受支持"));
        }
        Ok(())
    }

    impl AsyncRead for GrpcStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.as_mut().get_mut();
            if this.finished {
                return Poll::Ready(Ok(()));
            }
            if this.recv.is_none() {
                let mut response = this
                    .response
                    .take()
                    .ok_or_else(|| protocol_error("gRPC 响应缺失"))?;
                match Pin::new(&mut response).poll(cx) {
                    Poll::Ready(Ok(response)) => {
                        if response.status() != http::StatusCode::OK {
                            return Poll::Ready(Err(protocol_error(format!(
                                "gRPC 上游返回 HTTP 状态 {}",
                                response.status()
                            ))));
                        }
                        validate_grpc_response_headers(response.headers())?;
                        let initial = grpc_status(response.headers())?;
                        if let Some(status) = initial
                            && status != 0
                        {
                            return Poll::Ready(Err(grpc_status_error(status, response.headers())));
                        }
                        this.initial_status = initial;
                        this.recv = Some(response.into_body());
                    }
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(protocol_error(format!("gRPC 响应失败: {error}"))));
                    }
                    Poll::Pending => {
                        this.response = Some(response);
                        return Poll::Pending;
                    }
                }
            }
            let Self {
                recv,
                multi,
                buffer,
                offset,
                wire,
                data_done,
                finished,
                initial_status,
                ..
            } = this;
            let recv = recv.as_mut().expect("响应已解析");
            loop {
                if *offset < buffer.len() {
                    let count = buf.remaining().min(buffer.len() - *offset);
                    buf.put_slice(&buffer[*offset..*offset + count]);
                    *offset += count;
                    return Poll::Ready(Ok(()));
                }
                buffer.clear();
                *offset = 0;
                // 解析已到达的完整 gRPC 消息。
                while wire.len() >= 5 {
                    let length = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
                    if wire[0] != 0 || length > GRPC_MAX_MESSAGE {
                        return Poll::Ready(Err(protocol_error("gRPC 消息头非法")));
                    }
                    if wire.len() < 5 + length {
                        break;
                    }
                    let payload: Vec<u8> = wire[5..5 + length].to_vec();
                    wire.drain(..5 + length);
                    let decoded = grpc_payload(&payload, *multi)?;
                    if !decoded.is_empty() {
                        buffer.extend_from_slice(&decoded);
                    }
                }
                if !buffer.is_empty() {
                    continue;
                }
                if !*data_done {
                    match recv.poll_data(cx) {
                        Poll::Ready(Some(Ok(chunk))) => {
                            let _ = recv.flow_control().release_capacity(chunk.len());
                            wire.extend_from_slice(&chunk);
                            continue;
                        }
                        Poll::Ready(Some(Err(error))) => {
                            return Poll::Ready(Err(protocol_error(format!(
                                "gRPC 读取失败: {error}"
                            ))));
                        }
                        Poll::Ready(None) => *data_done = true,
                        Poll::Pending => return Poll::Pending,
                    }
                }
                // DATA已结束：任何残留半条消息都是截断；随后必须得到明确的成功状态。
                if !wire.is_empty() {
                    return Poll::Ready(Err(protocol_error("gRPC 消息在边界前结束")));
                }
                match recv.poll_trailers(cx) {
                    Poll::Ready(Ok(Some(trailers))) => {
                        let trailer_status = grpc_status(&trailers)?;
                        if let (Some(initial), Some(trailer)) = (*initial_status, trailer_status)
                            && initial != trailer
                        {
                            return Poll::Ready(Err(protocol_error(
                                "gRPC 初始响应头与trailers的grpc-status不一致",
                            )));
                        }
                        let Some(status) = trailer_status.or(*initial_status) else {
                            return Poll::Ready(Err(protocol_error(
                                "gRPC trailers 缺少 grpc-status，拒绝按成功结束",
                            )));
                        };
                        if status != 0 {
                            return Poll::Ready(Err(grpc_status_error(status, &trailers)));
                        }
                        *finished = true;
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Ok(None)) => {
                        // Trailers-Only 响应把 grpc-status 放在初始HEADERS中。
                        if *initial_status == Some(0) {
                            *finished = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(protocol_error(
                            "gRPC trailers 缺失，拒绝按成功结束",
                        )));
                    }
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(Err(protocol_error(format!(
                            "gRPC trailers 读取失败: {error}"
                        ))));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }

    impl AsyncWrite for GrpcStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let this = self.as_mut().get_mut();
            // 除数据本身外还需 5 字节前缀与 protobuf 长度开销；多请求一些，
            // 避免容量刚好等于数据长度时无法放入一条完整消息。
            this.send.reserve_capacity(buf.len().saturating_add(16));
            match this.send.poll_capacity(cx) {
                Poll::Ready(Some(Ok(capacity))) => {
                    // 一条 gRPC 消息必须完整放入本次 DATA 容量。
                    // 帧开销：5 字节前缀 + 1 字节 protobuf tag + 变长长度字段。
                    let mut take = buf.len().min(capacity.saturating_sub(7));
                    while take > 0 && grpc_frame(this.multi, &buf[..take]).len() > capacity {
                        take -= 1;
                    }
                    if take == 0 {
                        return Poll::Pending;
                    }
                    let frame = grpc_frame(this.multi, &buf[..take]);
                    this.send
                        .send_data(bytes::Bytes::from(frame), false)
                        .map_err(|error| protocol_error(format!("gRPC 写入失败: {error}")))?;
                    Poll::Ready(Ok(take))
                }
                Poll::Ready(Some(Err(error))) => {
                    Poll::Ready(Err(protocol_error(format!("gRPC 流控失败: {error}"))))
                }
                Poll::Ready(None) => Poll::Ready(Err(protocol_error("gRPC 流已关闭"))),
                Poll::Pending => Poll::Pending,
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            _cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            self.send
                .send_data(bytes::Bytes::new(), true)
                .map_err(|error| protocol_error(format!("gRPC 结束失败: {error}")))?;
            Poll::Ready(Ok(()))
        }
    }

    /// 把 WebSocket 消息流适配为字节流；只发送二进制帧，忽略 Pong。
    pub(super) struct WsStream<S> {
        inner: tokio_tungstenite::WebSocketStream<S>,
        buffer: Vec<u8>,
        offset: usize,
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
        pub(super) fn new(inner: tokio_tungstenite::WebSocketStream<S>) -> Self {
            Self {
                inner,
                buffer: Vec::new(),
                offset: 0,
            }
        }
    }

    fn ws_error(error: tokio_tungstenite::tungstenite::Error) -> io::Error {
        io::Error::other(format!("WebSocket 传输失败: {error}"))
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            use tokio_tungstenite::tungstenite::Message;
            let this = self.as_mut().get_mut();
            loop {
                if this.offset < this.buffer.len() {
                    let count = buf.remaining().min(this.buffer.len() - this.offset);
                    buf.put_slice(&this.buffer[this.offset..this.offset + count]);
                    this.offset += count;
                    return Poll::Ready(Ok(()));
                }
                this.buffer.clear();
                this.offset = 0;
                match Pin::new(&mut this.inner).poll_next(cx) {
                    Poll::Ready(Some(Ok(message))) => match message {
                        Message::Binary(data) => this.buffer.extend_from_slice(&data),
                        Message::Text(text) => this.buffer.extend_from_slice(text.as_bytes()),
                        Message::Ping(payload) => {
                            let _ = Pin::new(&mut this.inner).poll_ready(cx);
                            let _ = Pin::new(&mut this.inner).start_send(Message::Pong(payload));
                            let _ = Pin::new(&mut this.inner).poll_flush(cx);
                            continue;
                        }
                        Message::Pong(_) | Message::Frame(_) => continue,
                        Message::Close(_) => return Poll::Ready(Ok(())),
                    },
                    Poll::Ready(Some(Err(error))) => return Poll::Ready(Err(ws_error(error))),
                    Poll::Ready(None) => return Poll::Ready(Ok(())),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
    }

    impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            use tokio_tungstenite::tungstenite::Message;
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let this = self.as_mut().get_mut();
            std::task::ready!(Pin::new(&mut this.inner).poll_ready(cx)).map_err(ws_error)?;
            Pin::new(&mut this.inner)
                .start_send(Message::binary(buf.to_vec()))
                .map_err(ws_error)?;
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx).map_err(ws_error)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(
                std::task::ready!(Pin::new(&mut self.inner).poll_close(cx)).map_err(ws_error),
            )
        }
    }
}

#[cfg(all(test, feature = "transport-http"))]
use http_transport_streams::grpc_frame;
#[cfg(feature = "transport-http")]
use http_transport_streams::{GrpcStream, WsStream, grpc_authority, grpc_user_agent};

#[cfg(feature = "shadowsocks")]
fn shadowsocks_context() -> SharedContext {
    static CONTEXT: OnceLock<SharedContext> = OnceLock::new();
    CONTEXT
        .get_or_init(|| ShadowsocksContext::new_shared(ServerType::Local))
        .clone()
}

mod socks_http;
#[cfg(all(test, feature = "vless", feature = "vmess", feature = "transport-http"))]
use socks_http::socks5_request;
#[allow(unused_imports)]
pub(crate) use socks_http::socks5_udp_associate;
use socks_http::{http_connect, socks5_connect};
#[allow(unused_imports)]
pub use socks_http::{socks5_udp_encode, socks5_udp_parse};

fn authority(target: &Target) -> String {
    match &target.host {
        Host::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", target.port),
        Host::Ip(ip) => format!("{ip}:{}", target.port),
        Host::Domain(domain) => format!("{domain}:{}", target.port),
    }
}

fn protocol_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn denied(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.into())
}

#[cfg(all(test, feature = "vless", feature = "vmess", feature = "transport-http"))]
mod tests;
