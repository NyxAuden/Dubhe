//! 协议无关的 TCP 监听器实例与端口联合绑定辅助。

use super::*;
use crate::plugin::{BoxFuture, InboundInstance, InboundRunContext, StreamHandler, TcpHandler};

/// TCP 监听队列长度（Linux 内核会按 `net.core.somaxconn` 自动钳制，不报错）。
const TCP_LISTEN_BACKLOG: i32 = 1024;

/// 使用 `socket2` 构造 TCP 监听器：开启 `SO_REUSEADDR`、高 backlog（1024）、
/// Linux 尽力而为 `TCP_FASTOPEN`，以及仅在 Linux 非 `:0` 显式端口按需开启 `SO_REUSEPORT`。
pub(crate) fn bind_tcp_listener(address: SocketAddr, reuse_port: bool) -> io::Result<TcpListener> {
    let domain = socket2::Domain::for_address(address);
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    if reuse_port && address.port() != 0 {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reuse_port;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(TCP_LISTEN_BACKLOG)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let qlen: libc::c_int = 256;
        // SAFETY: `socket` 是已打开的有效 TCP fd，传入合法 `c_int` 指针及长度。
        let _ = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN,
                (&raw const qlen).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
    }
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

/// 使用 `socket2` 构造 UDP 监听套接字：开启 `SO_REUSEADDR`，并仅在 Linux 非 `:0` 显式端口
/// 按需开启 `SO_REUSEPORT`。
pub(crate) fn bind_udp_socket(address: SocketAddr, reuse_port: bool) -> io::Result<UdpSocket> {
    let domain = socket2::Domain::for_address(address);
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    if reuse_port && address.port() != 0 {
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = reuse_port;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    let std_socket: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_socket)
}

/// TCP 的临时端口分配不检查 UDP 命名空间；只对 :0 的该类冲突做有限重选。
/// 显式端口及其他错误原样失败，不能静默改写用户配置。
pub(super) async fn bind_tcp_udp(
    address: SocketAddr,
    reuse_port: bool,
) -> io::Result<(TcpListener, UdpSocket)> {
    bind_tcp_udp_with_reuse(address, reuse_port, move |addr| async move {
        bind_udp_socket(addr, reuse_port)
    })
    .await
}

#[cfg(test)]
#[allow(dead_code)]
pub(super) async fn bind_tcp_udp_with<F, Fut>(
    address: SocketAddr,
    bind_udp: F,
) -> io::Result<(TcpListener, UdpSocket)>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<UdpSocket>>,
{
    bind_tcp_udp_with_reuse(address, false, bind_udp).await
}

async fn bind_tcp_udp_with_reuse<F, Fut>(
    address: SocketAddr,
    reuse_port: bool,
    mut bind_udp: F,
) -> io::Result<(TcpListener, UdpSocket)>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<UdpSocket>>,
{
    for attempt in 0..32 {
        let tcp = bind_tcp_listener(address, reuse_port)?;
        match bind_udp(tcp.local_addr()?).await {
            Ok(udp) => return Ok((tcp, udp)),
            Err(error)
                if address.port() == 0
                    && error.kind() == io::ErrorKind::AddrInUse
                    && attempt < 31 =>
            {
                drop(tcp);
                tokio::task::yield_now().await;
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("有限循环的最后一次错误必返回")
}

/// 通用 TCP 入站实例：只持有监听套接字、准入限额与协议无关的 `TcpHandler`。
pub(super) struct TcpInbound {
    pub(super) tag: String,
    pub(super) address: SocketAddr,
    pub(super) socket: TcpListener,
    pub(super) handshakes: Arc<Semaphore>,
    pub(super) per_ip_handshakes: usize,
    pub(super) max_handshakes: usize,
    pub(super) route_classified: bool,
    pub(super) proxy_protocol: Option<Arc<proxy_protocol::TrustedProxies>>,
    pub(super) handler: Arc<dyn TcpHandler>,
    pub(super) detour: Option<Arc<dyn StreamHandler>>,
}

impl InboundInstance for TcpInbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.address)
    }

    fn as_detour(&self) -> Option<Arc<dyn StreamHandler>> {
        self.detour.clone()
    }

    #[cfg(test)]
    fn handshakes(&self) -> Option<Arc<Semaphore>> {
        Some(self.handshakes.clone())
    }

    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(async move {
            tracing::info!(event = "inbound_ready", inbound = self.tag);
            accept_loop(
                self.tag,
                self.socket,
                self.handshakes,
                self.per_ip_handshakes,
                self.max_handshakes,
                self.route_classified,
                self.proxy_protocol,
                self.handler,
                runtime,
            )
            .await
        })
    }
}

/// 这些入口由 `InboundSecurity` 提供 TLS/REALITY，而不是各自读取 `tls`。
#[cfg_attr(not(feature = "transport-http"), allow(dead_code))]
pub(super) fn uses_security(config: &Inbound) -> bool {
    matches!(
        config.transport,
        Some(
            InboundTransport::Ws(_)
                | InboundTransport::Grpc(_)
                | InboundTransport::Xhttp(_)
                | InboundTransport::HttpUpgrade(_)
        )
    )
}

/// REALITY 只在 EncryptedExtensions 中表达 ALPN，模板 ServerHello 不含 ALPN。
/// 这里按内层承载设置本端 TLS 允许的 ALPN，否则 gRPC/XHTTP 客户端看不到 h2。
#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "trojan",
        feature = "transport-http"
    )),
    allow(dead_code)
)]
pub(super) fn reality_alpn(config: &Inbound) -> Vec<Vec<u8>> {
    match &config.transport {
        Some(InboundTransport::Grpc(_)) => vec![b"h2".to_vec()],
        Some(InboundTransport::Xhttp(_)) => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        _ => Vec::new(),
    }
}

/// 新入口的路由拒绝已在 `Context` 分类；其余旧入口统计语义保持不变。
pub(super) fn is_route_classified(config: &Inbound) -> bool {
    config.reality().is_some()
        || matches!(
            config.transport,
            Some(
                InboundTransport::Ws(_)
                    | InboundTransport::Grpc(_)
                    | InboundTransport::HttpUpgrade(_)
                    | InboundTransport::Xhttp(_)
            )
        )
        || matches!(
            config.spec,
            InboundSpec::Naive(_)
                | InboundSpec::TrustTunnel(_)
                | InboundSpec::Sudoku(_)
                | InboundSpec::AnyTls(_)
                | InboundSpec::Snell(_)
                | InboundSpec::ShadowTls(_)
        )
}
