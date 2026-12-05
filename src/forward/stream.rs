//! 出站流抽象：`SyncStream`、`AsyncStream` 与 `Upstream`。

use super::*;

/// 同时具备读写、`Unpin` 与 `Send` 的装箱流。
///
/// trait object 只能附加 auto trait，因此用一个 supertrait 组合出装箱类型。
#[doc(hidden)]
/// 把非 `Sync` 的字节流包装成可共享类型；短临界区加锁，不跨 await。
#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "transport-http",
        feature = "nw3",
        feature = "wireguard",
        feature = "transport-kcp"
    )),
    allow(dead_code)
)]
struct SyncStream<S>(std::sync::Mutex<S>);

impl<S: AsyncRead + Unpin> AsyncRead for SyncStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut stream = self.0.lock().unwrap_or_else(|error| error.into_inner());
        std::pin::Pin::new(&mut *stream).poll_read(cx, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SyncStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buffer: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let mut stream = self.0.lock().unwrap_or_else(|error| error.into_inner());
        std::pin::Pin::new(&mut *stream).poll_write(cx, buffer)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut stream = self.0.lock().unwrap_or_else(|error| error.into_inner());
        std::pin::Pin::new(&mut *stream).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let mut stream = self.0.lock().unwrap_or_else(|error| error.into_inner());
        std::pin::Pin::new(&mut *stream).poll_shutdown(cx)
    }
}

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync + ?Sized> AsyncStream for T {}

pub(crate) type UpstreamStream = Box<dyn AsyncStream>;

enum UpstreamIo {
    DirectTcp(TcpStream),
    Boxed(UpstreamStream),
}

impl AsyncRead for UpstreamIo {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamIo {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::DirectTcp(stream) => std::pin::Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::Boxed(stream) => std::pin::Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::DirectTcp(stream) => stream.is_write_vectored(),
            Self::Boxed(stream) => stream.is_write_vectored(),
        }
    }
}

/// 统一出站流：直连 TCP，或到上游代理的 TLS。
///
/// 保留 TCP 层本地地址供 SOCKS5 应答使用；TLS 不改变该地址。
/// 直连 TCP 保持未装箱的 [`TcpStream`]，既免一次堆分配，也让 Linux kTLS 入站能直接走 `splice(2)`。
pub struct Upstream {
    inner: UpstreamIo,
    local_addr: Option<std::net::SocketAddr>,
    /// 管理接口的连接句柄；丢弃时自动从注册表注销。
    session: Option<Arc<Connection>>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

#[cfg_attr(not(feature = "vless"), allow(dead_code))]
impl Upstream {
    pub(crate) fn new(inner: UpstreamStream, local_addr: Option<std::net::SocketAddr>) -> Self {
        Self {
            inner: UpstreamIo::Boxed(inner),
            local_addr,
            session: None,
        }
    }

    pub(crate) fn new_direct_tcp(
        stream: TcpStream,
        local_addr: Option<std::net::SocketAddr>,
    ) -> Self {
        Self {
            inner: UpstreamIo::DirectTcp(stream),
            local_addr,
            session: None,
        }
    }

    /// 适配只要求 `Send` 的承载；锁只覆盖一次 poll，不跨 await 持有。
    pub(crate) fn new_send<S>(inner: S, local_addr: Option<std::net::SocketAddr>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new(
            Box::new(SyncStream(std::sync::Mutex::new(inner))),
            local_addr,
        )
    }

    pub(super) fn track(&mut self, session: Arc<Connection>) {
        self.session = Some(session);
    }

    /// 拆出底层流、本地地址与连接句柄，供上游协议包装（Shadowsocks）。
    pub(crate) fn into_parts(
        self,
    ) -> (
        UpstreamStream,
        Option<std::net::SocketAddr>,
        Option<Arc<Connection>>,
    ) {
        let boxed = match self.inner {
            UpstreamIo::DirectTcp(stream) => Box::new(stream) as UpstreamStream,
            UpstreamIo::Boxed(stream) => stream,
        };
        (boxed, self.local_addr, self.session)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn try_into_direct_tcp(self) -> Result<(TcpStream, Option<Arc<Connection>>), Self> {
        match self.inner {
            UpstreamIo::DirectTcp(stream) => Ok((stream, self.session)),
            UpstreamIo::Boxed(boxed) => Err(Self {
                inner: UpstreamIo::Boxed(boxed),
                local_addr: self.local_addr,
                session: self.session,
            }),
        }
    }

    /// 用包装后的流重建 `Upstream`，保留本地地址与管理接口句柄。
    pub(crate) fn from_parts(
        inner: UpstreamStream,
        local_addr: Option<std::net::SocketAddr>,
        session: Option<Arc<Connection>>,
    ) -> Self {
        Self {
            inner: UpstreamIo::Boxed(inner),
            local_addr,
            session,
        }
    }

    /// 用只要求 `Send` 的包装流重建 `Upstream`，保留本地地址与管理句柄。
    ///
    /// 记录层等类型可能包含非 `Sync` 的密码上下文；锁只覆盖单次 poll，不跨
    /// await，也不会把同一流并发暴露给多个任务。
    #[cfg_attr(not(feature = "anytls"), allow(dead_code))]
    pub(crate) fn from_parts_send<S>(
        inner: S,
        local_addr: Option<std::net::SocketAddr>,
        session: Option<Arc<Connection>>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::from_parts(
            Box::new(SyncStream(std::sync::Mutex::new(inner))),
            local_addr,
            session,
        )
    }

    /// 管理接口是否已请求关闭。**只做一次原子读**，不登记 waker。
    ///
    /// 转发路径每次 poll 都调用它；此前这里每次都拿一把互斥锁登记 waker，
    /// 即使绝大多数字节都由 `Ready(Ok(_))` 直接返回。
    fn close_error(&self) -> Option<io::Error> {
        let session = self.session.as_ref()?;
        session
            .is_closed()
            .then(|| io::Error::new(io::ErrorKind::ConnectionAborted, "连接已被管理接口关闭"))
    }

    /// 底层返回 `Pending` 时登记 waker，并复查一次关闭状态，避免「登记前
    /// 刚被取消」导致漏唤醒。
    fn park(&self, cx: &mut std::task::Context<'_>) -> Option<io::Error> {
        let session = self.session.as_ref()?;
        session.register_waker(cx.waker());
        session
            .is_closed()
            .then(|| io::Error::new(io::ErrorKind::ConnectionAborted, "连接已被管理接口关闭"))
    }

    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.local_addr
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "出站连接没有本地地址"))
    }
}

impl AsyncRead for Upstream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Some(error) = self.close_error() {
            return std::task::Poll::Ready(Err(error));
        }
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        match &result {
            std::task::Poll::Ready(Ok(())) => {
                if let Some(session) = &self.session {
                    session.add_download((buf.filled().len() - before) as u64);
                }
            }
            std::task::Poll::Pending => {
                if let Some(error) = self.park(cx) {
                    return std::task::Poll::Ready(Err(error));
                }
            }
            std::task::Poll::Ready(Err(_)) => {}
        }
        result
    }
}

impl AsyncWrite for Upstream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some(error) = self.close_error() {
            return std::task::Poll::Ready(Err(error));
        }
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        match &result {
            std::task::Poll::Ready(Ok(written)) => {
                if let Some(session) = &self.session {
                    session.add_upload(*written as u64);
                }
            }
            std::task::Poll::Pending => {
                if let Some(error) = self.park(cx) {
                    return std::task::Poll::Ready(Err(error));
                }
            }
            std::task::Poll::Ready(Err(_)) => {}
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if let Some(error) = self.close_error() {
            return std::task::Poll::Ready(Err(error));
        }
        let result = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        if let std::task::Poll::Pending = &result
            && let Some(error) = self.park(cx)
        {
            return std::task::Poll::Ready(Err(error));
        }
        result
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some(error) = self.close_error() {
            return std::task::Poll::Ready(Err(error));
        }
        let result = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        match &result {
            std::task::Poll::Ready(Ok(written)) => {
                if let Some(session) = &self.session {
                    session.add_upload(*written as u64);
                }
            }
            std::task::Poll::Pending => {
                if let Some(error) = self.park(cx) {
                    return std::task::Poll::Ready(Err(error));
                }
            }
            std::task::Poll::Ready(Err(_)) => {}
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
