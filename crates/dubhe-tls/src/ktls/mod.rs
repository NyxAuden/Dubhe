//! Linux kTLS（内核态 TLS 加密/解密卸载）与无缓冲握手提取层。
//!
//! 设计原则：
//! - 使用 `rustls::server::UnbufferedServerConnection` + `dangerous_into_kernel_connection()`
//!   精确控制 TLS 记录边界，避免缓冲式 `ServerConnection` 的私有 deframer 残留半条密文导致流错位；
//! - 在开始握手前通过 `setsockopt(IPPROTO_TCP, TCP_ULP, "tls")` 探测内核能力；内核未加载 `tls`
//!   模块或非 Linux 平台时自动回落标准用户态 `tokio_rustls`，绝不丢弃任何连接；
//! - Linux `TLS_RX` 路径通过 `recvmsg` 读取 `TLS_GET_RECORD_TYPE` 控制消息：
//!   将 `close_notify` 告警映射为正常 EOF，并借助 `rustls::kernel::KernelConnection` 透明处理
//!   TLS 1.3 对端发起的 `KeyUpdate`。

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use rustls::ServerConfig;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

mod abi;
mod handshake;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(test)]
mod tests;

pub use abi::{
    KtlsCryptoInfo, TLS_1_2_VERSION, TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128,
    TLS_CIPHER_AES_GCM_256, TLS_CIPHER_CHACHA20_POLY1305, Tls12CryptoInfoAesGcm128,
    Tls12CryptoInfoAesGcm256, Tls12CryptoInfoChacha20Poly1305, TlsCryptoInfo,
};
#[allow(unused_imports)]
pub(crate) use handshake::{ExtractedHandshake, confidentiality_limit, handshake_unbuffered};
#[cfg(target_os = "linux")]
pub use linux::{KtlsReadHalf, KtlsRxEvent, KtlsStream, KtlsWriteHalf};

/// 服务端 kTLS 配置开关。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KtlsOptions {
    pub kernel_tx: bool,
    pub kernel_rx: bool,
}

impl KtlsOptions {
    pub const fn enabled(self) -> bool {
        self.kernel_tx && self.kernel_rx
    }
}

/// 服务端 TCP/TLS 接受后的统一流抽象：支持零开销静态分派的用户态 TLS 与 Linux kTLS。
pub enum ServerTlsStream {
    Userspace(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    #[cfg(target_os = "linux")]
    Ktls(Box<KtlsStream>),
}

/// 拆分后的服务端 TLS 读半部；Linux kTLS 下共享 `Arc<TcpStream>`，完全消除 `BiLock` 读写锁竞争。
pub enum ServerTlsReadHalf {
    Userspace(tokio::io::ReadHalf<Box<tokio_rustls::server::TlsStream<TcpStream>>>),
    #[cfg(target_os = "linux")]
    Ktls(KtlsReadHalf),
}

/// 拆分后的服务端 TLS 写半部；Linux kTLS 下与读半部完全并行无锁竞争。
pub enum ServerTlsWriteHalf {
    Userspace(tokio::io::WriteHalf<Box<tokio_rustls::server::TlsStream<TcpStream>>>),
    #[cfg(target_os = "linux")]
    Ktls(KtlsWriteHalf),
}

impl ServerTlsStream {
    pub fn server_name(&self) -> Option<&str> {
        match self {
            Self::Userspace(stream) => stream.get_ref().1.server_name(),
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => stream.sni.as_deref(),
        }
    }

    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        match self {
            Self::Userspace(stream) => stream.get_ref().1.alpn_protocol(),
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => stream.alpn.as_deref(),
        }
    }

    pub fn is_ktls(&self) -> bool {
        match self {
            Self::Userspace(_) => false,
            #[cfg(target_os = "linux")]
            Self::Ktls(_) => true,
        }
    }

    #[cfg(target_os = "linux")]
    pub fn ktls_mut(&mut self) -> Option<&mut KtlsStream> {
        match self {
            Self::Ktls(stream) => Some(stream.as_mut()),
            Self::Userspace(_) => None,
        }
    }

    /// 将服务端 TLS 流拆分为独立的读半部与写半部。
    ///
    /// Linux kTLS 路径直接共享 `Arc<TcpStream>`，避免 `tokio::io::split` 的 `BiLock` 读写互斥。
    pub fn into_split(self) -> (ServerTlsReadHalf, ServerTlsWriteHalf) {
        match self {
            Self::Userspace(stream) => {
                let (read, write) = tokio::io::split(stream);
                (
                    ServerTlsReadHalf::Userspace(read),
                    ServerTlsWriteHalf::Userspace(write),
                )
            }
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => {
                let (read, write) = stream.into_split();
                (
                    ServerTlsReadHalf::Ktls(read),
                    ServerTlsWriteHalf::Ktls(write),
                )
            }
        }
    }
}

impl AsyncRead for ServerTlsReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Userspace(read) => Pin::new(read).poll_read(cx, buf),
            #[cfg(target_os = "linux")]
            Self::Ktls(read) => Pin::new(read).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ServerTlsWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Userspace(write) => Pin::new(write).poll_write(cx, buf),
            #[cfg(target_os = "linux")]
            Self::Ktls(write) => Pin::new(write).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Userspace(write) => Pin::new(write).poll_write_vectored(cx, bufs),
            #[cfg(target_os = "linux")]
            Self::Ktls(write) => Pin::new(write).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Userspace(write) => write.is_write_vectored(),
            #[cfg(target_os = "linux")]
            Self::Ktls(write) => write.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Userspace(write) => Pin::new(write).poll_flush(cx),
            #[cfg(target_os = "linux")]
            Self::Ktls(write) => Pin::new(write).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Userspace(write) => Pin::new(write).poll_shutdown(cx),
            #[cfg(target_os = "linux")]
            Self::Ktls(write) => Pin::new(write).poll_shutdown(cx),
        }
    }
}

impl AsyncRead for ServerTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Userspace(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ServerTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Userspace(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Userspace(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Userspace(stream) => stream.is_write_vectored(),
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Userspace(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Userspace(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            #[cfg(target_os = "linux")]
            Self::Ktls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

/// 尝试在 TCP 连接上执行 kTLS 握手与内核卸载；非 Linux 或内核不支持 `TCP_ULP=tls`
/// 时透明回落至标准用户态 `tokio_rustls`，绝不中断连接。
pub(crate) async fn accept_tcp_with_fallback(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    ktls: KtlsOptions,
) -> io::Result<ServerTlsStream> {
    #[cfg(target_os = "linux")]
    if ktls.enabled() && linux::try_attach_tcp_ulp(&stream) {
        return linux::accept_linux_ktls(stream, config).await;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ktls;

    let accepted = tokio_rustls::TlsAcceptor::from(config)
        .accept(stream)
        .await?;
    Ok(ServerTlsStream::Userspace(Box::new(accepted)))
}
