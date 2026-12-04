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

use rustls::{
    ConnectionTrafficSecrets, ProtocolVersion, ServerConfig,
    kernel::KernelConnection,
    server::{ServerConnectionData, UnbufferedServerConnection},
    unbuffered::{ConnectionState, EncodeError},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
};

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

/// Linux `<linux/tls.h>` 稳定 UAPI 常量（主机字节序）。
pub const TLS_1_2_VERSION: u16 = 0x0303;
pub const TLS_1_3_VERSION: u16 = 0x0304;
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

#[cfg(target_os = "linux")]
const TCP_ULP: libc::c_int = 31;
#[cfg(target_os = "linux")]
const SOL_TLS: libc::c_int = 282;
#[cfg(target_os = "linux")]
const TLS_TX: libc::c_int = 1;
#[cfg(target_os = "linux")]
const TLS_RX: libc::c_int = 2;
#[cfg(target_os = "linux")]
const TLS_SET_RECORD_TYPE: libc::c_int = 1;
#[cfg(target_os = "linux")]
const TLS_GET_RECORD_TYPE: libc::c_int = 2;

#[cfg(target_os = "linux")]
const TLS_RECORD_TYPE_ALERT: u8 = 21;
#[cfg(target_os = "linux")]
const TLS_RECORD_TYPE_HANDSHAKE: u8 = 22;
#[cfg(target_os = "linux")]
const TLS_RECORD_TYPE_DATA: u8 = 23;
#[cfg(target_os = "linux")]
const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;
#[cfg(target_os = "linux")]
const TLS_HANDSHAKE_KEY_UPDATE: u8 = 24;

/// 无缓冲握手接收缓冲区上限（防御握手阶段大包膨胀）。
const MAX_HANDSHAKE_INCOMING: usize = 64 * 1024;
const INITIAL_HANDSHAKE_BUF: usize = 18 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsCryptoInfo {
    pub version: u16,
    pub cipher_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tls12CryptoInfoAesGcm128 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 16],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tls12CryptoInfoAesGcm256 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 8],
    pub key: [u8; 32],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Tls12CryptoInfoChacha20Poly1305 {
    pub info: TlsCryptoInfo,
    pub iv: [u8; 12],
    pub key: [u8; 32],
    pub salt: [u8; 0],
    pub rec_seq: [u8; 8],
}

/// 对应 Linux `setsockopt(SOL_TLS, TLS_TX/TLS_RX, ...)` 的密钥结构。
pub enum KtlsCryptoInfo {
    AesGcm128(Tls12CryptoInfoAesGcm128),
    AesGcm256(Tls12CryptoInfoAesGcm256),
    Chacha20Poly1305(Tls12CryptoInfoChacha20Poly1305),
}

impl Drop for KtlsCryptoInfo {
    fn drop(&mut self) {
        // 离开作用域立即擦除栈上密钥材料，避免残留在用户态栈帧中。
        match self {
            Self::AesGcm128(info) => {
                zeroize_bytes(&mut info.key);
                zeroize_bytes(&mut info.iv);
                zeroize_bytes(&mut info.salt);
            }
            Self::AesGcm256(info) => {
                zeroize_bytes(&mut info.key);
                zeroize_bytes(&mut info.iv);
                zeroize_bytes(&mut info.salt);
            }
            Self::Chacha20Poly1305(info) => {
                zeroize_bytes(&mut info.key);
                zeroize_bytes(&mut info.iv);
            }
        }
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for slot in bytes {
        // SAFETY: `slot` 是有效可写的可变引用。
        unsafe { std::ptr::write_volatile(slot, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl KtlsCryptoInfo {
    /// 将 rustls 导出的流量密钥转换为 Linux kTLS UAPI 结构。
    pub fn from_rustls(
        version: ProtocolVersion,
        seq: u64,
        secrets: ConnectionTrafficSecrets,
    ) -> io::Result<Self> {
        let tls_version = match version {
            ProtocolVersion::TLSv1_3 => TLS_1_3_VERSION,
            ProtocolVersion::TLSv1_2 => TLS_1_2_VERSION,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "kTLS 仅支持 TLS 1.2 与 TLS 1.3",
                ));
            }
        };
        let rec_seq = seq.to_be_bytes();
        match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
                let key_slice = key.as_ref();
                let iv_slice = iv.as_ref();
                if key_slice.len() != 16 || iv_slice.len() != 12 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kTLS AES-128-GCM 密钥或 IV 长度异常",
                    ));
                }
                let mut key_arr = [0u8; 16];
                let mut salt_arr = [0u8; 4];
                let mut iv_arr = [0u8; 8];
                key_arr.copy_from_slice(key_slice);
                salt_arr.copy_from_slice(&iv_slice[..4]);
                iv_arr.copy_from_slice(&iv_slice[4..12]);
                Ok(Self::AesGcm128(Tls12CryptoInfoAesGcm128 {
                    info: TlsCryptoInfo {
                        version: tls_version,
                        cipher_type: TLS_CIPHER_AES_GCM_128,
                    },
                    iv: iv_arr,
                    key: key_arr,
                    salt: salt_arr,
                    rec_seq,
                }))
            }
            ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
                let key_slice = key.as_ref();
                let iv_slice = iv.as_ref();
                if key_slice.len() != 32 || iv_slice.len() != 12 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kTLS AES-256-GCM 密钥或 IV 长度异常",
                    ));
                }
                let mut key_arr = [0u8; 32];
                let mut salt_arr = [0u8; 4];
                let mut iv_arr = [0u8; 8];
                key_arr.copy_from_slice(key_slice);
                salt_arr.copy_from_slice(&iv_slice[..4]);
                iv_arr.copy_from_slice(&iv_slice[4..12]);
                Ok(Self::AesGcm256(Tls12CryptoInfoAesGcm256 {
                    info: TlsCryptoInfo {
                        version: tls_version,
                        cipher_type: TLS_CIPHER_AES_GCM_256,
                    },
                    iv: iv_arr,
                    key: key_arr,
                    salt: salt_arr,
                    rec_seq,
                }))
            }
            ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                let key_slice = key.as_ref();
                let iv_slice = iv.as_ref();
                if key_slice.len() != 32 || iv_slice.len() != 12 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "kTLS ChaCha20-Poly1305 密钥或 IV 长度异常",
                    ));
                }
                let mut key_arr = [0u8; 32];
                let mut iv_arr = [0u8; 12];
                key_arr.copy_from_slice(key_slice);
                iv_arr.copy_from_slice(iv_slice);
                Ok(Self::Chacha20Poly1305(Tls12CryptoInfoChacha20Poly1305 {
                    info: TlsCryptoInfo {
                        version: tls_version,
                        cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                    },
                    iv: iv_arr,
                    key: key_arr,
                    salt: [],
                    rec_seq,
                }))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "当前协商的 TLS 密码套件不支持 kTLS",
            )),
        }
    }

    #[cfg(target_os = "linux")]
    fn as_ptr_and_len(&self) -> (*const libc::c_void, libc::socklen_t) {
        match self {
            Self::AesGcm128(info) => (
                (info as *const Tls12CryptoInfoAesGcm128).cast(),
                std::mem::size_of::<Tls12CryptoInfoAesGcm128>() as libc::socklen_t,
            ),
            Self::AesGcm256(info) => (
                (info as *const Tls12CryptoInfoAesGcm256).cast(),
                std::mem::size_of::<Tls12CryptoInfoAesGcm256>() as libc::socklen_t,
            ),
            Self::Chacha20Poly1305(info) => (
                (info as *const Tls12CryptoInfoChacha20Poly1305).cast(),
                std::mem::size_of::<Tls12CryptoInfoChacha20Poly1305>() as libc::socklen_t,
            ),
        }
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

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct ExtractedHandshake {
    pub(crate) tx: KtlsCryptoInfo,
    pub(crate) rx: KtlsCryptoInfo,
    pub(crate) kernel: KernelConnection<ServerConnectionData>,
    pub(crate) prefix: Vec<u8>,
    pub(crate) peer_closed: bool,
    pub(crate) sni: Option<String>,
    pub(crate) alpn: Option<Vec<u8>>,
}

/// 读取密码套件的 AEAD 单密钥保密记录上限（通过公开变体字段访问，不依赖 rustls 私有辅助方法）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn confidentiality_limit(suite: rustls::SupportedCipherSuite) -> u64 {
    match suite {
        rustls::SupportedCipherSuite::Tls13(inner) => inner.common.confidentiality_limit,
        rustls::SupportedCipherSuite::Tls12(inner) => inner.common.confidentiality_limit,
    }
}

/// 使用 `UnbufferedServerConnection` 执行服务端 TLS 握手，并在精确 TLS 记录边界提取
/// kTLS 所需的对称密钥、序列号与已解密的粘包前置明文。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) async fn handshake_unbuffered(
    stream: &mut TcpStream,
    config: Arc<ServerConfig>,
) -> io::Result<ExtractedHandshake> {
    let mut conn = UnbufferedServerConnection::new(config).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TLS 初始化失败: {err}"),
        )
    })?;
    let mut incoming = vec![0u8; INITIAL_HANDSHAKE_BUF];
    let mut incoming_used = 0usize;
    let mut outgoing = Vec::with_capacity(4096);
    let mut prefix = Vec::new();
    let mut peer_closed = false;

    loop {
        let mut discard = 0usize;
        let mut need_read = false;
        let mut need_flush = false;
        let mut ready_to_extract = false;

        let status = conn.process_tls_records(&mut incoming[..incoming_used]);
        discard += status.discard;

        match status.state {
            Ok(ConnectionState::EncodeTlsData(mut state)) => {
                encode_into(&mut state, &mut outgoing)?;
            }
            Ok(ConnectionState::TransmitTlsData(state)) => {
                need_flush = true;
                state.done();
            }
            Ok(ConnectionState::BlockedHandshake) => {
                need_read = true;
            }
            Ok(ConnectionState::ReadTraffic(mut state)) => {
                while let Some(record) = state.next_record() {
                    let record = record.map_err(|err| {
                        io::Error::new(io::ErrorKind::InvalidData, format!("TLS 解密失败: {err}"))
                    })?;
                    discard += record.discard;
                    prefix.extend_from_slice(record.payload);
                }
            }
            Ok(ConnectionState::PeerClosed) => {
                peer_closed = true;
                ready_to_extract = true;
            }
            Ok(ConnectionState::Closed) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TLS 握手期间连接已关闭",
                ));
            }
            Ok(ConnectionState::WriteTraffic(_)) => {
                ready_to_extract = true;
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "kTLS 握手遇到不支持的连接状态",
                ));
            }
            Err(err) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("TLS 握手失败: {err}"),
                ));
            }
        }

        if discard > 0 {
            if discard >= incoming_used {
                incoming_used = 0;
            } else {
                incoming.copy_within(discard..incoming_used, 0);
                incoming_used -= discard;
            }
        }

        if need_flush && !outgoing.is_empty() {
            stream.write_all(&outgoing).await?;
            outgoing.clear();
        }

        if ready_to_extract {
            if !outgoing.is_empty() {
                stream.write_all(&outgoing).await?;
                outgoing.clear();
            }
            if incoming_used == 0 {
                break;
            }
            // 若 ClientFinished 后紧跟一条尚未收全的半条密文记录，继续读满该记录由
            // rustls 解密进 `prefix`，保证切换到内核 kTLS 时 TCP 流精确对齐记录边界。
            need_read = true;
        }

        if need_read {
            if incoming_used == incoming.len() {
                if incoming.len() >= MAX_HANDSHAKE_INCOMING {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 握手接收缓冲超出上限",
                    ));
                }
                let next_len = (incoming.len() * 2).min(MAX_HANDSHAKE_INCOMING);
                incoming.resize(next_len, 0);
            }
            let n = stream.read(&mut incoming[incoming_used..]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TLS 握手期间对端关闭连接",
                ));
            }
            incoming_used += n;
        }
    }

    let sni = conn.server_name().map(str::to_owned);
    let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
    let (secrets, kernel) = conn
        .dangerous_into_kernel_connection()
        .map_err(|err| io::Error::other(format!("kTLS 密钥提取失败: {err}")))?;
    let version = kernel.protocol_version();
    let tx = KtlsCryptoInfo::from_rustls(version, secrets.tx.0, secrets.tx.1)?;
    let rx = KtlsCryptoInfo::from_rustls(version, secrets.rx.0, secrets.rx.1)?;

    Ok(ExtractedHandshake {
        tx,
        rx,
        kernel,
        prefix,
        peer_closed,
        sni,
        alpn,
    })
}

fn encode_into(
    state: &mut rustls::unbuffered::EncodeTlsData<'_, ServerConnectionData>,
    outgoing: &mut Vec<u8>,
) -> io::Result<()> {
    let start = outgoing.len();
    let mut cap = 4096usize;
    loop {
        outgoing.resize(start + cap, 0);
        match state.encode(&mut outgoing[start..]) {
            Ok(written) => {
                outgoing.truncate(start + written);
                return Ok(());
            }
            Err(EncodeError::InsufficientSize(err)) => {
                cap = err.required_size;
            }
            Err(EncodeError::AlreadyEncoded) => {
                outgoing.truncate(start);
                return Ok(());
            }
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
    if ktls.enabled() && try_attach_tcp_ulp(&stream) {
        return accept_linux_ktls(stream, config).await;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ktls;

    let accepted = tokio_rustls::TlsAcceptor::from(config)
        .accept(stream)
        .await?;
    Ok(ServerTlsStream::Userspace(Box::new(accepted)))
}

#[cfg(target_os = "linux")]
fn try_attach_tcp_ulp(stream: &TcpStream) -> bool {
    use std::os::fd::AsRawFd;
    const ULP_TLS: &[u8] = b"tls\0";
    // SAFETY: `fd` 为当前有效 TCP 套接字，`ULP_TLS` 为以 NUL 结尾的常量字符串。
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_ULP,
            ULP_TLS.as_ptr().cast(),
            ULP_TLS.len() as libc::socklen_t,
        )
    };
    rc == 0
}

#[cfg(target_os = "linux")]
fn install_ktls_direction(
    fd: std::os::fd::RawFd,
    direction: libc::c_int,
    info: &KtlsCryptoInfo,
) -> io::Result<()> {
    let (ptr, len) = info.as_ptr_and_len();
    // SAFETY: `info` 满足 Linux `<linux/tls.h>` `#[repr(C)]` ABI 布局，指针在调用期间有效。
    let rc = unsafe { libc::setsockopt(fd, SOL_TLS, direction, ptr, len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
async fn accept_linux_ktls(
    mut stream: TcpStream,
    config: Arc<ServerConfig>,
) -> io::Result<ServerTlsStream> {
    use std::os::fd::AsRawFd;

    let extracted = handshake_unbuffered(&mut stream, config).await?;
    let fd = stream.as_raw_fd();
    install_ktls_direction(fd, TLS_TX, &extracted.tx)?;
    install_ktls_direction(fd, TLS_RX, &extracted.rx)?;
    let confidentiality_limit = confidentiality_limit(extracted.kernel.negotiated_cipher_suite());
    Ok(ServerTlsStream::Ktls(Box::new(KtlsStream {
        stream: Arc::new(stream),
        shared: Arc::new(std::sync::Mutex::new(KtlsShared {
            kernel: extracted.kernel,
            tx_records_est: 0,
            confidentiality_limit,
        })),
        prefix: extracted.prefix,
        prefix_offset: 0,
        peer_closed: extracted.peer_closed,
        sni: extracted.sni,
        alpn: extracted.alpn,
    })))
}

#[cfg(target_os = "linux")]
struct KtlsShared {
    kernel: KernelConnection<ServerConnectionData>,
    tx_records_est: u64,
    confidentiality_limit: u64,
}

#[cfg(target_os = "linux")]
impl KtlsShared {
    fn handle_control_record(
        &mut self,
        fd: std::os::fd::RawFd,
        record_type: u8,
        payload: &[u8],
    ) -> io::Result<bool> {
        match record_type {
            TLS_RECORD_TYPE_ALERT => {
                // TLS Alert 为 2 字节 [level, description]；description == 0 表示 close_notify。
                if payload.len() >= 2 && payload[1] == TLS_ALERT_CLOSE_NOTIFY {
                    return Ok(true);
                }
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "kTLS 收到对端致命 TLS Alert",
                ))
            }
            TLS_RECORD_TYPE_HANDSHAKE => {
                // TLS 1.3 KeyUpdate 握手消息格式：[type=24, len_hi=0, len_mid=0, len_lo=1, request_update]
                if payload.len() >= 5
                    && payload[0] == TLS_HANDSHAKE_KEY_UPDATE
                    && payload[1] == 0
                    && payload[2] == 0
                    && payload[3] == 1
                {
                    let request_update = payload[4];
                    if request_update > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "kTLS 收到非法 TLS 1.3 KeyUpdate 参数",
                        ));
                    }
                    let version = self.kernel.protocol_version();
                    let (rx_seq, rx_secret) = self.kernel.update_rx_secret().map_err(|err| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("kTLS RX 密钥更新失败: {err}"),
                        )
                    })?;
                    let rx_info = KtlsCryptoInfo::from_rustls(version, rx_seq, rx_secret)?;
                    install_ktls_direction(fd, TLS_RX, &rx_info)?;

                    if request_update == 1 {
                        // 先用旧 TX 密钥发出 KeyUpdate(update_not_requested)，再切换内核 TX 密钥。
                        let reply = [TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0];
                        send_ktls_control_record(fd, TLS_RECORD_TYPE_HANDSHAKE, &reply)?;
                        let (tx_seq, tx_secret) =
                            self.kernel.update_tx_secret().map_err(|err| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("kTLS TX 密钥更新失败: {err}"),
                                )
                            })?;
                        let tx_info = KtlsCryptoInfo::from_rustls(version, tx_seq, tx_secret)?;
                        install_ktls_direction(fd, TLS_TX, &tx_info)?;
                        self.tx_records_est = 0;
                    }
                    return Ok(false);
                }
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kTLS 收到未预期的握手后消息",
                ))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kTLS 收到未知 TLS 记录类型",
            )),
        }
    }

    fn check_and_account_tx(&mut self, bytes: usize) -> io::Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        // Linux kTLS 按最高 16 KiB 分片生成 TLS 记录；估算记录计数并在触及
        // AEAD 保密上限前安全终止连接（避免 nonce/标签重用风险）。
        let est = (bytes as u64).div_ceil(16_384);
        self.tx_records_est = self.tx_records_est.saturating_add(est);
        if self.tx_records_est >= self.confidentiality_limit {
            return Err(io::Error::other(
                "kTLS 单连接接近密码套件保密上限，已安全断开",
            ));
        }
        Ok(())
    }
}

/// Linux 内核态 kTLS 流封装。
#[cfg(target_os = "linux")]
pub struct KtlsStream {
    stream: Arc<TcpStream>,
    shared: Arc<std::sync::Mutex<KtlsShared>>,
    prefix: Vec<u8>,
    prefix_offset: usize,
    peer_closed: bool,
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
}

/// Linux kTLS 读半部（与写半部无 `BiLock` 锁竞争）。
#[cfg(target_os = "linux")]
pub struct KtlsReadHalf {
    stream: Arc<TcpStream>,
    shared: Arc<std::sync::Mutex<KtlsShared>>,
    prefix: Vec<u8>,
    prefix_offset: usize,
    peer_closed: bool,
}

/// Linux kTLS 写半部（与读半部无 `BiLock` 锁竞争）。
#[cfg(target_os = "linux")]
pub struct KtlsWriteHalf {
    stream: Arc<TcpStream>,
    shared: Arc<std::sync::Mutex<KtlsShared>>,
}

#[cfg(target_os = "linux")]
impl KtlsStream {
    pub fn into_split(self) -> (KtlsReadHalf, KtlsWriteHalf) {
        (
            KtlsReadHalf {
                stream: self.stream.clone(),
                shared: self.shared.clone(),
                prefix: self.prefix,
                prefix_offset: self.prefix_offset,
                peer_closed: self.peer_closed,
            },
            KtlsWriteHalf {
                stream: self.stream,
                shared: self.shared,
            },
        )
    }

    /// 供 Linux `splice(2)` 零拷贝转发路径访问底层已启用 kTLS 的 TCP 套接字。
    pub fn tcp_stream(&self) -> &TcpStream {
        &self.stream
    }

    /// 取出握手粘包前置明文（若存在），供进入 `splice(2)` 前先刷入对端。
    pub fn take_prefix(&mut self) -> Vec<u8> {
        if self.prefix_offset >= self.prefix.len() {
            self.prefix.clear();
            self.prefix_offset = 0;
            return Vec::new();
        }
        let rest = self.prefix[self.prefix_offset..].to_vec();
        self.prefix.clear();
        self.prefix_offset = 0;
        rest
    }

    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// 当 `splice(ktls_fd -> pipe)` 返回 `EIO` 时读取一条 TLS 控制记录（如 `close_notify`
    /// 或 TLS 1.3 `KeyUpdate`），返回：
    /// - `Ok(KtlsRxEvent::Eof)`：对端已发送 `close_notify` 或关闭连接；
    /// - `Ok(KtlsRxEvent::ControlHandled)`：已透明完成密钥更新，可继续 `splice`；
    /// - `Ok(KtlsRxEvent::Data(bytes))`：实际读出一段应用数据（极罕见竞态），调用方应写入目标。
    pub fn handle_rx_control(&self, scratch: &mut [u8]) -> io::Result<KtlsRxEvent> {
        use std::os::fd::AsRawFd;
        let fd = self.stream.as_raw_fd();
        let (n, record_type) = recv_ktls_record(fd, scratch)?;
        if n == 0 {
            return Ok(KtlsRxEvent::Eof);
        }
        if record_type == TLS_RECORD_TYPE_DATA {
            return Ok(KtlsRxEvent::Data(n));
        }
        let is_eof = self
            .shared
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .handle_control_record(fd, record_type, &scratch[..n])?;
        if is_eof {
            Ok(KtlsRxEvent::Eof)
        } else {
            Ok(KtlsRxEvent::ControlHandled)
        }
    }

    /// 记录通过 `splice(pipe -> ktls_fd)` 发出的明文字节并校验 AEAD 保密上限。
    pub fn account_tx(&self, bytes: usize) -> io::Result<()> {
        self.shared
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .check_and_account_tx(bytes)
    }

    /// 向对端发送 TLS `close_notify` 告警并关闭 TCP 写半部。
    pub fn shutdown_write(&self) {
        use std::os::fd::AsRawFd;
        let fd = self.stream.as_raw_fd();
        let _ = send_ktls_control_record(fd, TLS_RECORD_TYPE_ALERT, &[1, TLS_ALERT_CLOSE_NOTIFY]);
        // SAFETY: `fd` 为当前有效 TCP 套接字，`SHUT_WR` 仅半关闭写方向。
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_WR);
        }
    }
}

/// `KtlsStream::handle_rx_control` 的处理结果。
#[cfg(target_os = "linux")]
pub enum KtlsRxEvent {
    Eof,
    ControlHandled,
    Data(usize),
}

#[cfg(all(target_os = "linux", target_env = "musl"))]
fn linux_cmsg_len(len: u32) -> libc::socklen_t {
    len
}

#[cfg(all(target_os = "linux", not(target_env = "musl")))]
fn linux_cmsg_len(len: u32) -> libc::size_t {
    len as libc::size_t
}

#[cfg(target_os = "linux")]
fn recv_ktls_record(fd: std::os::fd::RawFd, dst: &mut [u8]) -> io::Result<(usize, u8)> {
    let mut iov = libc::iovec {
        iov_base: dst.as_mut_ptr().cast(),
        iov_len: dst.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    // SAFETY: 全零初始化符合 POSIX `msghdr` 要求。
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = linux_cmsg_len(cmsg_buf.len() as u32);

    // SAFETY: `fd`、`iov`、`cmsg_buf` 指针及长度均有效。
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n == 0 {
        return Ok((0, TLS_RECORD_TYPE_DATA));
    }

    let mut record_type = TLS_RECORD_TYPE_DATA;
    // SAFETY: 使用标准 libc CMSG 宏遍历内核返回的辅助控制消息。
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == SOL_TLS && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE {
                record_type = *libc::CMSG_DATA(cmsg);
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((n, record_type))
}

#[cfg(target_os = "linux")]
fn send_ktls_control_record(
    fd: std::os::fd::RawFd,
    record_type: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut cmsg_buf = [0u8; 64];
    // SAFETY: 全零初始化符合 POSIX `msghdr` 与 CMSG 宏前置条件。
    unsafe {
        let cmsg_space = libc::CMSG_SPACE(1);
        if (cmsg_space as usize) > cmsg_buf.len() {
            return Err(io::Error::other("kTLS 控制消息缓冲不足"));
        }
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = linux_cmsg_len(cmsg_space);

        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("kTLS 构造控制消息头失败"));
        }
        (*cmsg).cmsg_level = SOL_TLS;
        (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
        (*cmsg).cmsg_len = linux_cmsg_len(libc::CMSG_LEN(1));
        *libc::CMSG_DATA(cmsg) = record_type;

        let n = libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if (n as usize) != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "kTLS 控制消息未完整发送",
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn poll_ktls_read(
    stream: &TcpStream,
    shared: &std::sync::Mutex<KtlsShared>,
    prefix: &mut Vec<u8>,
    prefix_offset: &mut usize,
    peer_closed: &mut bool,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    if *prefix_offset < prefix.len() {
        let remaining = &prefix[*prefix_offset..];
        let to_copy = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..to_copy]);
        *prefix_offset += to_copy;
        if *prefix_offset == prefix.len() {
            *prefix = Vec::new();
            *prefix_offset = 0;
        }
        return Poll::Ready(Ok(()));
    }
    if *peer_closed || buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }

    loop {
        match stream.poll_read_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        let fd = stream.as_raw_fd();
        let unfilled = buf.initialize_unfilled();
        match stream.try_io(Interest::READABLE, || recv_ktls_record(fd, unfilled)) {
            Ok((0, _)) => {
                *peer_closed = true;
                return Poll::Ready(Ok(()));
            }
            Ok((n, TLS_RECORD_TYPE_DATA)) => {
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            Ok((n, record_type)) => {
                let mut ctrl = [0u8; 64];
                let copy_len = n.min(ctrl.len());
                ctrl[..copy_len].copy_from_slice(&unfilled[..copy_len]);
                let is_eof = shared
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .handle_control_record(fd, record_type, &ctrl[..copy_len])?;
                if is_eof {
                    *peer_closed = true;
                    return Poll::Ready(Ok(()));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
}

#[cfg(target_os = "linux")]
fn poll_ktls_write(
    stream: &TcpStream,
    shared: &std::sync::Mutex<KtlsShared>,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    loop {
        match stream.poll_write_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        match stream.try_write(buf) {
            Ok(n) => {
                shared
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .check_and_account_tx(n)?;
                return Poll::Ready(Ok(n));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
}

#[cfg(target_os = "linux")]
fn poll_ktls_write_vectored(
    stream: &TcpStream,
    shared: &std::sync::Mutex<KtlsShared>,
    cx: &mut Context<'_>,
    bufs: &[io::IoSlice<'_>],
) -> Poll<io::Result<usize>> {
    loop {
        match stream.poll_write_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        match stream.try_write_vectored(bufs) {
            Ok(n) => {
                shared
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .check_and_account_tx(n)?;
                return Poll::Ready(Ok(n));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
}

#[cfg(target_os = "linux")]
fn poll_ktls_shutdown(stream: &TcpStream) -> Poll<io::Result<()>> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    // 尽力发送 TLS close_notify 告警再半关闭 TCP 写方向，与标准 TLS 语义一致。
    let _ = send_ktls_control_record(fd, TLS_RECORD_TYPE_ALERT, &[1, TLS_ALERT_CLOSE_NOTIFY]);
    // SAFETY: `fd` 为当前有效 TCP 套接字。
    let rc = unsafe { libc::shutdown(fd, libc::SHUT_WR) };
    if rc == 0 {
        Poll::Ready(Ok(()))
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTCONN) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(err))
        }
    }
}

#[cfg(target_os = "linux")]
impl AsyncRead for KtlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_ktls_read(
            &this.stream,
            &this.shared,
            &mut this.prefix,
            &mut this.prefix_offset,
            &mut this.peer_closed,
            cx,
            buf,
        )
    }
}

#[cfg(target_os = "linux")]
impl AsyncWrite for KtlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_ktls_write(&this.stream, &this.shared, cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_ktls_write_vectored(&this.stream, &this.shared, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_ktls_shutdown(&self.get_mut().stream)
    }
}

#[cfg(target_os = "linux")]
impl AsyncRead for KtlsReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_ktls_read(
            &this.stream,
            &this.shared,
            &mut this.prefix,
            &mut this.prefix_offset,
            &mut this.peer_closed,
            cx,
            buf,
        )
    }
}

#[cfg(target_os = "linux")]
impl AsyncWrite for KtlsWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_ktls_write(&this.stream, &this.shared, cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_ktls_write_vectored(&this.stream, &this.shared, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_ktls_shutdown(&self.get_mut().stream)
    }
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};

    use rcgen::generate_simple_self_signed;
    use rustls::{
        ClientConfig, RootCertStore,
        crypto::cipher::{AeadKey, Iv},
        pki_types::ServerName,
    };
    use tokio::net::TcpListener;
    use tokio_rustls::TlsConnector;

    use super::*;

    #[test]
    fn linux_ktls_crypto_info_abi_layout_matches_uapi() {
        assert_eq!(size_of::<TlsCryptoInfo>(), 4);
        assert_eq!(size_of::<Tls12CryptoInfoAesGcm128>(), 40);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, info), 0);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, iv), 4);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, key), 12);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, salt), 28);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm128, rec_seq), 32);

        assert_eq!(size_of::<Tls12CryptoInfoAesGcm256>(), 56);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, info), 0);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, iv), 4);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, key), 12);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, salt), 44);
        assert_eq!(offset_of!(Tls12CryptoInfoAesGcm256, rec_seq), 48);

        assert_eq!(size_of::<Tls12CryptoInfoChacha20Poly1305>(), 56);
        assert_eq!(offset_of!(Tls12CryptoInfoChacha20Poly1305, info), 0);
        assert_eq!(offset_of!(Tls12CryptoInfoChacha20Poly1305, iv), 4);
        assert_eq!(offset_of!(Tls12CryptoInfoChacha20Poly1305, key), 16);
        assert_eq!(offset_of!(Tls12CryptoInfoChacha20Poly1305, rec_seq), 48);
    }

    #[test]
    fn crypto_info_from_rustls_splits_iv_salt_and_big_endian_seq() {
        let key32 = AeadKey::from([0x11u8; 32]);
        let iv = Iv::from([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        let info = KtlsCryptoInfo::from_rustls(
            ProtocolVersion::TLSv1_3,
            0x0102_0304_0506_0708,
            ConnectionTrafficSecrets::Aes256Gcm { key: key32, iv },
        )
        .unwrap();
        match &info {
            KtlsCryptoInfo::AesGcm256(v) => {
                assert_eq!(v.info.version, TLS_1_3_VERSION);
                assert_eq!(v.info.cipher_type, TLS_CIPHER_AES_GCM_256);
                assert_eq!(v.salt, [1, 2, 3, 4]);
                assert_eq!(v.iv, [5, 6, 7, 8, 9, 10, 11, 12]);
                assert_eq!(v.key, [0x11u8; 32]);
                assert_eq!(v.rec_seq, [1, 2, 3, 4, 5, 6, 7, 8]);
            }
            _ => panic!("expected AesGcm256"),
        }

        let key32 = AeadKey::from([0x22u8; 32]);
        let iv = Iv::from([10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]);
        let chacha = KtlsCryptoInfo::from_rustls(
            ProtocolVersion::TLSv1_3,
            7,
            ConnectionTrafficSecrets::Chacha20Poly1305 { key: key32, iv },
        )
        .unwrap();
        match &chacha {
            KtlsCryptoInfo::Chacha20Poly1305(v) => {
                assert_eq!(v.info.version, TLS_1_3_VERSION);
                assert_eq!(v.info.cipher_type, TLS_CIPHER_CHACHA20_POLY1305);
                assert_eq!(v.iv, [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]);
                assert_eq!(v.key, [0x22u8; 32]);
                assert_eq!(v.rec_seq, 7u64.to_be_bytes());
            }
            _ => panic!("expected Chacha20Poly1305"),
        }
    }

    #[tokio::test]
    async fn unbuffered_handshake_extracts_tls13_secrets_and_preserves_early_app_data() {
        let dir = tempfile::tempdir().unwrap();
        let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.key_pair.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let server_tls = crate::ServerTls::new_with_ktls(
            crate::load(&cert_path, &key_path).unwrap(),
            vec![b"h2".to_vec()],
            KtlsOptions {
                kernel_tx: true,
                kernel_rx: true,
            },
        );
        let mut roots = RootCertStore::empty();
        roots.add(certified.cert.der().clone()).unwrap();
        let mut client_cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_cfg));

        // 1. 直接验证无缓冲握手提取出真实 TLS 1.3 密钥、ALPN、SNI，并保留粘包前置应用明文。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = server_tls.current();
        let server_task = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let extracted = handshake_unbuffered(&mut tcp, cfg).await.unwrap();
            assert_eq!(extracted.sni.as_deref(), Some("localhost"));
            assert_eq!(extracted.alpn.as_deref(), Some(b"h2".as_slice()));
            assert_eq!(
                extracted.kernel.protocol_version(),
                ProtocolVersion::TLSv1_3
            );
            assert!(confidentiality_limit(extracted.kernel.negotiated_cipher_suite()) > 0);
            extracted
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        client_stream.write_all(b"hello-ktls").await.unwrap();
        client_stream.flush().await.unwrap();
        let _extracted = server_task.await.unwrap();
        drop(client_stream);

        // 2. 验证 accept_tcp 在当前平台（非 Linux 或内核无 tls 模块时）优雅回落并完成双向收发。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tls_clone = server_tls.clone();
        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = tls_clone.accept_tcp(tcp).await.unwrap();
            assert_eq!(stream.server_name(), Some("localhost"));
            assert_eq!(stream.alpn_protocol(), Some(b"h2".as_slice()));
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").await.unwrap();
            stream.flush().await.unwrap();
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut client_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        client_stream.write_all(b"ping").await.unwrap();
        client_stream.flush().await.unwrap();
        let mut reply = [0u8; 4];
        client_stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        server_task.await.unwrap();
    }
}
