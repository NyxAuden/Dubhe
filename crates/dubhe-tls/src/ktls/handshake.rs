use std::{io, sync::Arc};

use rustls::{
    ServerConfig,
    kernel::KernelConnection,
    server::{ServerConnectionData, UnbufferedServerConnection},
    unbuffered::{ConnectionState, EncodeError},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use super::abi::KtlsCryptoInfo;

/// 无缓冲握手接收缓冲区上限（防御握手阶段大包膨胀）。
const MAX_HANDSHAKE_INCOMING: usize = 64 * 1024;
const INITIAL_HANDSHAKE_BUF: usize = 18 * 1024;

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
