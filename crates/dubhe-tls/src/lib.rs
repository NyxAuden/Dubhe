use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use anyhow::{Result, anyhow};
use rustls::{
    ClientConfig, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use sha2::{Digest, Sha256};

/// 单条出站允许配置的 SHA-256 证书指纹上限（防御异常膨胀配置）。
pub const MAX_CERTIFICATE_SHA256_PINS: usize = 16;

/// 解析单条证书 DER 的 SHA-256 十六进制指纹。
///
/// 接受 64 位连续十六进制（如 `aabb...`）或冒号分隔的 32 组两字符十六进制（如 `AA:BB:...`），
/// 大小写不敏感；拒绝长度不符、非十六进制字符或空字符串。
pub fn parse_certificate_sha256(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("certificate_sha256 指纹不得为空"));
    }
    let mut hex = String::with_capacity(64);
    if trimmed.contains(':') {
        let mut count = 0usize;
        for part in trimmed.split(':') {
            if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(anyhow!("certificate_sha256 冒号分隔格式无效"));
            }
            hex.push_str(part);
            count += 1;
        }
        if count != 32 {
            return Err(anyhow!(
                "certificate_sha256 必须为 32 字节（64 位十六进制）"
            ));
        }
    } else {
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(anyhow!("certificate_sha256 必须为 64 位十六进制"));
        }
        hex.push_str(trimmed);
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2])?;
        let lo = hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// 将 32 字节 SHA-256 指纹格式化为规范的小写 64 位十六进制字符串。
pub fn format_certificate_sha256(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(anyhow!("certificate_sha256 包含非十六进制字符")),
    }
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// 已准备好的上游代理 TLS 客户端配置。
///
/// 每个出站只构建一次，连接复用同一个 `Arc<ClientConfig>`。
pub struct ClientTls {
    pub config: Arc<ClientConfig>,
    pub server_name: rustls::pki_types::ServerName<'static>,
}

/// 从 PEM 信任锚构建 TLS 客户端配置。
///
/// 不读取系统根证书：调用方必须显式提供 `ca_file`。
pub fn client_config(ca_file: &Path) -> Result<Arc<ClientConfig>> {
    client_config_versions(ca_file, rustls::DEFAULT_VERSIONS)
}

fn load_root_cert_store(ca_file: &Path) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in
        CertificateDer::pem_file_iter(ca_file).map_err(|_| anyhow!("无法读取上游 CA 证书"))?
    {
        let certificate = certificate.map_err(|_| anyhow!("无法解析上游 CA 证书"))?;
        roots
            .add(certificate)
            .map_err(|_| anyhow!("上游 CA 证书无效"))?;
    }
    if roots.is_empty() {
        return Err(anyhow!("上游 CA 证书链为空"));
    }
    Ok(roots)
}

fn client_config_versions(
    ca_file: &Path,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Arc<ClientConfig>> {
    client_config_with_options(Some(ca_file), &[], versions, &[])
}

/// 按 CA 信任锚与/或叶证书 SHA-256 指纹锁定构建上游 TLS 客户端配置。
///
/// 安全约定（fail-closed）：
/// - `ca_file` 与 `certificate_sha256` 至少提供其一，绝不读取系统根证书库。
/// - 仅配置 `ca_file` 时执行标准 WebPKI 证书链与主机名校验。
/// - 仅配置 `certificate_sha256` 时校验服务端叶证书 DER 的 SHA-256 指纹与握手私钥签名。
/// - 同时配置两者时，服务端证书必须先通过 CA 链与主机名校验，再命中至少一条指纹。
pub fn client_config_with_options(
    ca_file: Option<&Path>,
    certificate_sha256: &[String],
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Result<Arc<ClientConfig>> {
    if ca_file.is_none() && certificate_sha256.is_empty() {
        return Err(anyhow!("上游 TLS 必须配置 ca_file 或 certificate_sha256"));
    }
    if certificate_sha256.len() > MAX_CERTIFICATE_SHA256_PINS {
        return Err(anyhow!(
            "上游 TLS certificate_sha256 数量不得超过 {MAX_CERTIFICATE_SHA256_PINS}"
        ));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = if certificate_sha256.is_empty() {
        let roots = load_root_cert_store(ca_file.expect("checked non-none"))?;
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|_| anyhow!("无法配置上游 TLS 版本"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        let mut pins = Vec::with_capacity(certificate_sha256.len());
        for raw in certificate_sha256 {
            pins.push(parse_certificate_sha256(raw)?);
        }
        let inner: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>> = match ca_file {
            Some(path) => {
                let roots = load_root_cert_store(path)?;
                let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider.clone(),
                )
                .build()
                .map_err(|_| anyhow!("无法构建上游 TLS 证书校验器"))?;
                Some(verifier)
            }
            None => None,
        };
        let algorithms = provider.signature_verification_algorithms;
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|_| anyhow!("无法配置上游 TLS 版本"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedServerCertVerifier {
                inner,
                pins,
                algorithms,
            }))
            .with_no_client_auth()
    };
    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    }
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct CertificatePinMismatch;

impl std::fmt::Display for CertificatePinMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .write_str("server certificate SHA-256 fingerprint does not match certificate_sha256")
    }
}

impl std::error::Error for CertificatePinMismatch {}

#[derive(Debug)]
struct PinnedServerCertVerifier {
    inner: Option<Arc<dyn rustls::client::danger::ServerCertVerifier>>,
    pins: Vec<[u8; 32]>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(inner) = &self.inner {
            inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let mut matched = false;
        for pin in &self.pins {
            matched |= constant_time_eq_32(&digest, pin);
        }
        if matched {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(
                    CertificatePinMismatch,
                ))),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// 构建带指定 ALPN 的上游 TLS 客户端配置；用于 QUIC（`h3`）。
pub fn client_config_with_alpn(ca_file: &Path, alpn: &[&[u8]]) -> Result<Arc<ClientConfig>> {
    let mut config = (*client_config(ca_file)?).clone();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(Arc::new(config))
}

/// 构建跳过证书链校验的上游 TLS 客户端配置（仅在用户显式开启 `insecure: true` 时使用）。
pub fn client_config_insecure_with_alpn(alpn: &[&[u8]]) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let algorithms = provider.signature_verification_algorithms;
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .map_err(|_| anyhow!("无法配置上游 TLS 版本"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(InsecureServerVerifier { algorithms }))
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct InsecureServerVerifier {
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for InsecureServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// 从 PEM 信任锚构建上游 TLS 客户端。
pub fn client(ca_file: &Path, server_name: &str) -> Result<ClientTls> {
    Ok(ClientTls {
        config: client_config(ca_file)?,
        server_name: parse_server_name(server_name)?,
    })
}

/// Vision 只允许 TLS 1.3：服务端在 TLS 1.2 上会拒绝带 flow 的请求。
pub fn client_vision(ca_file: &Path, server_name: &str) -> Result<ClientTls> {
    Ok(ClientTls {
        config: client_config_versions(ca_file, &[&rustls::version::TLS13])?,
        server_name: parse_server_name(server_name)?,
    })
}

/// 按 CA 信任锚与/或叶证书 SHA-256 指纹构建上游 TLS 客户端。
pub fn client_with_options(
    ca_file: Option<&Path>,
    certificate_sha256: &[String],
    server_name: &str,
    tls13_only: bool,
) -> Result<ClientTls> {
    let versions: &[&'static rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    Ok(ClientTls {
        config: client_config_with_options(ca_file, certificate_sha256, versions, &[])?,
        server_name: parse_server_name(server_name)?,
    })
}

/// 解析 SNI/证书校验名；IP 字面量按 IP 地址校验，其余按 DNS 名校验。
pub fn parse_server_name(value: &str) -> Result<rustls::pki_types::ServerName<'static>> {
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(rustls::pki_types::ServerName::IpAddress(ip.into()));
    }
    rustls::pki_types::ServerName::try_from(value.to_owned())
        .map_err(|_| anyhow!("上游 TLS server_name 无效"))
}

/// 入站安全层：真实 TLS 或 REALITY（二者互斥）。
#[derive(Clone)]
pub enum InboundSecurity {
    Tls(ServerTls),
    Reality(Arc<reality::Prepared>),
}

/// 安全层接受结果；REALITY 未认证流量已在内部完成回落。
pub enum AcceptedInbound {
    Stream {
        io: Box<dyn Io>,
        alpn: Option<Vec<u8>>,
    },
    Fallback,
}

pub trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

impl InboundSecurity {
    /// 执行 TLS/REALITY 握手；`deadline` 覆盖整个安全层握手。
    pub async fn accept(
        &self,
        stream: tokio::net::TcpStream,
        dialer: &dyn reality::RealityDialer,
        deadline: tokio::time::Instant,
    ) -> std::io::Result<AcceptedInbound> {
        match self {
            Self::Tls(tls) => {
                let accepted = tokio::time::timeout_at(deadline, tls.accept_tcp(stream))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS 握手超时")
                    })??;
                let alpn = accepted.alpn_protocol().map(<[u8]>::to_vec);
                Ok(AcceptedInbound::Stream {
                    io: Box::new(accepted),
                    alpn,
                })
            }
            Self::Reality(prepared) => match prepared.accept(stream, dialer, deadline).await? {
                reality::Accepted::Fallback { client, target } => {
                    prepared.fallback(client, target).await?;
                    Ok(AcceptedInbound::Fallback)
                }
                reality::Accepted::Local(stream) => {
                    let alpn = stream.alpn_protocol();
                    Ok(AcceptedInbound::Stream {
                        io: Box::new(*stream),
                        alpn,
                    })
                }
            },
        }
    }
}

pub mod config;
pub mod controlled;
pub mod ech;
pub mod ktls;
pub mod reality;
pub mod reality_client;
pub mod reality_mldsa;
pub mod vision;
pub mod vision_codec;
pub use ktls::{KtlsOptions, ServerTlsStream};
pub use reality::RealityDialer;

/// 可在运行期整体替换证书的服务端 TLS 配置。
///
/// 新连接读取当前配置；已建立的连接继续使用握手时的配置，因此轮换不会
/// 中断现有会话。ALPN 与 kTLS 策略在每次加载后重新应用，保证轮换不改变传输契约。
#[derive(Clone)]
pub struct ServerTls {
    config: Arc<RwLock<Arc<ServerConfig>>>,
    alpn: Arc<[Vec<u8>]>,
    ktls: KtlsOptions,
    ech: Option<Arc<rustls::server::ech::ServerEchConfig>>,
}

impl ServerTls {
    pub fn new(loaded: Arc<ServerConfig>, alpn: Vec<Vec<u8>>) -> Self {
        Self::new_with_options(loaded, alpn, KtlsOptions::default(), None)
    }

    pub fn new_with_ktls(loaded: Arc<ServerConfig>, alpn: Vec<Vec<u8>>, ktls: KtlsOptions) -> Self {
        Self::new_with_options(loaded, alpn, ktls, None)
    }

    pub fn new_with_options(
        loaded: Arc<ServerConfig>,
        alpn: Vec<Vec<u8>>,
        ktls: KtlsOptions,
        ech: Option<Arc<rustls::server::ech::ServerEchConfig>>,
    ) -> Self {
        let alpn: Arc<[Vec<u8>]> = alpn.into();
        let config = apply_server_options(loaded, &alpn, ktls, ech.clone());
        Self {
            config: Arc::new(RwLock::new(config)),
            alpn,
            ktls,
            ech,
        }
    }

    /// 当前生效的 TLS 配置；握手开始时取一次快照。
    pub fn current(&self) -> Arc<ServerConfig> {
        self.config
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// 与 `TlsAcceptor::config` 兼容的只读快照访问器。
    pub fn config(&self) -> Arc<ServerConfig> {
        self.current()
    }

    pub fn acceptor(&self) -> tokio_rustls::TlsAcceptor {
        tokio_rustls::TlsAcceptor::from(self.current())
    }

    /// 与 `TlsAcceptor` 同名方法保持调用点一致，每次握手读取最新配置。
    pub async fn accept<S>(&self, stream: S) -> std::io::Result<tokio_rustls::server::TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.acceptor().accept(stream).await
    }

    /// TCP 入站专用握手入口：在 Linux 上启用 `kernel_tx` + `kernel_rx` 且内核支持
    /// `TCP_ULP=tls` 时自动卸载到 Linux kTLS，否则无缝回落至标准用户态 `tokio_rustls`。
    pub async fn accept_tcp(
        &self,
        stream: tokio::net::TcpStream,
    ) -> std::io::Result<ServerTlsStream> {
        ktls::accept_tcp_with_fallback(stream, self.current(), self.ktls).await
    }

    /// 仅替换证书与私钥，保留本入口固定的 ALPN、kTLS 与 ECH 策略。
    pub fn replace(&self, loaded: Arc<ServerConfig>) {
        let next = apply_server_options(loaded, &self.alpn, self.ktls, self.ech.clone());
        *self
            .config
            .write()
            .unwrap_or_else(|error| error.into_inner()) = next;
    }
}

fn apply_server_options(
    loaded: Arc<ServerConfig>,
    alpn: &[Vec<u8>],
    ktls: KtlsOptions,
    ech: Option<Arc<rustls::server::ech::ServerEchConfig>>,
) -> Arc<ServerConfig> {
    let needs_ktls_cfg = ktls.enabled();
    let needs_ech = ech.is_some();
    if loaded.alpn_protocols.as_slice() == alpn
        && (!needs_ktls_cfg || (loaded.enable_secret_extraction && loaded.send_tls13_tickets == 0))
        && !needs_ech
    {
        return loaded;
    }
    let mut next = (*loaded).clone();
    next.alpn_protocols = alpn.to_vec();
    if needs_ktls_cfg {
        next.enable_secret_extraction = true;
        // 禁用服务端握手后自动发送 NewSessionTicket，避免握手后控制记录打断 kTLS 边界。
        next.send_tls13_tickets = 0;
    }
    if let Some(ech_cfg) = ech {
        next.ech = Some(ech_cfg);
    }
    Arc::new(next)
}

/// 动态证书解析器：供 QUIC/HTTP3 与 mKCP 等在构造时固定 `ServerConfig` 的
/// 监听端点在运行期原子轮换证书，消除 TCP 与 QUIC/H3 的证书裂脑。
#[derive(Debug)]
struct DynamicCertResolver {
    current: RwLock<Arc<rustls::sign::CertifiedKey>>,
}

impl rustls::server::ResolvesServerCert for DynamicCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(
            self.current
                .read()
                .unwrap_or_else(|error| error.into_inner())
                .clone(),
        )
    }
}

/// 可原子替换的单个证书槽位。
#[derive(Clone)]
pub struct CertSlot {
    resolver: Arc<DynamicCertResolver>,
}

impl CertSlot {
    pub fn replace(&self, certified: Arc<rustls::sign::CertifiedKey>) {
        *self
            .resolver
            .current
            .write()
            .unwrap_or_else(|error| error.into_inner()) = certified;
    }
}

struct ReloadEntry {
    certificate: PathBuf,
    private_key: PathBuf,
    tls: ServerTls,
}

struct CertReloadEntry {
    certificate: PathBuf,
    private_key: PathBuf,
    slot: CertSlot,
}

/// 证书轮换句柄：只替换证书和私钥文件当前的内容。
///
/// 句柄不重新读取配置，也不改变监听或路由；覆盖 TCP/TLS、QUIC/H3 与 mKCP TLS 入口。
/// 全部文件都加载成功后才一次性替换，任一文件失败时保持旧证书继续服务。
#[derive(Clone, Default)]
pub struct ReloadHandle {
    entries: Arc<Vec<ReloadEntry>>,
    cert_slots: Arc<Vec<CertReloadEntry>>,
}

impl ReloadHandle {
    pub fn new(entries: Vec<(PathBuf, PathBuf, ServerTls)>) -> Self {
        Self::with_slots(entries, Vec::new())
    }

    pub fn with_slots(
        entries: Vec<(PathBuf, PathBuf, ServerTls)>,
        cert_slots: Vec<(PathBuf, PathBuf, CertSlot)>,
    ) -> Self {
        Self {
            entries: Arc::new(
                entries
                    .into_iter()
                    .map(|(certificate, private_key, tls)| ReloadEntry {
                        certificate,
                        private_key,
                        tls,
                    })
                    .collect(),
            ),
            cert_slots: Arc::new(
                cert_slots
                    .into_iter()
                    .map(|(certificate, private_key, slot)| CertReloadEntry {
                        certificate,
                        private_key,
                        slot,
                    })
                    .collect(),
            ),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.cert_slots.is_empty()
    }

    /// 重新加载所有支持热轮换的 TLS/QUIC 入口证书；返回替换的入口数量。
    pub fn reload(&self) -> Result<usize> {
        let mut loaded = Vec::with_capacity(self.entries.len());
        for entry in self.entries.iter() {
            loaded.push((&entry.tls, load(&entry.certificate, &entry.private_key)?));
        }
        let mut loaded_slots = Vec::with_capacity(self.cert_slots.len());
        for entry in self.cert_slots.iter() {
            loaded_slots.push((
                &entry.slot,
                load_certified_key(&entry.certificate, &entry.private_key)?,
            ));
        }
        for (tls, config) in &loaded {
            tls.replace(config.clone());
        }
        for (slot, certified) in &loaded_slots {
            slot.replace(certified.clone());
        }
        Ok(loaded.len() + loaded_slots.len())
    }
}

fn load_certified_key(
    certificate: &Path,
    private_key: &Path,
) -> Result<Arc<rustls::sign::CertifiedKey>> {
    let private_key = std::fs::File::open(private_key).map_err(|_| anyhow!("无法读取 TLS 私钥"))?;
    check_private_key_permissions(&private_key)?;
    let certificates = CertificateDer::pem_file_iter(certificate)
        .map_err(|_| anyhow!("无法读取 TLS 证书"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow!("无法解析 TLS 证书"))?;
    if certificates.is_empty() {
        return Err(anyhow!("TLS 证书链为空"));
    }
    let key =
        PrivateKeyDer::from_pem_reader(private_key).map_err(|_| anyhow!("无法解析 TLS 私钥"))?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified = rustls::sign::CertifiedKey::from_der(certificates, key, &provider)
        .map_err(|_| anyhow!("TLS 证书或私钥无效，或两者不匹配"))?;
    certified
        .keys_match()
        .map_err(|_| anyhow!("TLS 证书或私钥无效，或两者不匹配"))?;
    Ok(Arc::new(certified))
}

/// 加载支持运行期无重建证书轮换的 `ServerConfig` 与对应的 `CertSlot`。
pub fn load_reloadable(
    certificate: &Path,
    private_key: &Path,
) -> Result<(Arc<ServerConfig>, CertSlot)> {
    let certified = load_certified_key(certificate, private_key)?;
    let resolver = Arc::new(DynamicCertResolver {
        current: RwLock::new(certified),
    });
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|_| anyhow!("无法配置 TLS 版本"))?
    .with_no_client_auth()
    .with_cert_resolver(resolver.clone());
    Ok((Arc::new(config), CertSlot { resolver }))
}

#[cfg(unix)]
fn check_private_key_permissions(file: &std::fs::File) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file
        .metadata()
        .map_err(|_| anyhow!("无法读取 TLS 私钥"))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(anyhow!("TLS 私钥权限必须为 0600"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private_key_permissions(_file: &std::fs::File) -> Result<()> {
    Ok(())
}

/// 加载 PEM 证书链及私钥，错误不包含路径、PEM 内容或底层解析详情。
pub fn load(certificate: &Path, private_key: &Path) -> Result<Arc<ServerConfig>> {
    let private_key = std::fs::File::open(private_key).map_err(|_| anyhow!("无法读取 TLS 私钥"))?;
    check_private_key_permissions(&private_key)?;
    let certificates = CertificateDer::pem_file_iter(certificate)
        .map_err(|_| anyhow!("无法读取 TLS 证书"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow!("无法解析 TLS 证书"))?;
    if certificates.is_empty() {
        return Err(anyhow!("TLS 证书链为空"));
    }
    let key =
        PrivateKeyDer::from_pem_reader(private_key).map_err(|_| anyhow!("无法解析 TLS 私钥"))?;

    // 显式选择局部 provider，不修改嵌入程序的全局密码学配置。
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|_| anyhow!("无法配置 TLS 版本"))?
    .with_no_client_auth()
    // rustls 的 ring provider 在构造阶段检查证书公钥与私钥是否匹配。
    .with_single_cert(certificates, key)
    .map_err(|_| anyhow!("TLS 证书或私钥无效，或两者不匹配"))?;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use std::{fs, time::Duration};

    use rcgen::{CertifiedKey, generate_simple_self_signed};
    use rustls::{ClientConfig, ProtocolVersion, RootCertStore, pki_types::ServerName};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    fn fixture() -> (tempfile::TempDir, CertifiedKey<rcgen::KeyPair>) {
        let directory = tempfile::tempdir().unwrap();
        let certified = generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        fs::write(directory.path().join("cert.pem"), certified.cert.pem()).unwrap();
        let key = directory.path().join("key.pem");
        fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        }
        (directory, certified)
    }

    #[tokio::test]
    async fn matching_certificate_negotiates_tls12_and_tls13_with_verification() {
        let (directory, certified) = fixture();
        let server_config = load(
            &directory.path().join("cert.pem"),
            &directory.path().join("key.pem"),
        )
        .unwrap();
        for (version, expected) in [
            (&rustls::version::TLS12, ProtocolVersion::TLSv1_2),
            (&rustls::version::TLS13, ProtocolVersion::TLSv1_3),
        ] {
            let mut roots = RootCertStore::empty();
            roots.add(certified.cert.der().clone()).unwrap();
            let client_config = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(client_config));
            let acceptor = TlsAcceptor::from(server_config.clone());
            let (client, server) = tokio::io::duplex(16384);
            let client_task = async {
                let mut stream = connector
                    .connect(ServerName::try_from("localhost").unwrap(), client)
                    .await
                    .unwrap();
                assert_eq!(stream.get_ref().1.protocol_version(), Some(expected));
                stream.write_all(b"verified").await.unwrap();
                stream.flush().await.unwrap();
                let mut response = [0; 2];
                stream.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"ok");
            };
            let server_task = async {
                let mut stream = acceptor.accept(server).await.unwrap();
                assert_eq!(stream.get_ref().1.protocol_version(), Some(expected));
                let mut payload = [0; 8];
                stream.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"verified");
                stream.write_all(b"ok").await.unwrap();
                stream.flush().await.unwrap();
            };
            tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(client_task, server_task);
            })
            .await
            .unwrap();
        }
    }

    #[test]
    fn rejects_mismatched_private_key_without_disclosing_details() {
        let (directory, _) = fixture();
        let other = generate_simple_self_signed(vec!["other.test".into()]).unwrap();
        let key_pem = other.signing_key.serialize_pem();
        let key_path = directory.path().join("sensitive-private-key.pem");
        fs::write(&key_path, &key_pem).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let error = load(&directory.path().join("cert.pem"), &key_path).unwrap_err();
        let message = format!("{error:#}");
        assert_eq!(message, "TLS 证书或私钥无效，或两者不匹配");
        assert!(!message.contains("sensitive-private-key"));
        assert!(!message.contains(&key_pem));
        assert!(error.source().is_none());
    }

    #[test]
    fn rejects_missing_empty_and_malformed_certificate_material() {
        let (directory, _) = fixture();
        let certificate = directory.path().join("cert.pem");
        let key = directory.path().join("key.pem");
        let missing = directory.path().join("sensitive-missing-file.pem");
        for (certificate_path, key_path) in [(&missing, &key), (&certificate, &missing)] {
            let error = load(certificate_path, key_path).unwrap_err();
            assert!(!format!("{error:#}").contains("sensitive-missing-file"));
            assert!(error.source().is_none());
        }
        for invalid in [
            "",
            "not-a-certificate",
            "-----BEGIN CERTIFICATE-----\n!bad!\n-----END CERTIFICATE-----\n",
            "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n",
        ] {
            fs::write(&certificate, invalid).unwrap();
            assert!(load(&certificate, &key).is_err());
        }
        let (directory, _) = fixture();
        let certificate = directory.path().join("cert.pem");
        let key = directory.path().join("key.pem");
        for invalid in [
            "",
            "not-a-key",
            "-----BEGIN PRIVATE KEY-----\n!bad!\n-----END PRIVATE KEY-----\n",
            "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n",
        ] {
            fs::write(&key, invalid).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            }
            let error = load(&certificate, &key).unwrap_err();
            assert!(!format!("{error:#}").contains("bad!"));
            assert!(error.source().is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_or_world_readable_private_key() {
        use std::os::unix::fs::PermissionsExt;

        let (directory, _) = fixture();
        let certificate = directory.path().join("cert.pem");
        let key = directory.path().join("key.pem");
        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
        let error = load(&certificate, &key).unwrap_err();
        assert!(format!("{error:#}").contains("权限"), "{error:#}");

        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(&certificate, &key).is_ok());
    }

    #[test]
    fn parse_certificate_sha256_accepts_compact_and_colon_hex_and_rejects_malformed() {
        let compact = "0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef";
        let colon = "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef";
        let a = parse_certificate_sha256(compact).unwrap();
        let b = parse_certificate_sha256(colon).unwrap();
        assert_eq!(a, b);
        assert_eq!(format_certificate_sha256(&a), compact.to_ascii_lowercase());

        for bad in [
            "",
            "   ",
            "aa:bb:cc",
            "0123456789abcdef",
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
            "01:2:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef",
        ] {
            assert!(parse_certificate_sha256(bad).is_err(), "应拒绝 {bad:?}");
        }
    }

    #[tokio::test]
    async fn certificate_sha256_pinning_verifies_pin_only_and_dual_ca_plus_pin() {
        let (directory, certified) = fixture();
        let cert_path = directory.path().join("cert.pem");
        let key_path = directory.path().join("key.pem");
        let server_config = load(&cert_path, &key_path).unwrap();
        let digest: [u8; 32] = Sha256::digest(certified.cert.der().as_ref()).into();
        let good_pin = format_certificate_sha256(&digest);
        let good_pin_colon = digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let wrong_pin = "ff".repeat(32);

        // 1. 仅 SHA-256 指纹锁定（冒号分隔大写）：无需 ca_file 即可验证通过
        let pin_only = client_with_options(None, &[good_pin_colon], "localhost", false).unwrap();
        let connector = TlsConnector::from(pin_only.config);
        let acceptor = TlsAcceptor::from(server_config.clone());
        let (c, s) = tokio::io::duplex(16384);
        let (c_res, s_res) = tokio::join!(
            async {
                let mut stream = connector.connect(pin_only.server_name, c).await?;
                stream.write_all(b"pin-ok").await?;
                stream.flush().await?;
                let mut ack = [0u8; 2];
                stream.read_exact(&mut ack).await?;
                assert_eq!(&ack, b"ok");
                Ok::<_, std::io::Error>(())
            },
            async {
                let mut stream = acceptor.accept(s).await?;
                let mut buf = [0u8; 6];
                stream.read_exact(&mut buf).await?;
                assert_eq!(&buf, b"pin-ok");
                stream.write_all(b"ok").await?;
                stream.flush().await?;
                Ok::<_, std::io::Error>(())
            }
        );
        c_res.unwrap();
        s_res.unwrap();

        // 2. 错误指纹必须拒绝握手
        let bad_pin =
            client_with_options(None, std::slice::from_ref(&wrong_pin), "localhost", false)
                .unwrap();
        let connector = TlsConnector::from(bad_pin.config);
        let acceptor = TlsAcceptor::from(server_config.clone());
        let (c, s) = tokio::io::duplex(16384);
        let (c_res, _) = tokio::join!(
            connector.connect(bad_pin.server_name, c),
            acceptor.accept(s),
        );
        assert!(c_res.is_err(), "不匹配的 certificate_sha256 必须拒绝");

        // 3. 同时配置 ca_file 与匹配指纹：通过
        let dual_ok = client_with_options(
            Some(&cert_path),
            std::slice::from_ref(&good_pin),
            "localhost",
            true,
        )
        .unwrap();
        let connector = TlsConnector::from(dual_ok.config);
        let acceptor = TlsAcceptor::from(server_config.clone());
        let (c, s) = tokio::io::duplex(16384);
        let (c_res, s_res) = tokio::join!(
            async {
                let mut stream = connector.connect(dual_ok.server_name, c).await?;
                stream.write_all(b"dual-ok").await?;
                stream.flush().await?;
                let mut ack = [0u8; 2];
                stream.read_exact(&mut ack).await?;
                assert_eq!(&ack, b"ok");
                Ok::<_, std::io::Error>(())
            },
            async {
                let mut stream = acceptor.accept(s).await?;
                let mut buf = [0u8; 7];
                stream.read_exact(&mut buf).await?;
                assert_eq!(&buf, b"dual-ok");
                stream.write_all(b"ok").await?;
                stream.flush().await?;
                Ok::<_, std::io::Error>(())
            }
        );
        c_res.unwrap();
        s_res.unwrap();

        // 4. 同时配置 ca_file 但指纹不匹配：仍必须拒绝（双重约束）
        let dual_bad_pin =
            client_with_options(Some(&cert_path), &[wrong_pin], "localhost", false).unwrap();
        let connector = TlsConnector::from(dual_bad_pin.config);
        let acceptor = TlsAcceptor::from(server_config.clone());
        let (c, s) = tokio::io::duplex(16384);
        let (c_res, _) = tokio::join!(
            connector.connect(dual_bad_pin.server_name, c),
            acceptor.accept(s),
        );
        assert!(c_res.is_err(), "CA 通过但指纹不匹配时也必须拒绝");

        // 5. 同时配置 ca_file 且指纹匹配但 SNI/主机名不匹配：CA 校验必须拒绝
        let dual_bad_name =
            client_with_options(Some(&cert_path), &[good_pin], "wrong.example", false).unwrap();
        let connector = TlsConnector::from(dual_bad_name.config);
        let acceptor = TlsAcceptor::from(server_config);
        let (c, s) = tokio::io::duplex(16384);
        let (c_res, _) = tokio::join!(
            connector.connect(dual_bad_name.server_name, c),
            acceptor.accept(s),
        );
        assert!(c_res.is_err(), "配置 ca_file 时主机名不匹配必须拒绝");
    }
}
