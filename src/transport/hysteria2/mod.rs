//! Hysteria2 服务端：QUIC + HTTP/3 认证 + TCP 流 / UDP DATAGRAM 中继。
//!
//! 兼容范围与协议行为见 `docs/hysteria2.md`。本模块独立实现 wire 行为，
//! 不复制 GPL 上游代码。整体结构：
//!
//! - `wire`：与 crate 无关的编解码；
//! - `obfs`：salamander XOR 层；
//! - `socket`：quinn 抽象 UDP 套接字（可选 obfs）；
//! - 本文件：端点生命周期、认证、TCP 流中继、UDP 会话与资源上限。
//!
//! 认证使用 HTTP/3（ALPN `h3`）。Hysteria2 客户端在一次 QUIC 连接上只发送
//! 一次认证请求；认证完成后本实现交出连接，改用 quinn 的原始 `accept_bi`
//! 接收代理流。上游 sing-box 用 quic-go 的 StreamDispatcher 做同样的事，
//! 但 `h3` crate 没有公开派发钩子，因此这里采用“认证后交接”的方式。

mod brutal;
mod client;
mod client_udp;
mod gecko;
mod masquerade;
mod obfs;
mod socket;
mod wire;

pub(crate) use brutal::{Bandwidth, BrutalControl, BrutalFactory, FallbackCongestion};
pub(crate) use client::{ClientPrepared, UdpKeepalive, UdpParts};
pub(crate) use client_udp::{UdpSessionReceiver, UdpSessionSender};
#[cfg(feature = "fuzzing")]
pub(crate) use masquerade::fuzz_h1 as fuzz_masquerade_h1;
pub(crate) use masquerade::{MAX_MASQUERADE_UPSTREAM_CONCURRENCY, Masquerade, ProxyBackend};

/// 把出站配置映射为 obfs 层；非法参数失败关闭。
pub(crate) fn client_obfs(
    obfs: Option<&crate::config::Hysteria2Obfs>,
) -> io::Result<Option<ObfsMode>> {
    let Some(obfs) = obfs else {
        return Ok(None);
    };
    let password = obfs.password.0.as_bytes().to_vec();
    if password.is_empty() || password.len() > wire::MAX_PASSWORD_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Hysteria2 obfs 密码长度无效",
        ));
    }
    match obfs.kind {
        crate::config::Hysteria2ObfsType::Salamander => Ok(Some(ObfsMode::Salamander(password))),
        crate::config::Hysteria2ObfsType::Gecko => {
            let min = obfs
                .min_packet_size
                .unwrap_or(gecko::DEFAULT_MIN_PACKET_SIZE as u64);
            let max = obfs
                .max_packet_size
                .unwrap_or(gecko::DEFAULT_MAX_PACKET_SIZE as u64);
            if min == 0 || max < min || max > gecko::MAX_FRAME as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Hysteria2 gecko 分片长度无效",
                ));
            }
            Ok(Some(ObfsMode::Gecko {
                password,
                min_packet_size: usize::try_from(min).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "Hysteria2 gecko 分片长度无效")
                })?,
                max_packet_size: usize::try_from(max).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "Hysteria2 gecko 分片长度无效")
                })?,
            }))
        }
    }
}

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU16, Ordering},
    },
    time::Duration,
};

use quinn::{Connection, IdleTimeout, TransportConfig, VarInt};

pub(crate) use socket::ObfsMode;
use tokio::{
    net::UdpSocket,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::{Instant, sleep_until, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::User,
    forward::{self, Context},
    session::{Host, Target},
    telemetry::Gauge,
};

use self::socket::ObfsUdpSocket;

/// 单连接并发双向流上限；同时写入 QUIC `max_concurrent_bidi_streams`。
const MAX_STREAMS: usize = 512;
/// 单连接活跃 UDP 会话上限（全局额度仍由 `limits.max_udp_associations` 限制）。
const MAX_UDP_SESSIONS: usize = 64;
/// QUIC 每连接 DATAGRAM 接收/发送缓冲上限。
const MAX_DATAGRAM_BUFFER: usize = 2 * 1024 * 1024;
/// Hysteria2 QUIC 单流接收窗口（8 MiB）与整连接接收窗口（20 MiB），对齐上游默认配置。
const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;
const CONNECTION_RECEIVE_WINDOW: u32 = 20 * 1024 * 1024;
/// QUIC keep-alive；与上游默认值一致。
const KEEP_ALIVE: Duration = Duration::from_secs(10);

/// 预计算的 Hysteria2 用户摘要表（供绑定与热重载共享）。
pub(crate) struct AuthUsers {
    password_digests: Vec<[u8; 32]>,
    user_names: Vec<String>,
}

impl AuthUsers {
    pub(crate) fn from_users(users: &[User]) -> io::Result<Self> {
        if users.is_empty() {
            return Err(invalid("Hysteria2 至少需要一个用户"));
        }
        let mut password_digests = Vec::with_capacity(users.len());
        let mut user_names = Vec::with_capacity(users.len());
        for user in users {
            if user.password.is_empty() {
                return Err(invalid("Hysteria2 用户密码不得为空"));
            }
            password_digests.push(wire::digest_password(user.password.as_bytes()));
            user_names.push(user.name.clone());
        }
        Ok(Self {
            password_digests,
            user_names,
        })
    }

    pub(crate) fn match_user(&self, password: &[u8]) -> Option<String> {
        let index = wire::match_password_index(password, &self.password_digests)?;
        self.user_names.get(index).cloned()
    }
}

/// 运行时构造的服务端参数。
///
/// 该结构体不直接依赖 `config::Inbound`，便于配置层按需映射；`users` 在构造
/// 时即转换为 SHA-256 摘要，认证路径不再接触明文密码。
pub(crate) struct Options {
    pub tag: String,
    auth_users: Arc<AuthUsers>,
    pub obfs: Option<ObfsMode>,
    /// 未认证 HTTP/3 请求的伪装响应；缺省返回 404。
    pub masquerade: Option<Masquerade>,
    pub udp: bool,
    /// 服务端上行/下行带宽，方向与上游 `bandwidth.up/down` 一致。
    pub bandwidth: Bandwidth,
    /// 是否忽略客户端带宽声明。为真时使用常规拥塞控制，并在认证响应中
    /// 返回 `Hysteria-CC-RX: auto`（上游 `IgnoreClientBandwidth`）。
    pub ignore_client_bandwidth: bool,
    /// 非 Brutal 模式的常规拥塞控制（cubic/new_reno/bbr）。
    pub congestion_control: FallbackCongestion,
    /// 禁用 Brutal 丢包补偿（默认 false）。
    pub disable_loss_compensation: bool,
    pub idle_timeout: Duration,
    pub max_streams: usize,
}

impl Options {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_bandwidth(
        tag: String,
        users: &[User],
        obfs: Option<ObfsMode>,
        masquerade: Option<Masquerade>,
        udp: bool,
        bandwidth: Bandwidth,
        ignore_client_bandwidth: bool,
        idle_timeout: Duration,
    ) -> io::Result<Self> {
        if tag.is_empty() {
            return Err(invalid("Hysteria2 入口 tag 为空"));
        }
        let auth_users = Arc::new(AuthUsers::from_users(users)?);
        if let Some(obfs) = &obfs {
            let password = obfs.password();
            if password.is_empty() || password.len() > wire::MAX_PASSWORD_LENGTH {
                return Err(invalid("Hysteria2 obfs 密码长度无效"));
            }
            if let ObfsMode::Gecko {
                min_packet_size,
                max_packet_size,
                ..
            } = obfs
                && (*min_packet_size == 0
                    || *max_packet_size < *min_packet_size
                    || *max_packet_size > gecko::MAX_FRAME)
            {
                return Err(invalid("Hysteria2 gecko 分片长度无效"));
            }
        }
        if idle_timeout.is_zero() || idle_timeout > Duration::from_secs(86_400) {
            return Err(invalid("Hysteria2 空闲超时无效"));
        }
        Ok(Self {
            tag,
            auth_users,
            obfs,
            masquerade,
            udp,
            bandwidth,
            ignore_client_bandwidth,
            congestion_control: FallbackCongestion::Cubic,
            disable_loss_compensation: false,
            idle_timeout,
            max_streams: MAX_STREAMS,
        })
    }

    pub(crate) fn with_congestion(
        mut self,
        congestion_control: FallbackCongestion,
        disable_loss_compensation: bool,
    ) -> Self {
        self.congestion_control = congestion_control;
        self.disable_loss_compensation = disable_loss_compensation;
        self
    }

    /// 认证成功响应头。
    ///
    /// `Hysteria-CC-RX` 通告的是**服务端接收**带宽（上游 MaxRx），单位
    /// byte/s；`ignore_client_bandwidth` 为真时使用上游的 `auto` 哨兵。
    fn auth_headers(&self) -> io::Result<http::HeaderMap> {
        let rx = self.bandwidth.rx_bytes_per_sec();
        if self.ignore_client_bandwidth {
            wire::auth_ok_headers_auto(self.udp, rx, true)
        } else {
            wire::auth_ok_headers(self.udp, rx)
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "Hysteria2 超时")
}

/// 启动 Hysteria2 服务端；套接字必须已绑定到入口监听地址。
///
/// 调用方需要：
/// 1. 用 `tls::load` 加载证书，并把 `ServerConfig::alpn_protocols` 设为 `["h3"]`；
/// 2. 以 UDP 方式绑定 `listen`（不是 TCP）；
/// 3. 在停机时取消 `stop`，强制停机取消 `force`。
pub(crate) async fn serve(
    socket: UdpSocket,
    tls: Arc<rustls::ServerConfig>,
    options: Options,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    if !tls
        .alpn_protocols
        .iter()
        .any(|protocol| protocol.as_slice() == b"h3")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Hysteria2 TLS 必须提供 ALPN h3",
        ));
    }
    let mut transport = transport_config(&options)?;
    if options.ignore_client_bandwidth {
        transport.congestion_controller_factory(options.congestion_control.build_factory());
    }
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TLS 配置无法用于 QUIC"))?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(Arc::new(transport));
    crate::util::prepare_quic_udp_buffers(&socket);
    let endpoint = ObfsUdpSocket::endpoint(socket, options.obfs.clone(), Some(server.clone()))?;
    let server = Arc::new(server);

    let options = Arc::new(options);
    let permits = Arc::new(Semaphore::new(ctx.limits.max_connections));
    let masquerade_permits = Arc::new(Semaphore::new(
        (ctx.limits.max_connections / 4).clamp(1, 64),
    ));
    let mut connections = JoinSet::new();
    loop {
        while let Some(result) = connections.try_join_next() {
            if result.is_err() {
                tracing::debug!(event = "hysteria2_task_failed");
            }
        }
        tokio::select! {
            biased;
            _ = force.cancelled() => break,
            _ = stop.cancelled() => break,
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if result.is_err() {
                    tracing::debug!(event = "hysteria2_task_failed");
                }
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    incoming.ignore();
                    ctx.stats.reject();
                    continue;
                };
                // 每条连接一个控制句柄：认证请求里的 Hysteria-CC-RX 是
                // 连接级参数，认证完成后写入实际 Brutal 速率。
                let control = BrutalControl::new();
                let server_config = if options.ignore_client_bandwidth {
                    // 与上游一致：忽略客户端带宽时完全不启用 Brutal，直接共享只读配置。
                    Arc::clone(&server)
                } else {
                    match brutal_server_config(&server, &options, &control) {
                        Ok(config) => config,
                        Err(error) => {
                            tracing::debug!(
                                event = "hysteria2_brutal_config_failed",
                                reason = ?error.kind()
                            );
                            incoming.ignore();
                            ctx.stats.reject();
                            continue;
                        }
                    }
                };
                let connection_options = options.clone();
                let connection_ctx = shared.snapshot_or(&ctx);
                let connection_shared = shared.clone();
                let connection_stop = stop.clone();
                let connection_force = force.clone();
                let connection_masq = masquerade_permits.clone();
                let tracker = ctx.children.clone();
                connections.spawn(tracker.track_future(async move {
                    let _permit = permit;
                    if let Err(error) = handle_connection(
                        incoming,
                        ConnectionParams {
                            server_config,
                            control,
                            options: connection_options,
                            ctx: connection_ctx,
                            shared: connection_shared,
                            masquerade_permits: connection_masq,
                            stop: connection_stop,
                            force: connection_force,
                        },
                    )
                    .await
                    {
                        // 日志只记录错误类别，绝不包含认证材料。
                        tracing::debug!(
                            event = "hysteria2_connection_closed",
                            reason = ?error.kind()
                        );
                    }
                }));
            }
        }
    }

    if !force.is_cancelled() {
        let shutdown = Duration::from_millis(ctx.limits.shutdown_timeout_ms);
        tokio::select! {
            biased;
            _ = force.cancelled() => {}
            _ = timeout(shutdown, async {
                while connections.join_next().await.is_some() {}
            }) => {}
        }
    }
    endpoint.close(VarInt::from_u32(0), b"shutdown");
    connections.abort_all();
    while connections.join_next().await.is_some() {}
    let _ = timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
    Ok(())
}

fn transport_config(options: &Options) -> io::Result<TransportConfig> {
    let mut transport = TransportConfig::default();
    let streams =
        u32::try_from(options.max_streams.min(MAX_STREAMS)).map_err(|_| invalid("流上限无效"))?;
    transport.max_concurrent_bidi_streams(VarInt::from_u32(streams));
    // h3 需要客户端/服务端控制流与 QPACK 流；认证完成后不再使用，
    // 但仍给出有界额度避免对端无限开单向流。
    transport.max_concurrent_uni_streams(VarInt::from_u32(16));
    transport.stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW));
    transport.receive_window(VarInt::from_u32(CONNECTION_RECEIVE_WINDOW));
    transport.datagram_receive_buffer_size(Some(MAX_DATAGRAM_BUFFER));
    transport.datagram_send_buffer_size(MAX_DATAGRAM_BUFFER);
    transport.max_idle_timeout(Some(
        IdleTimeout::try_from(options.idle_timeout)
            .map_err(|_| invalid("Hysteria2 空闲超时超出 QUIC 范围"))?,
    ));
    transport.keep_alive_interval(Some(KEEP_ALIVE));
    // Hysteria2 以 1200 字节起步；obfs salt 再增加 8 字节，仍低于 IPv6
    // 最小 MTU 1280。启用 obfs 时关闭路径 MTU 发现，避免 quinn 把报文
    // 增长到 1450 字节后叠加 8 字节 salt 触发黑洞。
    transport.initial_mtu(1200);
    if options.obfs.is_some() {
        transport.mtu_discovery_config(None);
    }
    Ok(transport)
}

/// 构造带 Brutal 控制器的单连接 `ServerConfig`。
///
/// quinn 的拥塞控制器只能在连接建立时由工厂构造，而客户端带宽声明要等
/// HTTP/3 认证后才拿到；因此工厂绑定一个共享的 [`BrutalControl`]，认证
/// 前速率保持 0（回退常规拥塞控制），认证后写入实际速率。
fn brutal_server_config(
    base: &quinn::ServerConfig,
    options: &Options,
    control: &Arc<BrutalControl>,
) -> io::Result<Arc<quinn::ServerConfig>> {
    let mut transport = transport_config(options)?;
    transport.congestion_controller_factory(BrutalFactory::new(
        control.clone(),
        options.congestion_control,
        options.disable_loss_compensation,
    ));
    let mut config = base.clone();
    config.transport_config(Arc::new(transport));
    Ok(Arc::new(config))
}

/// HTTP/3 认证后连接的去向。
enum AuthOutcome {
    /// 认证成功；h3 控点必须保留到代理会话结束。
    Authenticated(H3Connection, String),
    /// 未认证但配置了 masquerade；继续用同一连接响应 GET/HEAD 等请求。
    Masquerade(H3Connection),
    /// 未认证且没有 masquerade；立即关闭。
    Rejected,
}

type H3Connection = h3::server::Connection<h3_quinn::Connection, bytes::Bytes>;
type H3RequestStream = h3::server::RequestStream<h3_quinn::BidiStream<bytes::Bytes>, bytes::Bytes>;

struct ConnectionParams {
    server_config: Arc<quinn::ServerConfig>,
    control: Arc<BrutalControl>,
    options: Arc<Options>,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    masquerade_permits: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
}

async fn handle_connection(incoming: quinn::Incoming, params: ConnectionParams) -> io::Result<()> {
    let ConnectionParams {
        server_config,
        control,
        options,
        ctx,
        shared,
        masquerade_permits,
        stop,
        force,
    } = params;
    let _gauge = ctx.stats.enter(Gauge::Connection);
    let handshake_timeout = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let deadline = Instant::now()
        .checked_add(handshake_timeout)
        .unwrap_or_else(Instant::now);
    let connecting = incoming
        .accept_with(server_config)
        .map_err(|_| invalid("QUIC 握手失败"))?;
    let connection = timeout_at(deadline, connecting)
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| invalid("QUIC 握手失败"))?;

    let masquerade = options.masquerade.clone();
    match timeout_at(
        deadline,
        authenticate(&connection, &options, &control, &ctx),
    )
    .await
    {
        Ok(Ok(AuthOutcome::Authenticated(h3, user))) => {
            let result =
                run_connection(&connection, options, ctx, shared, stop, force, Some(user)).await;
            // `h3::server::Connection` 在 Drop 时关闭整个 QUIC 连接，因此必须
            // 保留到代理会话结束；提前丢弃会让认证成功的连接立即被关闭。
            drop(h3);
            connection.close(VarInt::from_u32(0), b"");
            result
        }
        Ok(Ok(AuthOutcome::Masquerade(h3))) => {
            let Some(handler) = masquerade else {
                connection.close(VarInt::from_u32(0), b"");
                return Ok(());
            };
            // 为未认证伪装连接设立独立并发上限，防止打满合法用户的 max_connections 槽位。
            let Ok(_masq_permit) = masquerade_permits.try_acquire_owned() else {
                connection.close(VarInt::from_u32(0), b"");
                return Ok(());
            };
            let result =
                masquerade::serve_masquerade_connection(h3, handler, ctx, stop, force).await;
            connection.close(VarInt::from_u32(0), b"");
            result
        }
        _ => {
            // 认证失败必须计入 rejected，否则运维无法从指标区分
            // 「无人连接」与「有人在反复猜密码」。
            ctx.stats.reject();
            connection.close(VarInt::from_u32(0), b"auth failed");
            Ok(())
        }
    }
}

/// HTTP/3 认证。
///
/// 兼容上游的判定：`POST https://hysteria/auth`，密码取自 `Hysteria-Auth`，
/// 成功状态码 233。未认证请求在配置 masquerade 时返回伪装内容并继续服务同一
/// 连接；否则返回 404 并关闭。
async fn authenticate(
    connection: &Connection,
    options: &Options,
    control: &BrutalControl,
    ctx: &Arc<Context>,
) -> io::Result<AuthOutcome> {
    let mut h3_builder = h3::server::builder();
    h3_builder.max_field_section_size(16 * 1024);
    let mut h3_connection: H3Connection = h3_builder
        .build(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(|_| invalid("HTTP/3 初始化失败"))?;
    let accepted = h3_connection
        .accept()
        .await
        .map_err(|_| invalid("HTTP/3 请求无效"))?;
    let Some(resolver) = accepted else {
        return Ok(AuthOutcome::Rejected);
    };
    let (request, mut stream) = resolver
        .resolve_request()
        .await
        .map_err(|_| invalid("HTTP/3 请求无效"))?;

    if !wire::is_auth_request(request.method(), request.uri()) {
        return reject_request(&mut stream, &request, options, h3_connection, ctx).await;
    }
    let request_auth = match wire::parse_auth_request(request.headers()) {
        Ok(value) => value,
        Err(_) => return reject_request(&mut stream, &request, options, h3_connection, ctx).await,
    };
    let matched_user = {
        let auth = ctx.auth.snapshot();
        let auth_users = auth
            .hysteria2(&options.tag)
            .map(Arc::as_ref)
            .unwrap_or(&options.auth_users);
        auth_users.match_user(&request_auth.password)
    };
    let Some(user_name) = matched_user else {
        return reject_request(&mut stream, &request, options, h3_connection, ctx).await;
    };

    // 上游：实际发送速率 = min(客户端声明的接收带宽, 服务端 MaxTx)；
    // ignoreClientBandwidth 为真时速率置 0，回退常规拥塞控制。
    let tx_bytes_per_sec = brutal::negotiate_tx_bytes(
        request_auth.rx,
        options.bandwidth,
        options.ignore_client_bandwidth,
    );
    control.set_rate(tx_bytes_per_sec);
    let headers = options.auth_headers()?;
    let response = response(wire::STATUS_AUTH_OK, headers)?;
    stream
        .send_response(response)
        .await
        .map_err(|_| invalid("HTTP/3 响应发送失败"))?;
    stream
        .finish()
        .await
        .map_err(|_| invalid("HTTP/3 响应结束失败"))?;
    Ok(AuthOutcome::Authenticated(h3_connection, user_name))
}

async fn reject_request(
    stream: &mut H3RequestStream,
    request: &http::Request<()>,
    options: &Options,
    h3_connection: H3Connection,
    ctx: &Arc<Context>,
) -> io::Result<AuthOutcome> {
    match &options.masquerade {
        None => {
            let response = response(http::StatusCode::NOT_FOUND.as_u16(), http::HeaderMap::new())?;
            let _ = stream.send_response(response).await;
            let _ = stream.finish().await;
            Ok(AuthOutcome::Rejected)
        }
        Some(masquerade) => {
            masquerade::respond_masquerade(stream, request, masquerade, ctx).await?;
            Ok(AuthOutcome::Masquerade(h3_connection))
        }
    }
}

fn response(status: u16, headers: http::HeaderMap) -> io::Result<http::Response<()>> {
    let status = http::StatusCode::from_u16(status).map_err(|_| invalid("HTTP 状态码无效"))?;
    let mut response = http::Response::new(());
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    Ok(response)
}

async fn run_connection(
    connection: &Connection,
    options: Arc<Options>,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    stop: CancellationToken,
    force: CancellationToken,
    user: Option<String>,
) -> io::Result<()> {
    // Brutal 的 RTT 由控制器在 `on_ack` 回调中直接读取，不再轮询连接。
    let mut tasks: JoinSet<()> = JoinSet::new();
    if options.udp {
        let udp_connection = connection.clone();
        let udp_options = options.clone();
        let udp_ctx = ctx.clone();
        let udp_shared = shared.clone();
        let udp_traffic = user
            .as_ref()
            .map(|name| ctx.stats.user_counter(&options.tag, name));
        let udp_user = user.clone();
        let udp_stop = stop.clone();
        tasks.spawn(async move {
            udp_loop(
                udp_connection,
                udp_options,
                udp_ctx,
                udp_shared,
                udp_traffic,
                udp_user,
                udp_stop,
            )
            .await;
        });
    }
    let user_token = user
        .as_deref()
        .map(|name| ctx.user_sessions.token(&options.tag, name));
    let streams = Arc::new(Semaphore::new(options.max_streams));
    let draining = loop {
        // 回收已结束的流任务，避免长连接在高 churn 下累积 JoinSet 句柄。
        while let Some(result) = tasks.try_join_next() {
            if result.is_err() {
                tracing::debug!(event = "hysteria2_task_failed");
            }
        }
        tokio::select! {
            biased;
            _ = force.cancelled() => break false,
            _ = stop.cancelled() => break true,
            _ = async {
                match &user_token {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending().await,
                }
            } => break false,
            _ = connection.closed() => break false,
            accepted = connection.accept_bi() => {
                let (send, recv) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => break false,
                };
                let Ok(permit) = streams.clone().try_acquire_owned() else {
                    let mut send = send;
                    let _ = send.reset(VarInt::from_u32(0));
                    ctx.stats.reject();
                    continue;
                };
                let tag = options.tag.clone();
                let stream_ctx = shared.snapshot_or(&ctx);
                let stream_user = user.clone();
                let tracker = ctx.children.clone();
                tasks.spawn(tracker.track_future(async move {
                    let _permit = permit;
                    let work = async {
                        if let Err(error) =
                            handle_stream(send, recv, &tag, &stream_ctx, stream_user.as_deref())
                                .await
                        {
                            tracing::debug!(
                                event = "hysteria2_stream_closed",
                                reason = ?error.kind()
                            );
                        }
                    };
                    if let Some(name) = stream_user.clone() {
                        forward::with_connection_user(name, work).await;
                    } else {
                        work.await;
                    }
                }));
            }
        }
    };

    if draining && !force.is_cancelled() {
        let shutdown = Duration::from_millis(ctx.limits.shutdown_timeout_ms);
        tokio::select! {
            biased;
            _ = force.cancelled() => {}
            _ = async {
                match &user_token {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending().await,
                }
            } => {}
            _ = connection.closed() => {}
            _ = timeout(shutdown, async {
                while let Some(result) = tasks.join_next().await {
                    if result.is_err() {
                        tracing::debug!(event = "hysteria2_task_failed");
                    }
                }
            }) => {}
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

/// 单个 TCP 代理流。
async fn handle_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    tag: &str,
    ctx: &Arc<Context>,
    user: Option<&str>,
) -> io::Result<()> {
    let handshake = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let frame = timeout(handshake, wire::read_varint(&mut recv))
        .await
        .map_err(|_| timed_out())??;
    if frame != wire::FRAME_TYPE_TCP_REQUEST {
        return Err(invalid("未知的 Hysteria2 帧类型"));
    }
    let destination = timeout(handshake, wire::read_tcp_request(&mut recv))
        .await
        .map_err(|_| timed_out())??;
    // 规范：服务端 MUST 对每个 TCP 请求回 TCPResponse。地址解析失败也要回
    // Error，否则客户端只会看到流被重置而没有原因。
    let target = match wire::parse_host_port(&destination)
        .and_then(|(host, port)| target_from_wire(&host, port))
    {
        Ok(target) => target,
        Err(_) => {
            let response = wire::encode_tcp_response(false, "invalid address", &[])?;
            let _ = timeout(handshake, send.write_all(&response)).await;
            let _ = send.finish();
            return Ok(());
        }
    };

    // 首包嗅探：Hysteria2 的客户端通常把首包与 TCPRequest 一起发出，所以
    // 这里有机会读到 TLS SNI / HTTP Host。未为该入口配置 `sniffing` 时
    // `sniff_route_read` 直接返回原样，零开销。
    //
    // 只用读侧：写侧还要在失败分支 `finish()`，不能与读侧合成一个对象。
    // 准入在嗅探与拨号之前：到期账户不应触发 DNS 或上游连接，
    // 也不应从「connect failed」与成功应答的差别判断目标可达性。
    if !ctx.stats.admit_user(tag, user) {
        let response = wire::encode_tcp_response(false, "unauthorized", &[])?;
        let _ = timeout(handshake, send.write_all(&response)).await;
        let _ = send.finish();
        return Ok(());
    }
    let (recv, route, dial) = crate::sniff::sniff_route_read(ctx, tag, recv, &target).await;
    match ctx.connect_routed(tag, &route, &dial).await {
        Ok(upstream) => {
            let response = wire::encode_tcp_response(true, "", &[])?;
            timeout(handshake, send.write_all(&response))
                .await
                .map_err(|_| timed_out())??;
            // 后续字节直接双向中继；已读首包由 `Prefixed` 原样回放。
            let stream = ctx.stats.count_user(tag, user, tokio::io::join(recv, send));
            forward::relay(stream, upstream, ctx.stats.clone()).await?;
        }
        Err(_) => {
            // 不回显内部错误细节；上游把 err.Error() 写回客户端。
            let response = wire::encode_tcp_response(false, "connect failed", &[])?;
            let _ = timeout(handshake, send.write_all(&response)).await;
            let _ = send.finish();
        }
    }
    Ok(())
}

fn target_from_wire(host: &str, port: u16) -> io::Result<Target> {
    if port == 0 {
        return Err(invalid("Hysteria2 目标端口为 0"));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Target {
            host: Host::Ip(ip),
            port,
        });
    }
    if host.is_empty() || host.len() > 255 || !host.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(invalid("Hysteria2 目标域名无效"));
    }
    Ok(Target {
        host: Host::Domain(host.to_ascii_lowercase()),
        port,
    })
}

/// UDP DATAGRAM 总循环。
async fn udp_loop(
    connection: Connection,
    options: Arc<Options>,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    traffic: Option<Arc<crate::telemetry::UserCounters>>,
    // 已认证用户名；准入要按账户判定，而 `traffic` 只是计数器。
    user: Option<String>,
    stop: CancellationToken,
) {
    let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut reassembler = client_udp::Reassembler::default();
    let mut draining = false;
    loop {
        // 回收已结束的会话任务句柄。
        while tasks.try_join_next().is_some() {}
        let datagram = tokio::select! {
            biased;
            _ = stop.cancelled() => {
                draining = true;
                break;
            }
            result = connection.read_datagram() => match result {
                Ok(datagram) => datagram,
                Err(_) => break,
            },
        };
        let message = match wire::decode_udp_message(&datagram) {
            Ok(message) => message,
            Err(_) => {
                ctx.stats.drop_packet();
                continue;
            }
        };
        let Some(payload) = reassembler.feed((message.session_id, message.packet_id), &message)
        else {
            continue;
        };
        let (host, port) = match wire::parse_host_port(message.destination) {
            Ok(value) => value,
            Err(_) => {
                ctx.stats.drop_packet();
                continue;
            }
        };
        let target = match target_from_wire(&host, port) {
            Ok(target) => target,
            Err(_) => {
                ctx.stats.drop_packet();
                continue;
            }
        };
        let current_ctx = shared.snapshot_or(&ctx);
        dispatch_packet(
            UdpDispatchCtx {
                sessions: &sessions,
                user: user.as_deref(),
                connection: &connection,
                ctx: &current_ctx,
                options: &options,
                traffic: &traffic,
            },
            &mut tasks,
            message.session_id,
            target,
            payload,
        );
    }
    if draining {
        // 停止接收新 UDP 映射并关闭现有会话通道，让已排队数据包自然排空；
        // 外层 `run_connection` 会在 `shutdown_timeout_ms` 或 force 后兜底 abort。
        drop(sessions);
    } else {
        tasks.abort_all();
    }
    while tasks.join_next().await.is_some() {}
}

type SessionMap = Arc<Mutex<HashMap<u32, mpsc::Sender<QueuedPacket>>>>;
type Activity = Arc<Mutex<Instant>>;

struct UdpDispatchCtx<'a> {
    sessions: &'a SessionMap,
    user: Option<&'a str>,
    connection: &'a Connection,
    ctx: &'a Arc<Context>,
    options: &'a Arc<Options>,
    traffic: &'a Option<Arc<crate::telemetry::UserCounters>>,
}

struct UdpSessionParams {
    session_id: u32,
    slot: OwnedSemaphorePermit,
    connection: Connection,
    ctx: Arc<Context>,
    options: Arc<Options>,
    sessions: SessionMap,
    traffic: Option<Arc<crate::telemetry::UserCounters>>,
}

#[derive(Clone, Copy)]
struct UdpForwardCtx<'a> {
    connection: &'a Connection,
    ctx: &'a Arc<Context>,
    tag: &'a str,
    traffic: &'a Option<Arc<crate::telemetry::UserCounters>>,
    session_id: u32,
    packet_id: &'a Arc<AtomicU16>,
    activity: &'a Activity,
}

fn dispatch_packet(
    dispatch: UdpDispatchCtx<'_>,
    tasks: &mut JoinSet<()>,
    session_id: u32,
    target: Target,
    payload: Vec<u8>,
) {
    let UdpDispatchCtx {
        sessions,
        user,
        connection,
        ctx,
        options,
        traffic,
    } = dispatch;
    let existing = lock(sessions).get(&session_id).cloned();
    let sender = match existing {
        Some(sender) => sender,
        None => {
            // 新会话准入：到期账户不应开新 UDP 关联。
            if !ctx.stats.admit_user(&options.tag, user) {
                ctx.stats.reject();
                return;
            }
            let Ok(slot) = ctx.udp_slots.clone().try_acquire_owned() else {
                ctx.stats.reject();
                return;
            };
            let mut guard = lock(sessions);
            if guard.len() >= MAX_UDP_SESSIONS {
                ctx.stats.reject();
                return;
            }
            let (sender, receiver) = mpsc::channel(ctx.limits.udp_queue_packets);
            guard.insert(session_id, sender.clone());
            drop(guard);
            let _ = tasks.spawn(udp_session(
                receiver,
                UdpSessionParams {
                    session_id,
                    slot,
                    connection: connection.clone(),
                    ctx: ctx.clone(),
                    options: options.clone(),
                    sessions: sessions.clone(),
                    traffic: traffic.clone(),
                },
            ));
            sender
        }
    };

    let Some(packet) = QueuedPacket::reserve(ctx, target, payload) else {
        ctx.stats.drop_packet();
        return;
    };
    if sender.try_send(packet).is_err() {
        ctx.stats.drop_packet();
    }
}

struct QueuedPacket {
    target: Target,
    payload: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

impl QueuedPacket {
    fn reserve(ctx: &Context, target: Target, payload: Vec<u8>) -> Option<Self> {
        let bytes = u32::try_from(payload.len().max(1)).ok()?;
        let permit = ctx.udp_bytes.clone().try_acquire_many_owned(bytes).ok()?;
        Some(Self {
            target,
            payload,
            _budget: permit,
        })
    }
}

async fn udp_session(mut receiver: mpsc::Receiver<QueuedPacket>, params: UdpSessionParams) {
    let UdpSessionParams {
        session_id,
        slot: _slot,
        connection,
        ctx,
        options,
        sessions,
        traffic,
    } = params;
    let _gauge = ctx.stats.enter(Gauge::Udp);
    let activity: Activity = Arc::new(Mutex::new(Instant::now()));
    let packet_id = Arc::new(AtomicU16::new(0));
    let mut mappings: HashMap<Target, UdpMapping> = HashMap::new();
    let mut route_cache: HashMap<Target, (crate::route::Selected, Instant)> = HashMap::new();
    let mut tasks: JoinSet<()> = JoinSet::new();
    loop {
        // 映射读取任务通常随会话结束；这里回收异常退出的句柄。
        while tasks.try_join_next().is_some() {}
        let deadline = lock(&activity)
            .checked_add(options.idle_timeout)
            .unwrap_or_else(Instant::now);
        tokio::select! {
            _ = sleep_until(deadline) => {
                let expired = lock(&activity)
                    .checked_add(options.idle_timeout)
                    .is_none_or(|next| Instant::now() >= next);
                if expired {
                    break;
                }
            }
            packet = receiver.recv() => {
                let Some(packet) = packet else {
                    break;
                };
                if forward_to(
                    UdpForwardCtx {
                        connection: &connection,
                        ctx: &ctx,
                        tag: &options.tag,
                        traffic: &traffic,
                        session_id,
                        packet_id: &packet_id,
                        activity: &activity,
                    },
                    &mut mappings,
                    &mut route_cache,
                    &mut tasks,
                    packet,
                )
                .await
                .is_err()
                {
                    ctx.stats.drop_packet();
                }
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    lock(&sessions).remove(&session_id);
}

/// 单目标的 UDP 出站方式。
///
/// 直连保持原有快路径（每目标一个 connected socket + 读任务）；代理出站
/// 共用一个 `RoutedUdp`，由它负责上游关联与回程。
enum UdpMapping {
    Direct {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
        reader: tokio::task::AbortHandle,
    },
    Proxied {
        outgoing: mpsc::Sender<crate::udp::QueuedUplink>,
        reader: tokio::task::AbortHandle,
    },
}

impl UdpMapping {
    fn is_proxied(&self) -> bool {
        matches!(self, Self::Proxied { .. })
    }
}

fn spawn_proxied_mapping(
    fwd: UdpForwardCtx<'_>,
    tasks: &mut JoinSet<()>,
    target: &Target,
    outlet: crate::udp::RoutedUdp,
) -> UdpMapping {
    let UdpForwardCtx {
        connection,
        ctx,
        tag,
        traffic,
        session_id,
        packet_id,
        activity,
    } = fwd;
    // 回程要把目标地址写回 QUIC 报头，提前格式化一次避免逐包堆分配。
    let target_host = match &target.host {
        crate::session::Host::Ip(ip) => ip.to_string(),
        crate::session::Host::Domain(domain) => domain.clone(),
    };
    let destination = wire::format_host_port(&target_host, target.port);
    let (tx, mut rx) = mpsc::channel::<crate::udp::QueuedUplink>(64);
    let reader_connection = connection.clone();
    let reader_traffic = traffic.clone();
    let reader_activity = activity.clone();
    let reader_packet_id = packet_id.clone();
    let reader_ctx = ctx.clone();
    let tracker = ctx.children.clone();
    let reader = tasks.spawn(tracker.track_future(async move {
        // `RoutedUdp` 的 send 与 recv 必须由同一处持有，因此整个
        // 移进任务：发送走 channel，回程在这里写回 QUIC。
        let mut outlet = outlet;
        loop {
            tokio::select! {
                biased;
                outgoing = rx.recv() => {
                    let Some(packet) = outgoing else { break };
                    if outlet.send_queued(packet).await.is_err() {
                        break;
                    }
                }
                datagram = outlet.recv() => {
                    let Ok(datagram) = datagram else { break };
                    let length = datagram.payload.len();
                    let id = reader_packet_id.fetch_add(1, Ordering::Relaxed);
                    let mtu = reader_connection
                        .max_datagram_size()
                        .unwrap_or(wire::UDP_MTU)
                        .min(wire::UDP_MTU);
                    let fragments = match wire::fragment_udp_message(
                        session_id,
                        id,
                        &destination,
                        &datagram.payload,
                        mtu,
                    ) {
                        Ok(fragments) => fragments,
                        Err(_) => {
                            reader_ctx.stats.drop_packet();
                            continue;
                        }
                    };
                    let mut conn_lost = false;
                    for fragment in fragments {
                        if let Err(error) = reader_connection.send_datagram(fragment.into()) {
                            reader_ctx.stats.drop_packet();
                            if matches!(error, quinn::SendDatagramError::ConnectionLost(_)) {
                                conn_lost = true;
                            }
                            break;
                        }
                    }
                    if conn_lost {
                        break;
                    }
                    *lock(&reader_activity) = Instant::now();
                    reader_ctx
                        .stats
                        .downlink
                        .fetch_add(length as u64, Ordering::Relaxed);
                    if let Some(counter) = &reader_traffic {
                        counter.add(false, length);
                    }
                }
            }
        }
    }));
    let _ = tag;
    UdpMapping::Proxied {
        outgoing: tx,
        reader,
    }
}

async fn forward_to(
    fwd: UdpForwardCtx<'_>,
    mappings: &mut HashMap<Target, UdpMapping>,
    route_cache: &mut HashMap<Target, (crate::route::Selected, Instant)>,
    tasks: &mut JoinSet<()>,
    packet: QueuedPacket,
) -> io::Result<()> {
    let UdpForwardCtx {
        connection,
        ctx,
        tag,
        traffic,
        session_id,
        packet_id,
        activity,
    } = fwd;
    // 短周期路由缓存（1 秒），避免高包率 UDP 逐包重跑全表选路，同时及时感知路由/urltest 变化。
    let now = Instant::now();
    let selected = if let Some((cached, cached_at)) = route_cache.get(&packet.target)
        && now.duration_since(*cached_at) < Duration::from_secs(1)
    {
        cached.clone()
    } else {
        let selected = ctx.udp_selected(tag, &packet.target).await?;
        if route_cache.len() >= ctx.limits.max_udp_targets.max(64) {
            route_cache.retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(1));
        }
        if route_cache.len() < ctx.limits.max_udp_targets.max(64) {
            route_cache.insert(packet.target.clone(), (selected.clone(), now));
        }
        selected
    };
    let proxied = selected.udp_proxied()?;
    let payload_limit = ctx.limits.max_udp_payload.min(wire::MAX_UDP_PAYLOAD);
    if packet.payload.len() > payload_limit {
        return Err(invalid("Hysteria2 UDP 载荷过长"));
    }

    // 路由变化可能把同一目标从直连改为代理（或反之）；旧映射不再适用。
    if mappings
        .get(&packet.target)
        .is_some_and(|mapping| {
            mapping.is_proxied() != proxied
                || matches!(mapping, UdpMapping::Direct { peer, .. } if !selected.allows_cached_peer(*peer))
        })
        && let Some(removed) = mappings.remove(&packet.target)
    {
        match removed {
            UdpMapping::Direct { reader, .. } | UdpMapping::Proxied { reader, .. } => {
                reader.abort();
            }
        }
    }

    // 清理已退出的映射，避免占满 max_udp_targets 或落入死映射黑洞。
    mappings.retain(|_, mapping| match mapping {
        UdpMapping::Direct { reader, .. } => !reader.is_finished(),
        UdpMapping::Proxied { outgoing, reader } => {
            if outgoing.is_closed() || reader.is_finished() {
                reader.abort();
                false
            } else {
                true
            }
        }
    });

    if proxied {
        let payload_len = packet.payload.len();
        let queued = crate::udp::QueuedUplink::from_reserved(packet.payload, packet._budget);
        if !mappings.contains_key(&packet.target) {
            if mappings.len() >= ctx.limits.max_udp_targets {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "UDP 目标上限"));
            }
            let outlet = crate::udp::RoutedUdp::new_child(
                ctx.clone(),
                tag.to_owned(),
                packet.target.clone(),
            )
            .await?;
            let mapping = spawn_proxied_mapping(fwd, tasks, &packet.target, outlet);
            mappings.insert(packet.target.clone(), mapping);
        }
        let Some(UdpMapping::Proxied { outgoing, .. }) = mappings.get(&packet.target) else {
            return Err(io::Error::other("UDP 映射类型不一致"));
        };
        match outgoing.try_send(queued) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                ctx.stats.drop_packet();
                return Ok(());
            }
            Err(mpsc::error::TrySendError::Closed(queued)) => {
                if let Some(UdpMapping::Proxied { reader, .. }) = mappings.remove(&packet.target) {
                    reader.abort();
                }
                if mappings.len() >= ctx.limits.max_udp_targets {
                    ctx.stats.drop_packet();
                    return Ok(());
                }
                let outlet = match crate::udp::RoutedUdp::new_child(
                    ctx.clone(),
                    tag.to_owned(),
                    packet.target.clone(),
                )
                .await
                {
                    Ok(outlet) => outlet,
                    Err(_) => {
                        ctx.stats.drop_packet();
                        return Ok(());
                    }
                };
                let mapping = spawn_proxied_mapping(fwd, tasks, &packet.target, outlet);
                let retry_res = match &mapping {
                    UdpMapping::Proxied { outgoing, .. } => outgoing.try_send(queued),
                    UdpMapping::Direct { .. } => unreachable!(),
                };
                match retry_res {
                    Ok(()) => {
                        mappings.insert(packet.target.clone(), mapping);
                    }
                    Err(_) => {
                        if let UdpMapping::Proxied { reader, .. } = mapping {
                            reader.abort();
                        }
                        ctx.stats.drop_packet();
                        return Ok(());
                    }
                }
            }
        }
        *lock(activity) = Instant::now();
        ctx.stats
            .uplink
            .fetch_add(payload_len as u64, Ordering::Relaxed);
        if let Some(counter) = traffic {
            counter.add(true, payload_len);
        }
        return Ok(());
    }

    if !mappings.contains_key(&packet.target) {
        if mappings.len() >= ctx.limits.max_udp_targets {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "UDP 目标上限"));
        }
        let address = ctx.direct_udp_address(&selected, &packet.target).await?;
        let bind = if address.is_ipv4() {
            SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
        } else {
            SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
        };
        let socket = Arc::new(UdpSocket::bind(bind).await?);
        // connected UDP 套接字由内核过滤非目标来源。
        socket.connect(address).await?;
        let reader_socket = socket.clone();
        let reader_connection = connection.clone();
        let reader_ctx = ctx.clone();
        let reader_traffic = traffic.clone();
        let reader_activity = activity.clone();
        let reader_packet_id = packet_id.clone();
        let tracker = ctx.children.clone();
        let destination = wire::format_host_port(&address.ip().to_string(), address.port());
        let reader = tasks.spawn(tracker.track_future(async move {
            let mut slab = crate::udp::UdpRecvSlab::new(wire::MAX_UDP_PAYLOAD + 1);
            loop {
                let length = match slab.recv(&reader_socket).await {
                    Ok(0) => {
                        slab.discard();
                        continue;
                    }
                    Ok(length) => length,
                    Err(_) => break,
                };
                if length > wire::MAX_UDP_PAYLOAD {
                    slab.discard();
                    reader_ctx.stats.drop_packet();
                    continue;
                }
                let id = reader_packet_id.fetch_add(1, Ordering::Relaxed);
                let mtu = reader_connection
                    .max_datagram_size()
                    .unwrap_or(wire::UDP_MTU)
                    .min(wire::UDP_MTU);
                let fragments = match wire::fragment_udp_message(
                    session_id,
                    id,
                    &destination,
                    slab.as_slice(),
                    mtu,
                ) {
                    Ok(fragments) => fragments,
                    Err(_) => {
                        slab.discard();
                        reader_ctx.stats.drop_packet();
                        continue;
                    }
                };
                slab.discard();
                let mut conn_lost = false;
                for fragment in fragments {
                    if let Err(error) = reader_connection.send_datagram(fragment.into()) {
                        reader_ctx.stats.drop_packet();
                        if matches!(error, quinn::SendDatagramError::ConnectionLost(_)) {
                            conn_lost = true;
                        }
                        break;
                    }
                }
                if conn_lost {
                    break;
                }
                *lock(&reader_activity) = Instant::now();
                reader_ctx
                    .stats
                    .downlink
                    .fetch_add(length as u64, Ordering::Relaxed);
                if let Some(counter) = &reader_traffic {
                    counter.add(false, length);
                }
            }
        }));
        mappings.insert(
            packet.target.clone(),
            UdpMapping::Direct {
                socket,
                peer: address,
                reader,
            },
        );
    }

    let Some(UdpMapping::Direct { socket, .. }) = mappings.get(&packet.target) else {
        return Err(io::Error::other("UDP 映射丢失"));
    };
    let written = socket.send(&packet.payload).await?;
    if written != packet.payload.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "UDP 报文未完整发送",
        ));
    }
    *lock(activity) = Instant::now();
    ctx.stats
        .uplink
        .fetch_add(written as u64, Ordering::Relaxed);
    if let Some(counter) = traffic {
        counter.add(true, written);
    }
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    async fn loopback_quic_pair() -> (quinn::Endpoint, quinn::Endpoint, Connection, Connection) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
        let key_der =
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let server_crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(server_crypto));
        let server_endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server_endpoint.local_addr().unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client_crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_tls)).unwrap();
        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint
            .set_default_client_config(quinn::ClientConfig::new(Arc::new(client_crypto)));

        let (server_conn, client_conn) = tokio::join!(
            async { server_endpoint.accept().await.unwrap().await.unwrap() },
            async {
                client_endpoint
                    .connect(addr, "localhost")
                    .unwrap()
                    .await
                    .unwrap()
            }
        );
        (server_endpoint, client_endpoint, server_conn, client_conn)
    }

    fn proxied_context(max_udp_targets: usize, udp_queue_bytes: usize) -> Arc<Context> {
        let value = serde_json::json!({
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "hy2", "listen": "127.0.0.1:0"}],
            "outbounds": [{"type": "socks5", "tag": "proxy", "endpoint": "127.0.0.1:1"}],
            "route": {"default": "proxy"},
            "limits": {
                "max_udp_targets": max_udp_targets,
                "max_udp_associations": 1,
                "udp_queue_bytes": udp_queue_bytes,
                "udp_queue_packets": 4
            }
        });
        Arc::new(Context::new(&Config::from_json(&value.to_string()).unwrap()).unwrap())
    }

    #[tokio::test]
    async fn proxied_udp_full_queue_drops_without_blocking() {
        let (server_ep, client_ep, server_conn, client_conn) = loopback_quic_pair().await;
        let ctx = proxied_context(4, 64);
        let target: Target = "198.51.100.1:53".parse::<SocketAddr>().unwrap().into();
        let _outer_slot = ctx.udp_slots.clone().try_acquire_owned().unwrap();
        let _outer_gauge = ctx.stats.enter(Gauge::Udp);

        let (tx, _rx) = mpsc::channel::<crate::udp::QueuedUplink>(1);
        let holder = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        let fill_permit = ctx.udp_bytes.clone().try_acquire_many_owned(4).unwrap();
        tx.try_send(crate::udp::QueuedUplink::from_reserved(
            vec![1, 2, 3, 4],
            fill_permit,
        ))
        .unwrap();

        let mut mappings = HashMap::new();
        mappings.insert(
            target.clone(),
            UdpMapping::Proxied {
                outgoing: tx,
                reader: holder.abort_handle(),
            },
        );
        let mut route_cache = HashMap::new();
        let mut tasks = JoinSet::new();
        let activity = Arc::new(Mutex::new(Instant::now()));
        let packet_id = Arc::new(AtomicU16::new(0));
        let dropped_before = ctx.stats.snapshot().dropped;

        let packet = QueuedPacket::reserve(&ctx, target, b"drop".to_vec()).unwrap();
        assert_eq!(ctx.udp_bytes.available_permits(), 56);

        timeout(
            Duration::from_millis(200),
            forward_to(
                UdpForwardCtx {
                    connection: &server_conn,
                    ctx: &ctx,
                    tag: "hy2",
                    traffic: &None,
                    session_id: 1,
                    packet_id: &packet_id,
                    activity: &activity,
                },
                &mut mappings,
                &mut route_cache,
                &mut tasks,
                packet,
            ),
        )
        .await
        .expect("满队时 forward_to 绝不得阻塞")
        .expect("满队丢包应干净返回 Ok(())");
        assert_eq!(ctx.stats.snapshot().dropped, dropped_before + 1);
        assert_eq!(
            ctx.udp_bytes.available_permits(),
            60,
            "满队丢弃后必须归还该包已预约的字节额度"
        );
        assert_eq!(ctx.udp_slots.available_permits(), 0);
        assert_eq!(ctx.stats.snapshot().udp_associations, 1);

        holder.abort();
        drop(_rx);
        tasks.abort_all();
        server_conn.close(VarInt::from_u32(0), b"");
        client_conn.close(VarInt::from_u32(0), b"");
        server_ep.close(VarInt::from_u32(0), b"");
        client_ep.close(VarInt::from_u32(0), b"");
    }

    #[tokio::test]
    async fn proxied_udp_dead_mapping_is_cleaned_and_rebuilt() {
        let (server_ep, client_ep, server_conn, client_conn) = loopback_quic_pair().await;
        let ctx = proxied_context(1, 64);
        let target_a: Target = "198.51.100.10:53".parse::<SocketAddr>().unwrap().into();
        let target_b: Target = "198.51.100.20:53".parse::<SocketAddr>().unwrap().into();
        let _outer_slot = ctx.udp_slots.clone().try_acquire_owned().unwrap();
        let _outer_gauge = ctx.stats.enter(Gauge::Udp);

        // 预置一个已关闭且任务结束的死映射，占满 max_udp_targets=1。
        let (dead_tx, dead_rx) = mpsc::channel::<crate::udp::QueuedUplink>(1);
        drop(dead_rx);
        let finished = tokio::spawn(async {});
        let finished_handle = finished.abort_handle();
        let _ = finished.await;

        let mut mappings = HashMap::new();
        mappings.insert(
            target_a.clone(),
            UdpMapping::Proxied {
                outgoing: dead_tx,
                reader: finished_handle,
            },
        );
        let mut route_cache = HashMap::new();
        let mut tasks = JoinSet::new();
        let activity = Arc::new(Mutex::new(Instant::now()));
        let packet_id = Arc::new(AtomicU16::new(0));

        // 转发到 target_b：必须先清理死映射 target_a，否则会误触 max_udp_targets。
        let packet_b1 = QueuedPacket::reserve(&ctx, target_b.clone(), b"abc".to_vec()).unwrap();
        forward_to(
            UdpForwardCtx {
                connection: &server_conn,
                ctx: &ctx,
                tag: "hy2",
                traffic: &None,
                session_id: 1,
                packet_id: &packet_id,
                activity: &activity,
            },
            &mut mappings,
            &mut route_cache,
            &mut tasks,
            packet_b1,
        )
        .await
        .expect("死映射清理后应允许为新目标建立代理映射");
        assert!(!mappings.contains_key(&target_a));
        assert!(mappings.contains_key(&target_b));
        assert_eq!(ctx.udp_slots.available_permits(), 0);
        assert_eq!(ctx.stats.snapshot().udp_associations, 1);

        // 让 target_b 的映射失效，再向同一 target_b 发包，应自动清理并重建。
        if let Some(UdpMapping::Proxied { reader, .. }) = mappings.remove(&target_b) {
            reader.abort();
        }
        let (dead_b_tx, dead_b_rx) = mpsc::channel::<crate::udp::QueuedUplink>(1);
        drop(dead_b_rx);
        let still_running = tokio::spawn(async {
            std::future::pending::<()>().await;
        });
        let still_running_handle = still_running.abort_handle();
        mappings.insert(
            target_b.clone(),
            UdpMapping::Proxied {
                outgoing: dead_b_tx,
                reader: still_running_handle.clone(),
            },
        );
        let packet_b2 = QueuedPacket::reserve(&ctx, target_b.clone(), b"defg".to_vec()).unwrap();
        forward_to(
            UdpForwardCtx {
                connection: &server_conn,
                ctx: &ctx,
                tag: "hy2",
                traffic: &None,
                session_id: 1,
                packet_id: &packet_id,
                activity: &activity,
            },
            &mut mappings,
            &mut route_cache,
            &mut tasks,
            packet_b2,
        )
        .await
        .expect("失效映射应自动重建而不是永久 BrokenPipe");
        assert!(
            matches!(
                mappings.get(&target_b),
                Some(UdpMapping::Proxied { outgoing, reader })
                    if !outgoing.is_closed() && !reader.is_finished()
            ),
            "重建后的映射必须处于存活状态"
        );
        // 旧 reader 任务在清理时被 abort。
        let _ = still_running.await;

        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        server_conn.close(VarInt::from_u32(0), b"");
        client_conn.close(VarInt::from_u32(0), b"");
        server_ep.close(VarInt::from_u32(0), b"");
        client_ep.close(VarInt::from_u32(0), b"");
    }

    #[tokio::test]
    async fn run_connection_drains_existing_stream_on_stop() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (server_ep, client_ep, server_conn, client_conn) = loopback_quic_pair().await;
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut socket, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = socket.read(&mut buf).await.unwrap();
            socket.write_all(&buf[..n]).await.unwrap();
        });

        let value = serde_json::json!({
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "hy2", "listen": "127.0.0.1:0"}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"},
            "limits": {
                "handshake_timeout_ms": 2_000,
                "shutdown_timeout_ms": 2_000
            }
        });
        let ctx = Arc::new(Context::new(&Config::from_json(&value.to_string()).unwrap()).unwrap());
        let shared = crate::forward::SharedContext::new();
        let options = Arc::new(
            Options::with_bandwidth(
                "hy2".to_owned(),
                &[User {
                    name: "u".to_owned(),
                    password: "p".to_owned(),
                }],
                None,
                None,
                true,
                Bandwidth::default(),
                false,
                Duration::from_secs(30),
            )
            .unwrap(),
        );
        let stop = CancellationToken::new();
        let force = CancellationToken::new();

        let server_conn_task = server_conn.clone();
        let conn_task = tokio::spawn(run_connection_owned(
            server_conn_task,
            options,
            ctx,
            shared,
            stop.clone(),
            force,
        ));

        let (mut send, mut recv) = client_conn.open_bi().await.unwrap();
        let req = wire::encode_tcp_request(&echo_addr.to_string(), &[]).unwrap();
        send.write_all(&req).await.unwrap();
        let mut resp_buf = Vec::new();
        let mut chunk = [0u8; 64];
        let (ok, msg) = loop {
            let n = recv.read(&mut chunk).await.unwrap().unwrap();
            resp_buf.extend_from_slice(&chunk[..n]);
            match wire::decode_tcp_response(&resp_buf) {
                Ok(parsed) => break parsed,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => continue,
                Err(error) => panic!("解码 TCP 响应失败: {error}"),
            }
        };
        assert!(ok, "TCP 代理请求应成功建立: {msg}");

        // 触发优雅停机：存量流应继续完成收发并自然排空，不能被立即 abort。
        stop.cancel();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !conn_task.is_finished(),
            "优雅停机期间存在活跃流时不应立即结束连接任务"
        );
        send.write_all(b"drain-ok").await.unwrap();
        send.finish().unwrap();
        let echoed = recv.read_to_end(64).await.unwrap();
        assert_eq!(echoed, b"drain-ok");

        let result = timeout(Duration::from_secs(1), conn_task)
            .await
            .expect("存量流结束后 run_connection 应立即完成排空")
            .unwrap();
        assert!(result.is_ok());

        let _ = echo_task.await;
        server_conn.close(VarInt::from_u32(0), b"");
        client_conn.close(VarInt::from_u32(0), b"");
        server_ep.close(VarInt::from_u32(0), b"");
        client_ep.close(VarInt::from_u32(0), b"");
    }

    async fn run_connection_owned(
        connection: Connection,
        options: Arc<Options>,
        ctx: Arc<Context>,
        shared: Arc<crate::forward::SharedContext>,
        stop: CancellationToken,
        force: CancellationToken,
    ) -> io::Result<()> {
        run_connection(&connection, options, ctx, shared, stop, force, None).await
    }
}
