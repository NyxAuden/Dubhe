//! Snell v4/v5 服务端（sing-box / Surge 兼容）。
//!
//! 本模块只实现协议行为，不依赖任何 GPL 源码；wire 规格见 `docs/snell.md`。
//! 服务端不处理 TLS/obfs，传输层由运行时负责。

pub(crate) mod client;
pub(crate) mod obfs;

use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};

use aes_gcm::{
    Aes128Gcm,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use subtle::{Choice, ConstantTimeEq};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    net::{TcpStream, UdpSocket},
    sync::{Notify, mpsc},
    task::{AbortHandle, JoinSet},
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{
    forward,
    session::{Host, Target},
    telemetry::{Gauge, Stats},
};

// ---------------------------------------------------------------------------
// 常量：全部来自 sing-snell 的公开 wire 行为。
// ---------------------------------------------------------------------------

/// 记录头版本。v4 与 v5 都使用 0x04。
const HEADER_VERSION: u8 = 0x04;
/// 明文头长度：version + 2 个保留字节 + padding 长度 + payload 长度。
const HEADER_PLAIN_LEN: usize = 7;
/// AEAD 认证标签长度。
const TAG_LEN: usize = 16;
/// 加密头长度（7 + 16）。
const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + TAG_LEN;
/// 每个方向首个记录前的 salt 长度。
const SALT_LEN: usize = 16;
/// AES-GCM nonce 长度。
const NONCE_LEN: usize = 12;
/// 单个记录允许的最大 payload；超过即 fail-closed。
const MAX_PAYLOAD: usize = 0x3fff;
/// 允许的最大 padding；Surge 只会发送 0 或 0x100..=0x1ff。
const MAX_PADDING: usize = 0x3fff;
/// 单个记录在线上的最大长度：头 + padding + 载荷 + tag。
const MAX_RECORD_WIRE: usize = HEADER_CIPHER_LEN + MAX_PADDING + u16::MAX as usize + TAG_LEN;

/// 请求前缀版本。
const REQUEST_VERSION: u8 = 0x01;
/// 请求命令字。
const COMMAND_PING: u8 = 0x00;
const COMMAND_CONNECT: u8 = 0x01;
const COMMAND_CONNECT_V2: u8 = 0x05;
const COMMAND_UDP: u8 = 0x06;
/// 服务端应答类型。
const REPLY_TUNNEL: u8 = 0x00;
const REPLY_PONG: u8 = 0x01;
const REPLY_ERROR: u8 = 0x02;
/// 连接目标失败时返回的通用错误码（不向上游泄露内部原因）。
const ERROR_CONNECT: u8 = 0x01;
/// UDP 记录内的转发命令。
const UDP_COMMAND_FORWARD: u8 = 0x01;
/// UDP 地址族。
const ADDRESS_TYPE_IPV4: u8 = 0x04;
const ADDRESS_TYPE_IPV6: u8 = 0x06;

/// Argon2id 参数（与 Go `argon2.IDKey(psk, salt, 3, 8, 1, 32)[:16]` 一致）。
const KDF_MEMORY_KIB: u32 = 8;
const KDF_ITERATIONS: u32 = 3;
const KDF_PARALLELISM: u32 = 1;
const KDF_OUTPUT_LEN: usize = 32;
const AES_KEY_LEN: usize = 16;

/// 首个记录的 padding 范围：0x100..=0x1ff。
const INITIAL_PADDING_MIN: usize = 0x100;

/// 资源上限。
const MAX_PSK_LEN: usize = 4096;
const MAX_USERS: usize = 1024;
const MAX_REPLAY_CAPACITY: usize = 1_000_000;
/// 单条隧道最多承载的逻辑请求数。
const MAX_LOGICAL_STREAMS: usize = 1024;
/// 复用隧道中等待下一个请求的空闲上限。
const REUSE_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
/// 下游已结束后，继续排空客户端记录的上限与超时。
const REUSE_DRAIN_LIMIT: usize = 0x80001;
const REUSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
/// 双向中继的读缓冲；有界且不随连接增长。
const RELAY_BUFFER: usize = 32 * 1024;

// ---------------------------------------------------------------------------
// 配置与身份
// ---------------------------------------------------------------------------

/// Snell v6 记录模式；v4/v5 固定使用 `Shaped`（现有记录层）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// v4/v5 记录层（含首记录 padding）。
    Shaped,
    /// v6 默认 shaped 记录层（BLAKE2b profile、padding/mixing/chunk 与 salt block）。
    Default,
    /// v6：salt + AEAD 记录，禁止 padding。
    Unshaped,
    /// v6：无加密明文记录，仅用于显式测试/兼容。
    UnsafeRaw,
}

/// 配置中的 Snell 用户。`user_key` 对应 sing-box 的 `userkey` 字段。
#[derive(Clone, Debug)]
pub(crate) struct SnellUser {
    pub name: String,
    pub user_key: Vec<u8>,
}

pub(crate) struct PreparedUser {
    name: Option<String>,
    key: Vec<u8>,
}

/// 校验并构造 Snell 预计算用户表（供绑定与热重载共用）。
pub(crate) fn prepare_users(users: Vec<SnellUser>) -> io::Result<Vec<PreparedUser>> {
    if users.len() > MAX_USERS {
        return Err(invalid_config("Snell 用户数量超过上限"));
    }
    let mut seen = HashSet::with_capacity(users.len());
    let mut prepared = Vec::with_capacity(users.len());
    for user in users {
        if user.user_key.is_empty() {
            return Err(invalid_config("Snell userkey 不得为空"));
        }
        if user.user_key.len() > 255 {
            return Err(invalid_config("Snell userkey 超过 255 字节"));
        }
        if !seen.insert(user.user_key.clone()) {
            return Err(invalid_config("Snell userkey 重复"));
        }
        prepared.push(PreparedUser {
            name: (!user.name.is_empty()).then_some(user.name),
            key: user.user_key,
        });
    }
    Ok(prepared)
}

/// 绑定阶段构造一次，所有连接共享。
pub(crate) struct Prepared {
    psk: Vec<u8>,
    users: Vec<PreparedUser>,
    version: u8,
    mode: Mode,
    obfs: obfs::Mode,
    replay: SaltReplay,
}

impl Prepared {
    /// 校验配置并构造共享状态。
    ///
    /// `replay_capacity` 建议取 `Limits::max_replay_entries`；0 表示关闭 v5
    /// 首记录 salt 重放缓存。
    pub(crate) fn new(
        psk: Vec<u8>,
        users: Vec<SnellUser>,
        version: u8,
        mode: Mode,
        replay_capacity: usize,
    ) -> io::Result<Self> {
        if !matches!(version, 4..=6) {
            return Err(invalid_config("Snell 版本仅支持 4、5 或 6"));
        }
        if version == 6 {
            if !(12..=255).contains(&psk.len()) {
                return Err(invalid_config("Snell v6 psk 长度必须在 12-255 字节之间"));
            }
            if matches!(mode, Mode::Shaped) {
                return Err(invalid_config("Snell v4/v5 shaped 记录层不能用于 v6"));
            }
        } else {
            if psk.is_empty() {
                return Err(invalid_config("Snell psk 不得为空"));
            }
            if psk.len() > MAX_PSK_LEN {
                return Err(invalid_config("Snell psk 过长"));
            }
            if mode != Mode::Shaped {
                return Err(invalid_config("Snell v4/v5 仅支持 shaped 记录层"));
            }
        }
        if replay_capacity > MAX_REPLAY_CAPACITY {
            return Err(invalid_config("Snell 重放缓存容量超过上限"));
        }
        let prepared = prepare_users(users)?;
        Ok(Self {
            psk,
            users: prepared,
            version,
            mode,
            obfs: obfs::Mode::None,
            replay: SaltReplay::new(replay_capacity),
        })
    }

    pub(crate) fn with_obfs(mut self, name: Option<&str>) -> io::Result<Self> {
        self.obfs = obfs::validate(self.version, name, None, None)?;
        Ok(self)
    }

    /// 常量时间校验 client id。未配置用户时接受任意（含空）id 并返回 None。
    fn authenticate_with<'a>(
        users: &'a [PreparedUser],
        client_id: &[u8],
    ) -> io::Result<Option<&'a PreparedUser>> {
        if users.is_empty() {
            return Ok(None);
        }
        let mut found = Choice::from(0u8);
        let mut index = 0usize;
        for (position, user) in users.iter().enumerate() {
            let hit = user.key.as_slice().ct_eq(client_id);
            if bool::from(hit) && !bool::from(found) {
                index = position;
            }
            found |= hit;
        }
        if bool::from(found) {
            Ok(Some(&users[index]))
        } else {
            Err(auth_error())
        }
    }
}

// ---------------------------------------------------------------------------
// 入口
// ---------------------------------------------------------------------------

/// 运行时入口，签名与 `shadowsocks::serve_tcp` 保持一致。
///
/// 调用方负责 `stream.set_nodelay(true)`、连接计数与错误日志；
/// `handshake` 只覆盖 salt/首个记录/请求解析与首次认证阶段。
pub(crate) async fn serve(
    stream: TcpStream,
    prepared: Arc<Prepared>,
    ctx: Arc<forward::Context>,
    tag: &str,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()> {
    serve_stream(stream, prepared, ctx, tag, handshake).await
}

pub(crate) fn serve_stream<'a, S>(
    stream: S,
    prepared: Arc<Prepared>,
    ctx: Arc<forward::Context>,
    tag: &'a str,
    handshake: crate::admission::HandshakePermits,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'a,
{
    let obfs = prepared.obfs;
    // 在承载选择边界类型擦除，避免把两套记录状态机内联进所有入口。
    if obfs == obfs::Mode::None {
        Box::pin(serve_stream_impl(stream, prepared, ctx, tag, handshake))
    } else {
        Box::pin(serve_stream_impl(
            obfs::Stream::server(stream, obfs),
            prepared,
            ctx,
            tag,
            handshake,
        ))
    }
}

async fn serve_stream_impl<S>(
    stream: S,
    prepared: Arc<Prepared>,
    ctx: Arc<forward::Context>,
    tag: &str,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (read_half, write_half) = tokio::io::split(stream);
    let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);

    let (mut reader, first_record) = timeout(deadline, async {
        let mut reader = match prepared.mode {
            Mode::Shaped | Mode::Unshaped => Reader::Aead(
                RecordReader::new(read_half, &prepared.psk, prepared.mode == Mode::Shaped).await?,
            ),
            Mode::Default => Reader::ShapedV6(ShapedV6Reader::new(read_half, &prepared.psk)),
            Mode::UnsafeRaw => Reader::Raw(RawReader::new(read_half)),
        };
        let record = reader.read_record().await?;
        Ok::<_, io::Error>((reader, record))
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Snell 握手超时"))??;

    let first_record = first_record.ok_or_else(|| invalid("Snell 首个记录为零块"))?;

    // v5 对首个记录 salt 做跨连接重放检查；v6 unshaped 不做该检查。
    if prepared.version == 5
        && prepared.mode == Mode::Shaped
        && prepared
            .replay
            .check_and_add(reader.salt().expect("shaped 读取器带 salt"))
    {
        return Err(auth_error());
    }

    let (request, early) = parse_request(&first_record, prepared.version)?;
    serve_tunnel(
        &prepared,
        &ctx,
        tag,
        &mut reader,
        write_half,
        prepared.mode,
        request,
        early,
        handshake,
    )
    .await
}

/// 在同一条加密隧道上处理一个或多个逻辑请求。
// 参数分别来自配置、连接与首个请求，生命周期不同，合并会引入不必要的绑定。
#[allow(clippy::too_many_arguments)]
async fn serve_tunnel<S>(
    prepared: &Prepared,
    ctx: &Arc<forward::Context>,
    tag: &str,
    reader: &mut Reader<ReadHalf<S>>,
    write_half: WriteHalf<S>,
    mode: Mode,
    first: Request,
    first_early: Vec<u8>,
    handshake: crate::admission::HandshakePermits,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut io = TunnelIo::new(write_half, mode);
    let mut handshake = Some(handshake);
    let mut request = first;
    let mut early = first_early;
    let mut streams = 0usize;

    loop {
        streams += 1;
        if streams > MAX_LOGICAL_STREAMS {
            return Err(invalid("Snell 逻辑请求数超过上限"));
        }

        match request.command {
            COMMAND_PING => {
                drop(handshake.take());
                let writer = io.writer(&prepared.psk).await?;
                writer.write_record(&[REPLY_PONG]).await?;
                return Ok(());
            }
            COMMAND_CONNECT | COMMAND_CONNECT_V2 => {
                let name = {
                    let auth = ctx.auth.snapshot();
                    let users = auth
                        .snell(tag)
                        .map(|users| users.as_slice())
                        .unwrap_or(&prepared.users);
                    Prepared::authenticate_with(users, &request.client_id)?
                        .and_then(|user| user.name.clone())
                };
                let traffic = name
                    .as_deref()
                    .map(|name| ctx.stats.user_counter(tag, name));
                drop(handshake.take());

                // 准入在拨号之前：到期/超配额账户不应触发 DNS 或上游连接。
                if !ctx.stats.admit_user(tag, name.as_deref()) {
                    // 与上游一致：先回失败应答再关闭，不让客户端干等。
                    let writer = io.writer(&prepared.psk).await?;
                    let _ = writer.write_record(&[REPLY_TUNNEL, 1]).await;
                    return Ok(());
                }

                let target = request
                    .target
                    .ok_or_else(|| invalid("Snell CONNECT 缺少目标地址"))?;
                let reuse = request.command == COMMAND_CONNECT_V2;
                let user_token = name
                    .as_deref()
                    .map(|user| ctx.user_sessions.token(tag, user));
                ctx.run_for_user(tag, name.as_deref(), async {
                    let target_stream = ctx.connect(tag, &target).await;
                    let writer = io.writer(&prepared.psk).await?;
                    let target_stream = match target_stream {
                        Ok(stream) => stream,
                        Err(error) => {
                            // 认证已成功，可以返回通用错误；不回显内部原因。
                            let _ = send_error(writer, ERROR_CONNECT, "connect failed").await;
                            return Err(error);
                        }
                    };
                    writer.write_record(&[REPLY_TUNNEL]).await?;
                    relay_tcp(
                        reader,
                        writer,
                        target_stream,
                        ctx.stats.clone(),
                        reuse,
                        early,
                        traffic,
                    )
                    .await
                })
                .await?;

                if !reuse
                    || ctx.shutdown.is_cancelled()
                    || user_token
                        .as_ref()
                        .is_some_and(CancellationToken::is_cancelled)
                {
                    return Ok(());
                }

                let next_request = tokio::select! {
                    biased;
                    _ = ctx.shutdown.cancelled() => return Ok(()),
                    _ = async {
                        match &user_token {
                            Some(token) => token.cancelled().await,
                            None => std::future::pending().await,
                        }
                    } => return Ok(()),
                    result = read_next_request(reader, prepared.version) => result,
                };
                match next_request {
                    Ok((next, next_early)) => {
                        request = next;
                        early = next_early;
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::UnexpectedEof | io::ErrorKind::TimedOut
                        ) =>
                    {
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
            }
            COMMAND_UDP => {
                let name = {
                    let auth = ctx.auth.snapshot();
                    let users = auth
                        .snell(tag)
                        .map(|users| users.as_slice())
                        .unwrap_or(&prepared.users);
                    Prepared::authenticate_with(users, &request.client_id)?
                        .and_then(|user| user.name.clone())
                };
                let traffic = name
                    .as_deref()
                    .map(|name| ctx.stats.user_counter(tag, name));
                drop(handshake.take());
                if !early.is_empty() {
                    return Err(invalid("Snell UDP 请求携带多余数据"));
                }
                if !ctx.stats.admit_user(tag, name.as_deref()) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "账户配额已用尽或已到期",
                    ));
                }

                ctx.run_for_user(tag, name.as_deref(), async {
                    let writer = io.writer(&prepared.psk).await?;
                    writer.write_record(&[REPLY_TUNNEL]).await?;
                    serve_udp(reader, writer, ctx, tag, traffic).await
                })
                .await?;
                // 与上游一致：UDP 关联结束即结束整条隧道。
                return Ok(());
            }
            _ => return Err(invalid("不支持的 Snell 命令")),
        }
    }
}

async fn read_next_request<R: AsyncRead + Unpin>(
    reader: &mut Reader<R>,
    version: u8,
) -> io::Result<(Request, Vec<u8>)> {
    let record = timeout(REUSE_IDLE_TIMEOUT, reader.read_record())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Snell 复用空闲超时"))?;
    match record {
        Ok(Some(payload)) => parse_request(&payload, version),
        Ok(None) => Err(invalid("Snell 请求位置出现零块")),
        Err(error) => Err(error),
    }
}

// ---------------------------------------------------------------------------
// 请求与应答
// ---------------------------------------------------------------------------

struct Request {
    command: u8,
    client_id: Vec<u8>,
    target: Option<Target>,
}

/// 解析请求并返回记录中剩余的 early data。
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_parse_request(bytes: &[u8], version: u8) {
    let _ = parse_request(bytes, version);
}

fn parse_request(bytes: &[u8], version: u8) -> io::Result<(Request, Vec<u8>)> {
    let mut cursor = Cursor::new(bytes);

    if cursor.u8()? != REQUEST_VERSION {
        return Err(invalid("Snell 请求版本无效"));
    }
    let command = cursor.u8()?;
    let client_id_len = usize::from(cursor.u8()?);

    // v5 的 PING 在读取 3 字节前缀后立即返回，不消费 client id。
    let client_id = if command == COMMAND_PING && version >= 5 {
        Vec::new()
    } else {
        cursor.bytes(client_id_len)?.to_vec()
    };

    let target = match command {
        COMMAND_CONNECT | COMMAND_CONNECT_V2 => Some(read_connect_address(&mut cursor)?),
        COMMAND_PING | COMMAND_UDP => None,
        _ => return Err(invalid("不支持的 Snell 命令")),
    };

    Ok((
        Request {
            command,
            client_id,
            target,
        },
        cursor.remaining().to_vec(),
    ))
}

/// CONNECT 目标：1 字节长度 + 主机字符串 + 2 字节大端端口。
fn read_connect_address(cursor: &mut Cursor<'_>) -> io::Result<Target> {
    let host_len = usize::from(cursor.u8()?);
    if host_len == 0 {
        return Err(invalid("Snell 目标主机为空"));
    }
    let host = parse_host(cursor.bytes(host_len)?)?;
    let port = cursor.u16_be()?;
    Ok(Target { host, port })
}

fn parse_host(bytes: &[u8]) -> io::Result<Host> {
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(invalid("Snell 主机长度无效"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("Snell 主机不是 UTF-8"))?;
    if !text.as_bytes().iter().all(u8::is_ascii_graphic) {
        return Err(invalid("Snell 主机含非可见字符"));
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        Ok(Host::Ip(ip))
    } else {
        Ok(Host::Domain(text.to_owned()))
    }
}

fn encode_error(code: u8, message: &str) -> io::Result<Vec<u8>> {
    let message = message.as_bytes();
    if message.len() > 255 {
        return Err(invalid("Snell 错误消息过长"));
    }
    let mut reply = Vec::with_capacity(3 + message.len());
    reply.push(REPLY_ERROR);
    reply.push(code);
    reply.push(message.len() as u8);
    reply.extend_from_slice(message);
    Ok(reply)
}

async fn send_error<W: AsyncWrite + Unpin>(
    writer: &mut Writer<W>,
    code: u8,
    message: &str,
) -> io::Result<()> {
    let reply = encode_error(code, message)?;
    writer.write_record(&reply).await
}

// ---------------------------------------------------------------------------
// TCP 中继
// ---------------------------------------------------------------------------

/// 在一个逻辑流内双向中继，保持记录边界。
///
/// * 上游（客户端 -> 目标）读到零块时关闭目标写端。
/// * 下游（目标 -> 客户端）读到 EOF 时，复用模式写零块，否则直接返回。
/// * 下游先结束时，复用模式继续排空客户端记录（有字节上限与超时）。
async fn relay_tcp<R, W, T>(
    reader: &mut Reader<R>,
    writer: &mut Writer<W>,
    target: T,
    stats: Arc<Stats>,
    reuse: bool,
    early: Vec<u8>,
    traffic: Option<Arc<crate::telemetry::UserCounters>>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let _flow = stats.enter(Gauge::Tcp);
    let (mut target_r, mut target_w) = tokio::io::split(target);
    let downstream_done = Notify::new();
    let abort = Notify::new();

    let up_stats = stats.clone();
    let down_stats = stats.clone();
    let up_traffic = traffic.clone();
    let down_traffic = traffic;
    let done_up = &downstream_done;
    let abort_up = &abort;
    let upstream = async move {
        let result: io::Result<()> = async {
            if !early.is_empty() {
                target_w.write_all(&early).await?;
                up_stats
                    .uplink
                    .fetch_add(early.len() as u64, Ordering::Relaxed);
                if let Some(traffic) = &up_traffic {
                    traffic.add(true, early.len());
                }
            }

            let mut downstream_finished = false;
            let mut discarded = 0usize;
            loop {
                let record = if downstream_finished {
                    if !reuse {
                        return Ok(());
                    }
                    tokio::select! {
                        biased;
                        _ = abort_up.notified() => return Ok(()),
                        result = timeout(REUSE_DRAIN_TIMEOUT, reader.read_record()) => {
                            match result {
                                Ok(result) => result,
                                Err(_) => {
                                    return Err(io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        "Snell 复用排空超时",
                                    ));
                                }
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = abort_up.notified() => return Ok(()),
                        _ = done_up.notified() => {
                            downstream_finished = true;
                            continue;
                        }
                        result = reader.read_record() => result,
                    }
                };

                match record {
                    Ok(Some(payload)) => {
                        if downstream_finished {
                            discarded = discarded.saturating_add(payload.len());
                            if discarded > REUSE_DRAIN_LIMIT {
                                return Err(invalid("Snell 复用排空超过上限"));
                            }
                        } else {
                            target_w.write_all(&payload).await?;
                            up_stats
                                .uplink
                                .fetch_add(payload.len() as u64, Ordering::Relaxed);
                            if let Some(traffic) = &up_traffic {
                                traffic.add(true, payload.len());
                            }
                        }
                    }
                    Ok(None) => {
                        if !downstream_finished {
                            let _ = target_w.shutdown().await;
                        }
                        return Ok(());
                    }
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                        if !downstream_finished {
                            let _ = target_w.shutdown().await;
                        }
                        return Ok(());
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        .await;
        if result.is_err() {
            abort_up.notify_one();
        }
        result
    };

    let done_down = &downstream_done;
    let abort_down = &abort;
    let downstream = async move {
        let result: io::Result<()> = async {
            let mut buffer = vec![0u8; RELAY_BUFFER];
            loop {
                let count = tokio::select! {
                    biased;
                    _ = abort_down.notified() => return Ok(()),
                    result = target_r.read(&mut buffer) => result?,
                };
                if count == 0 {
                    if reuse {
                        writer.write_zero().await?;
                    }
                    return Ok(());
                }
                writer.write_data(&buffer[..count]).await?;
                down_stats
                    .downlink
                    .fetch_add(count as u64, Ordering::Relaxed);
                if let Some(traffic) = &down_traffic {
                    traffic.add(false, count);
                }
            }
        }
        .await;
        done_down.notify_one();
        if result.is_err() {
            abort_down.notify_one();
        }
        result
    };

    let (upstream_result, downstream_result) = tokio::join!(upstream, downstream);
    upstream_result?;
    downstream_result?;
    Ok(())
}

mod record;
mod udp;

use record::{RawReader, Reader, RecordReader, ShapedV6Reader, TunnelIo, Writer};
#[cfg(test)]
use record::{RawWriter, RecordWriter};
#[cfg(feature = "fuzzing")]
pub(crate) use udp::fuzz_decode_udp_request;
use udp::{encode_udp_response_address, serve_udp};

// ---------------------------------------------------------------------------
// v5 首记录 salt 重放缓存
// ---------------------------------------------------------------------------

/// 两代精确集合，容量严格有界；比 Bloom 更简单且无假阳性。
struct SaltReplay {
    capacity: usize,
    state: Mutex<ReplayState>,
}

struct ReplayState {
    current: usize,
    counts: [usize; 2],
    sets: [HashSet<[u8; SALT_LEN]>; 2],
}

impl SaltReplay {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            state: Mutex::new(ReplayState {
                current: 0,
                counts: [0; 2],
                sets: [HashSet::new(), HashSet::new()],
            }),
        }
    }

    /// 返回 true 表示 salt 已出现过；锁中毒时按重复处理（fail-closed）。
    fn check_and_add(&self, salt: [u8; SALT_LEN]) -> bool {
        if self.capacity == 0 {
            return false;
        }
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => return true,
        };
        if state.sets[0].contains(&salt) || state.sets[1].contains(&salt) {
            return true;
        }
        let current = state.current;
        state.sets[current].insert(salt);
        state.counts[current] += 1;
        if state.counts[current] >= self.capacity {
            state.counts[current] = 0;
            state.current ^= 1;
            let next = state.current;
            state.sets[next].clear();
            state.counts[next] = 0;
        }
        false
    }
}

// ---------------------------------------------------------------------------
// 工具
// ---------------------------------------------------------------------------

/// 有界游标；所有读取都检查剩余长度。
struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn u8(&mut self) -> io::Result<u8> {
        let byte = *self.bytes.get(self.offset).ok_or_else(truncated_error)?;
        self.offset += 1;
        Ok(byte)
    }

    fn u16_be(&mut self) -> io::Result<u16> {
        let bytes: [u8; 2] = self.bytes(2)?.try_into().map_err(|_| truncated_error())?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn bytes(&mut self, length: usize) -> io::Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(truncated_error)?;
        let slice = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(truncated_error)?;
        self.offset = end;
        Ok(slice)
    }

    fn remaining(&self) -> &'a [u8] {
        self.bytes.get(self.offset..).unwrap_or(&[])
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn invalid_config(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn truncated_error() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "Snell 记录被截断")
}

/// 认证/解密失败统一使用 PermissionDenied，且不携带内部细节。
fn auth_error() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "Snell 认证失败")
}

fn internal_error() -> io::Error {
    io::Error::other("Snell 内部错误")
}
