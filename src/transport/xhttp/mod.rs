//! XHTTP 入站：HTTP/1.1 与 HTTP/2 上的 POST 上行、GET 下行与三种模式。
//! 认证、路由与 UDP 业务仍复用各协议层；本模块只负责 HTTP 语义、会话与字节桥接。

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll, Wake, Waker};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Buf, Bytes};
use futures_util::task::AtomicWaker;
use h2::server::SendResponse;
use h3::server::RequestStream;
use h3_quinn::{BidiStream, SendStream as H3SendStream};
use http::{HeaderMap, Method, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::{CancellationToken, PollSender};

use crate::admission::{AuthSlot, WeakAuthSlot};
use crate::config::{Inbound, Limits, Xhttp};
use crate::forward::{Context, Lease};
#[cfg(feature = "vmess")]
use crate::protocol::vmess;
use crate::telemetry::{Gauge, Guard as GaugeGuard};

const MAX_HEAD: usize = 8_192;
const STREAM_CHUNK: usize = 16 * 1024;
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

mod codec;
mod http3;
mod session;
#[cfg(test)]
mod tests;

#[allow(unused_imports)]
use codec::*;
pub(crate) use codec::{H2Reader, H2Writer, PrefixReader, Tunnel};
#[cfg(feature = "fuzzing")]
pub(crate) use codec::{fuzz_decode_uplink, fuzz_parse_head};
#[allow(unused_imports)]
use http3::*;
#[allow(unused_imports)]
pub(crate) use http3::{H3Reader, serve_quic};
pub(crate) use session::Pool;
#[allow(unused_imports)]
use session::*;

pub(super) struct ServeConnArgs {
    pub(super) config: Arc<Inbound>,
    #[cfg(feature = "vmess")]
    pub(super) vmess: Option<Arc<vmess::Prepared>>,
    #[cfg(not(feature = "vmess"))]
    pub(super) vmess: Option<Arc<()>>,
    pub(super) ctx: Arc<Context>,
    pub(super) pool: Arc<Pool>,
    pub(super) absolute: Instant,
    pub(super) stop: CancellationToken,
    pub(super) force: CancellationToken,
    pub(super) auth: AuthSlot,
}

impl ServeConnArgs {
    pub(super) fn request_ctx<'a>(
        &'a self,
        ctx: &'a Arc<Context>,
        absolute: Instant,
    ) -> XhttpServeCtx<'a> {
        XhttpServeCtx {
            config: &self.config,
            vmess: &self.vmess,
            ctx,
            pool: &self.pool,
            absolute,
            auth: &self.auth,
        }
    }
}

pub(super) struct XhttpServeCtx<'a> {
    pub(super) config: &'a Inbound,
    #[cfg(feature = "vmess")]
    pub(super) vmess: &'a Option<Arc<vmess::Prepared>>,
    #[cfg(not(feature = "vmess"))]
    pub(super) vmess: &'a Option<Arc<()>>,
    pub(super) ctx: &'a Arc<Context>,
    pub(super) pool: &'a Arc<Pool>,
    pub(super) absolute: Instant,
    pub(super) auth: &'a AuthSlot,
}

pub(super) fn open_downlink_lane(
    pool: &Arc<Pool>,
    session_id: String,
) -> io::Result<Option<(Arc<Session>, mpsc::Receiver<QueuedChunk>)>> {
    let lane = pool.open(session_id)?;
    Ok(lane.take_reader().map(|rx| (lane, rx)))
}

pub(super) fn open_stream_up_lane(
    pool: &Arc<Pool>,
    session_id: String,
    auth: &AuthSlot,
) -> io::Result<Option<Arc<Session>>> {
    let lane = pool.open(session_id)?;
    Ok(lane.attach_upload(auth).then_some(lane))
}

/// stream-up 服务端保活写入端（H1/H2/H3 静态分发）。
pub(super) trait KeepaliveSink: Send {
    fn send_keepalive(
        &mut self,
        delay: Duration,
        xhttp: &Xhttp,
    ) -> impl Future<Output = io::Result<()>> + Send;
}

impl<S: AsyncWrite + Unpin + Send> KeepaliveSink for tokio::io::WriteHalf<S> {
    async fn send_keepalive(&mut self, delay: Duration, xhttp: &Xhttp) -> io::Result<()> {
        tokio::time::sleep(delay).await;
        let pad = random_padding_bytes(xhttp)?;
        let mut frame = format!("{:x}\r\n", pad.len()).into_bytes();
        frame.extend_from_slice(&pad);
        frame.extend_from_slice(b"\r\n");
        self.write_all(&frame).await?;
        self.flush().await
    }
}

impl KeepaliveSink for h2::SendStream<Bytes> {
    async fn send_keepalive(&mut self, delay: Duration, xhttp: &Xhttp) -> io::Result<()> {
        let sleep = tokio::time::sleep(delay);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            _ = std::future::poll_fn(|cx| self.poll_reset(cx)) => return Err(closed()),
            () = &mut sleep => {}
        }
        let pad = random_padding_bytes(xhttp)?;
        send_h2_all(self, &pad).await
    }
}

/// stream-up 服务端保活循环：每次随机休眠后通过承载实现发送 `'X'` 填充块。
pub(super) async fn run_stream_up_keepalive<T: KeepaliveSink>(
    secs_range: dubhe_config::XhttpRange,
    xhttp: &Xhttp,
    sink: &mut T,
) -> io::Result<()> {
    loop {
        sink.send_keepalive(random_stream_up_interval(secs_range)?, xhttp)
            .await?;
    }
}

/// 下发入口：TLS 只接受 h2/http1.1；明文接受 h2c prior-knowledge 或 h1。
pub(crate) async fn serve(
    mut stream: TcpStream,
    config: Arc<Inbound>,
    security: Option<crate::tls::InboundSecurity>,
    vmess: Option<Arc<vmess::Prepared>>,
    pool: Arc<Pool>,
    conn: crate::plugin::TcpConnectionContext,
) -> io::Result<()> {
    let crate::plugin::TcpConnectionContext {
        ctx,
        handshake,
        stop,
        force,
        ..
    } = conn;
    let timeout_ms = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let absolute = Instant::now() + timeout_ms;
    match security {
        Some(security) => {
            let (stream, alpn) = match security.accept(stream, &ctx, absolute).await? {
                crate::tls::AcceptedInbound::Fallback => return Ok(()),
                crate::tls::AcceptedInbound::Stream { io, alpn } => (io, alpn),
            };
            let args = ServeConnArgs {
                config,
                vmess,
                ctx,
                pool,
                absolute,
                stop,
                force,
                auth: AuthSlot::new(handshake),
            };
            match alpn.as_deref() {
                Some(b"h2") => serve_h2(stream, args).await,
                Some(b"http/1.1") | None => {
                    serve_h1(
                        Conn {
                            io: stream,
                            buffer: Vec::new(),
                        },
                        args,
                    )
                    .await
                }
                Some(_) => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XHTTP ALPN不受支持",
                )),
            }
        }
        None => {
            // 明文承载先判前24字节；分片到达时继续等到能区分h2c与h1。
            let mut prefix = [0u8; H2_PREFACE.len()];
            let mut read = 0;
            loop {
                let available = timeout_at(absolute, stream.read(&mut prefix[read..]))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XHTTP首字节超时"))??;
                if available == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "XHTTP连接提前关闭",
                    ));
                }
                read += available;
                if !H2_PREFACE.starts_with(&prefix[..read]) || read == H2_PREFACE.len() {
                    break;
                }
            }
            let args = ServeConnArgs {
                config,
                vmess,
                ctx,
                pool,
                absolute,
                stop,
                force,
                auth: AuthSlot::new(handshake),
            };
            if read == H2_PREFACE.len() && prefix == H2_PREFACE {
                serve_h2(PrefixReader::new(prefix.to_vec(), stream), args).await
            } else {
                serve_h1(
                    Conn {
                        io: stream,
                        buffer: prefix[..read].to_vec(),
                    },
                    args,
                )
                .await
            }
        }
    }
}

struct Head {
    pub(super) method: Method,
    pub(super) target: String,
    pub(super) headers: HeaderMap,
    pub(super) body: BodyKind,
}

enum BodyKind {
    None,
    Length(usize),
    Chunked,
}

struct Conn<S> {
    pub(super) io: S,
    pub(super) buffer: Vec<u8>,
}

impl<S: AsyncRead + Unpin> Conn<S> {
    async fn read_head(&mut self, deadline: Instant, limit: usize) -> io::Result<Option<Head>> {
        loop {
            if let Some(end) = find_head_end(&self.buffer) {
                if end > limit {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "XHTTP请求头过长",
                    ));
                }
                let head = parse_head(&self.buffer[..end])?;
                self.buffer.drain(..end);
                return Ok(Some(head));
            }
            if self.buffer.len() >= limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XHTTP请求头过长",
                ));
            }
            let mut chunk = [0u8; 1024];
            let read = timeout_at(deadline, self.io.read(&mut chunk))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XHTTP请求头超时"))??;
            if read == 0 {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "XHTTP请求头截断",
                ));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    async fn read_body(&mut self, body: &BodyKind, packet: &mut PacketBody<'_>) -> io::Result<()> {
        match body {
            BodyKind::None => Ok(()),
            BodyKind::Length(length) => self.read_packet_bytes(packet, *length).await,
            BodyKind::Chunked => self.read_chunked(packet).await,
        }
    }

    async fn read_packet_bytes(
        &mut self,
        packet: &mut PacketBody<'_>,
        size: usize,
    ) -> io::Result<()> {
        packet.prepare(size)?;
        if packet.keep_body {
            let start = packet.chunk.0.len();
            packet.chunk.0.resize(start + size, 0);
            return self.read_exact_into(&mut packet.chunk.0[start..]).await;
        }
        let mut discard = [0; 1024];
        let mut left = size;
        while left != 0 {
            let n = left.min(discard.len());
            self.read_exact_into(&mut discard[..n]).await?;
            left -= n;
        }
        Ok(())
    }

    async fn stream_bytes(&mut self, mut remaining: usize, session: &Session) -> io::Result<()> {
        while remaining > 0 {
            let take = remaining.min(STREAM_CHUNK);
            let permit = reserve(&session.budget, take)?;
            let mut piece = vec![0u8; take];
            self.read_exact_into(&mut piece).await?;
            session.push_queued((piece, permit)).await?;
            remaining -= take;
        }
        Ok(())
    }

    async fn read_chunk_size(&mut self) -> io::Result<usize> {
        let line = self.read_line().await?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        usize::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "非法chunk长度"))
    }

    async fn expect_crlf(&mut self) -> io::Result<()> {
        let mut crlf = [0u8; 2];
        self.read_exact_into(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk结尾非法"));
        }
        Ok(())
    }

    async fn stream_body(&mut self, body: &BodyKind, session: &Session) -> io::Result<()> {
        match body {
            BodyKind::None => Ok(()),
            BodyKind::Length(length) => self.stream_bytes(*length, session).await,
            BodyKind::Chunked => loop {
                let size = self.read_chunk_size().await?;
                if size == 0 {
                    while !self.read_line().await?.is_empty() {}
                    return Ok(());
                }
                // 即使对端声明大chunk，也只按固定上限分块，不按声明长度分配。
                self.stream_bytes(size, session).await?;
                self.expect_crlf().await?;
            },
        }
    }

    async fn read_chunked(&mut self, packet: &mut PacketBody<'_>) -> io::Result<()> {
        loop {
            let size = self.read_chunk_size().await?;
            if size == 0 {
                while !self.read_line().await?.is_empty() {}
                return Ok(());
            }
            self.read_packet_bytes(packet, size).await?;
            self.expect_crlf().await?;
        }
    }

    async fn read_line(&mut self) -> io::Result<String> {
        loop {
            if let Some(end) = find_line_end(&self.buffer) {
                let line = String::from_utf8(self.buffer[..end].to_vec())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk行非UTF8"))?;
                self.buffer.drain(..end + 2);
                return Ok(line);
            }
            if self.buffer.len() > MAX_HEAD {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk行过长"));
            }
            // 必须**直接从底层读**。这里走到说明 buffer 里没有 `\r\n`（残留
            // 半行）；此前的实现经一个「优先从 buffer 取」的辅助函数读到同一份
            // 残留、再原样放回，于是无限空转——正常网络分片即可触发。
            let mut chunk = [0u8; 1024];
            let read = self.io.read(&mut chunk).await?;
            if read == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "chunk行截断"));
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }

    async fn read_exact_into(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut offset = 0;
        if !self.buffer.is_empty() {
            let take = out.len().min(self.buffer.len());
            out[..take].copy_from_slice(&self.buffer[..take]);
            self.buffer.drain(..take);
            offset = take;
        }
        if offset < out.len() {
            self.io.read_exact(&mut out[offset..]).await?;
        }
        Ok(())
    }
}

async fn serve_h1<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut conn: Conn<S>,
    args: ServeConnArgs,
) -> io::Result<()> {
    let head_limit = xhttp_config(&args.config)?.server_max_header_bytes();
    let duration = Duration::from_millis(args.ctx.limits.handshake_timeout_ms);
    loop {
        let deadline = if args.auth.pending() {
            args.absolute
        } else {
            Instant::now() + duration
        };
        let head = tokio::select! {
            biased;
            _ = args.force.cancelled() => return Ok(()),
            _ = args.stop.cancelled() => return Ok(()),
            head = conn.read_head(deadline, head_limit) => head?,
        };
        let Some(head) = head else {
            return Ok(());
        };
        let keep = head
            .headers
            .get(http::header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|v| !v.eq_ignore_ascii_case("close"));
        let env = args.request_ctx(&args.ctx, deadline);
        match handle_h1(conn, head, &env).await {
            Ok(Some(next)) if keep => conn = next,
            Ok(_) => return Ok(()),
            Err(error) => return Err(error),
        }
    }
}

async fn handle_h1<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut conn: Conn<S>,
    head: Head,
    env: &XhttpServeCtx<'_>,
) -> io::Result<Option<Conn<S>>> {
    let xhttp = xhttp_config(env.config)?;
    let (path, query) = split_target(&head.target);
    let action = match classify_request(xhttp, &head.method, &path, &query, &head.headers, None) {
        Ok(action) => action,
        Err(status) => {
            write_status(&mut conn.io, xhttp, status).await?;
            return Ok(None);
        }
    };
    match action {
        XhttpAction::CorsPreflight => {
            write_cors_preflight(&mut conn.io, xhttp).await?;
            Ok(None)
        }
        XhttpAction::DownlinkGet(session_id) => {
            // Xray 的 GET 下行可以先于 POST 到达；无会话时创建待上行会话。
            let Some((lane, rx)) = open_downlink_lane(env.pool, session_id)? else {
                write_status(&mut conn.io, xhttp, StatusCode::CONFLICT).await?;
                return Ok(None);
            };
            let _session = lane.claim(env.pool)?;
            timeout_at(env.absolute, write_stream_headers(&mut conn.io, xhttp))
                .await
                .map_err(|_| auth_timeout())??;
            let (read, write) = tokio::io::split(conn.io);
            drop(read);
            let tunnel = Tunnel::new(
                ChannelReader::new(rx, &lane),
                FinishOnDrop::new(ChunkedWriter::new(write)),
            );
            dispatch_ctx(tunnel, env, Some(&lane), Some(env.auth)).await?;
            Ok(None)
        }
        XhttpAction::StreamOne => {
            timeout_at(env.absolute, write_stream_headers(&mut conn.io, xhttp))
                .await
                .map_err(|_| auth_timeout())??;
            let lane = env.pool.open(unique_session_id())?;
            let _session = lane.claim(env.pool)?;
            let (read, write) = tokio::io::split(conn.io);
            let input = match head.body {
                BodyKind::Chunked => BodyReader::Chunked(ChunkedReader::new(conn.buffer, read)),
                _ => BodyReader::Raw(PrefixReader::new(conn.buffer, read)),
            };
            let tunnel = Tunnel::new(input, FinishOnDrop::new(ChunkedWriter::new(write)));
            dispatch_ctx(tunnel, env, Some(&lane), Some(env.auth)).await?;
            Ok(None)
        }
        XhttpAction::StreamUp(session_id) => {
            let Some(lane) = open_stream_up_lane(env.pool, session_id, env.auth)? else {
                write_status(&mut conn.io, xhttp, StatusCode::CONFLICT).await?;
                return Ok(None);
            };
            let (read, mut write) = tokio::io::split(conn.io);
            let mut read_conn = Conn {
                io: read,
                buffer: conn.buffer,
            };
            drive_upload(&lane, env.absolute, async {
                write_stream_headers(&mut write, xhttp).await?;
                if let Some(secs_range) = xhttp.sc_stream_up_server_secs {
                    tokio::select! {
                        biased;
                        result = run_stream_up_keepalive(secs_range, xhttp, &mut write) => result,
                        result = read_conn.stream_body(&head.body, &lane) => result,
                    }
                } else {
                    read_conn.stream_body(&head.body, &lane).await
                }
            })
            .await?;
            timeout_at(
                Instant::now() + Duration::from_millis(env.ctx.limits.handshake_timeout_ms),
                async {
                    write.write_all(b"0\r\n\r\n").await?;
                    write.flush().await
                },
            )
            .await
            .map_err(|_| auth_timeout())??;
            Ok(None)
        }
        XhttpAction::PacketUp { session, seq } => {
            // packet-up 的正文读取也在认证之前，必须有同一绝对期限。
            let result = timeout_at(env.absolute, async {
                let mut packet = PacketBody::new(&env.pool.buffer_bytes, xhttp, &head.headers)?;
                conn.read_body(&head.body, &mut packet).await?;
                let lane = env.pool.open(session)?;
                lane.push_seq(seq, packet.chunk, packet.limit, Some(env.auth))
                    .await
            })
            .await
            .map_err(|_| auth_timeout())?;
            if let Err(error) = result {
                let status = match error.kind() {
                    io::ErrorKind::InvalidData => StatusCode::PAYLOAD_TOO_LARGE,
                    io::ErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
                    _ => return Err(error),
                };
                write_status(&mut conn.io, xhttp, status).await?;
                return Ok(None);
            }
            write_status(&mut conn.io, xhttp, StatusCode::OK).await?;
            Ok(Some(conn))
        }
    }
}

async fn serve_h2<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    io: S,
    args: ServeConnArgs,
) -> io::Result<()> {
    let head_limit = xhttp_config(&args.config)?.server_max_header_bytes() as u32;
    // H2 握手本身也受 `absolute` 约束：此前只有 TLS 握手受期限保护，
    // 之后可以无限期停在 H2 握手或空转不发请求。
    let mut connection = tokio::time::timeout_at(args.absolute, async {
        h2::server::Builder::new()
            .max_concurrent_streams(64)
            .initial_window_size(2 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .max_frame_size(16_384)
            .max_header_list_size(head_limit)
            .handshake(io)
            .await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XHTTP h2握手超时"))?
    .map_err(io::Error::other)?;
    let mut streams = JoinSet::new();
    let duration = Duration::from_millis(args.ctx.limits.handshake_timeout_ms);
    loop {
        tokio::select! {
            biased;
            _ = args.force.cancelled() => break,
            _ = args.stop.cancelled() => break,
            _ = tokio::time::sleep_until(args.absolute), if args.auth.pending() => {
                if args.auth.pending() { return Err(auth_timeout()); }
            }
            Some(_) = streams.join_next() => {}
            accepted = connection.accept() => {
                let Some(accepted) = accepted else { break };
                let (request, mut respond) = accepted.map_err(io::Error::other)?;
                if streams.len() >= 64 {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                    metrics_reject(&args.ctx);
                    continue;
                }
                let deadline = if args.auth.pending() { args.absolute } else { Instant::now() + duration };
                let config = args.config.clone();
                let vmess = args.vmess.clone();
                let ctx = args.ctx.clone();
                let pool = args.pool.clone();
                let auth = args.auth.clone();
                let tracker = ctx.children.clone();
                streams.spawn(tracker.track_future(async move {
                    let env = XhttpServeCtx {
                        config: &config,
                        vmess: &vmess,
                        ctx: &ctx,
                        pool: &pool,
                        absolute: deadline,
                        auth: &auth,
                    };
                    if let Err(error) = handle_h2(request, respond, &env).await {
                        metrics_reject(&ctx);
                        let _ = error;
                    }
                }));
            }
        }
    }
    let _ = timeout(
        Duration::from_millis(args.ctx.limits.shutdown_timeout_ms),
        async { while streams.join_next().await.is_some() {} },
    )
    .await;
    streams.abort_all();
    Ok(())
}

fn release_h2(body: &mut h2::RecvStream, len: usize) -> io::Result<()> {
    body.flow_control()
        .release_capacity(len)
        .map_err(io::Error::other)
}

async fn handle_h2(
    request: http::Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
    env: &XhttpServeCtx<'_>,
) -> io::Result<()> {
    let xhttp = xhttp_config(env.config)?;
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let authority = request.uri().authority().map(|a| a.as_str());
    let action = match classify_request(
        xhttp,
        request.method(),
        &path,
        &query,
        request.headers(),
        authority,
    ) {
        Ok(action) => action,
        Err(status) => {
            metrics_reject(env.ctx);
            reject_h2(&mut respond, xhttp, status).await;
            return Ok(());
        }
    };
    match action {
        XhttpAction::CorsPreflight => {
            let head = cors_preflight_head(xhttp)?;
            let _ = respond.send_response(head, true);
            Ok(())
        }
        XhttpAction::DownlinkGet(session_id) => {
            let Some((lane, rx)) = open_downlink_lane(env.pool, session_id)? else {
                reject_h2(&mut respond, xhttp, StatusCode::CONFLICT).await;
                return Ok(());
            };
            let _session = lane.claim(env.pool)?;
            let send = stream_h2_response(&mut respond, xhttp)?;
            dispatch_h2(ChannelReader::new(rx, &lane), send, env, Some(&lane)).await
        }
        XhttpAction::StreamOne => {
            let send = stream_h2_response(&mut respond, xhttp)?;
            dispatch_h2(H2Reader::new(request.into_body()), send, env, None).await
        }
        XhttpAction::StreamUp(session_id) => {
            let Some(lane) = open_stream_up_lane(env.pool, session_id, env.auth)? else {
                reject_h2(&mut respond, xhttp, StatusCode::CONFLICT).await;
                return Ok(());
            };
            let mut send = match respond.send_response(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(())
                    .expect("响应头合法"),
                false,
            ) {
                Ok(send) => send,
                Err(error) => {
                    lane.end_upload();
                    return Err(io::Error::other(error));
                }
            };
            let mut body = request.into_body();
            let upload = async {
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.map_err(io::Error::other)?;
                    lane.push_with_budget(&chunk).await?;
                    release_h2(&mut body, chunk.len())?;
                }
                Ok(())
            };
            drive_upload(&lane, env.absolute, async {
                if let Some(secs_range) = xhttp.sc_stream_up_server_secs {
                    tokio::select! {
                        biased;
                        result = run_stream_up_keepalive(secs_range, xhttp, &mut send) => result,
                        result = upload => result,
                    }
                } else {
                    tokio::select! {
                        biased;
                        _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => Err(closed()),
                        result = upload => result,
                    }
                }
            })
            .await?;
            send.send_data(Bytes::new(), true)
                .map_err(io::Error::other)?;
            Ok(())
        }
        XhttpAction::PacketUp { session, seq } => {
            let upload = async {
                let mut packet = PacketBody::new(&env.pool.buffer_bytes, xhttp, request.headers())?;
                let mut body = request.into_body();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.map_err(io::Error::other)?;
                    let len = chunk.len();
                    packet.append(chunk)?;
                    release_h2(&mut body, len)?;
                }
                let lane = env.pool.open(session)?;
                lane.push_seq(seq, packet.chunk, packet.limit, Some(env.auth))
                    .await
            };
            let result = tokio::select! {
                biased;
                _ = std::future::poll_fn(|cx| respond.poll_reset(cx)) => return Err(closed()),
                result = timeout_at(env.absolute, upload) => result.map_err(|_| auth_timeout())?,
            };
            if let Err(error) = result {
                reject_h2(&mut respond, xhttp, packet_error_status(&error)?).await;
                return Ok(());
            }
            let _ = respond.send_response(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(())
                    .expect("响应头合法"),
                true,
            );
            Ok(())
        }
    }
}

fn stream_h2_response(
    respond: &mut SendResponse<Bytes>,
    xhttp: &Xhttp,
) -> io::Result<h2::SendStream<Bytes>> {
    respond
        .send_response(response_head(xhttp)?, false)
        .map_err(io::Error::other)
}

async fn send_h2_all(send: &mut h2::SendStream<Bytes>, data: &[u8]) -> io::Result<()> {
    let mut remaining = Bytes::copy_from_slice(data);
    while !remaining.is_empty() {
        send.reserve_capacity(remaining.len());
        let granted = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(closed)?
            .map_err(io::Error::other)?;
        if granted == 0 {
            return Err(closed());
        }
        let take = granted.min(remaining.len());
        send.send_data(remaining.split_to(take), false)
            .map_err(io::Error::other)?;
    }
    Ok(())
}

/// 下行成功响应头；HTTP/1.1、HTTP/2 与 HTTP/3 共用。
fn response_head(xhttp: &Xhttp) -> io::Result<Response<()>> {
    status_head(xhttp, StatusCode::OK)
}

fn status_head(xhttp: &Xhttp, status: StatusCode) -> io::Result<Response<()>> {
    let mut builder = Response::builder()
        .status(status)
        .header("x-accel-buffering", "no")
        .header("cache-control", "no-store");
    if status == StatusCode::OK && !xhttp.no_sse_header {
        builder = builder.header("content-type", "text/event-stream");
    }
    for (name, value) in &xhttp.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    for (name, value) in padding_response_headers(xhttp)? {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "XHTTP 响应头非法"))
}

async fn reject_h2(respond: &mut SendResponse<Bytes>, xhttp: &Xhttp, status: StatusCode) {
    let head = status_head(xhttp, status).unwrap_or_else(|_| {
        Response::builder()
            .status(status)
            .body(())
            .expect("状态响应头合法")
    });
    let _ = respond.send_response(head, true);
}

fn metrics_reject(ctx: &Arc<Context>) {
    ctx.stats.reject();
}

async fn dispatch_h2<R: AsyncRead + Unpin + Send + 'static>(
    read: R,
    send: h2::SendStream<Bytes>,
    env: &XhttpServeCtx<'_>,
    lane: Option<&Session>,
) -> io::Result<()> {
    let write = CancellableH2Writer {
        inner: Arc::new(Mutex::new(H2Writer::new(send))),
        wake: Arc::default(),
    };
    let tunnel = Tunnel::new(read, FinishOnDrop::new(write.clone()));
    tokio::select! {
        biased;
        _ = write.cancelled() => Err(closed()),
        result = dispatch_ctx(tunnel, env, lane, Some(env.auth)) => result,
    }
}

pub(super) async fn dispatch_ctx<S>(
    app: S,
    env: &XhttpServeCtx<'_>,
    lane: Option<&Session>,
    auth: Option<&AuthSlot>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    dispatch(
        app,
        env.config,
        env.vmess,
        env.ctx,
        env.absolute,
        lane,
        auth,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn dispatch<S>(
    app: S,
    config: &Inbound,
    #[cfg(feature = "vmess")] vmess: &Option<Arc<vmess::Prepared>>,
    #[cfg(not(feature = "vmess"))] vmess: &Option<Arc<()>>,
    ctx: &Arc<Context>,
    deadline: Instant,
    lane: Option<&Session>,
    auth: Option<&AuthSlot>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let lease = lane.map(Session::lease);
    let relay = crate::transport::v2ray_tunnel::dispatch_stream(
        app,
        config,
        vmess.clone(),
        ctx.clone(),
        deadline,
        crate::transport::v2ray_tunnel::DispatchOptions {
            label: "XHTTP",
            tls_enabled: true,
            vless_mode: crate::transport::v2ray_tunnel::VlessAuthMode::PlainRequest,
            count_reject: false,
            lease,
        },
        || {
            if let Some(auth) = auth {
                auth.release();
            }
            if let Some(lane) = lane {
                lane.finish_auth();
            }
        },
    );
    if let Some(lane) = lane {
        tokio::select! {
            biased;
            _ = lane.failed.cancelled() => Err(closed()),
            result = relay => result,
        }
    } else {
        relay.await
    }
}
