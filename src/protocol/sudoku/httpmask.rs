//! Sudoku HTTPMask：`legacy` 头部伪装与完整 `stream` / `poll` / `auto` / `ws` 隧道。

use std::{
    collections::HashMap,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{hmac, rand as aws_rand};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
};
use futures_util::{SinkExt, Stream};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::{
    io::{
        AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
        BufReader, ReadBuf,
    },
    sync::{Mutex, Notify, watch},
    task::AbortHandle,
    time::timeout,
};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async, client_async,
    tungstenite::{
        Message,
        handshake::{
            client::Request as WsRequest,
            server::{Request as ServerWsRequest, Response as ServerWsResponse},
        },
        http::HeaderValue,
    },
};
use tokio_util::sync::CancellationToken;

use super::{
    ed25519::hex_decode,
    kip::{
        EarlyClientState, EarlyServerState, HandshakeParams, ReplayCache,
        process_early_client_payload,
    },
    table::Table,
};

const TUNNEL_EARLY_DATA_QUERY: &str = "ed";
const TUNNEL_EARLY_DATA_HEADER: &str = "X-Sudoku-Early";
const TUNNEL_STREAM_EOF_HEADER: &str = "X-Sudoku-Stream-EOF";
const TUNNEL_UPLOAD_SEQ_QUERY: &str = "seq";
const TUNNEL_UPLOAD_SEQ_CAP: &str = "upload-seq";
const TUNNEL_AUTH_QUERY: &str = "auth";
const TUNNEL_AUTH_BEARER_PREFIX: &str = "Bearer ";
const TUNNEL_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_UPLOAD_BYTES: usize = 1 << 20;
const MAX_AUTHORIZE_RESP_BYTES: usize = 64 * 1024;
const MAX_CHUNK_BYTES: usize = 1 << 20;
pub(crate) const DEFAULT_MAX_SESSIONS: usize = 1024;
const SPLIT_IO_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_PULL_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(120);
const AUTH_SKEW_SECS: i64 = 60;
const DUPLEX_BUF_SIZE: usize = 256 * 1024;

const ALLOWED_PATHS: &[&str] = &[
    "/api/v1/upload",
    "/data/sync",
    "/uploads/raw",
    "/api/report",
    "/feed/update",
    "/v2/events",
    "/v1/telemetry",
    "/session",
    "/stream",
    "/ws",
];

const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_2_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TunnelMode {
    Legacy,
    Stream,
    Poll,
    Auto,
    Ws,
}

impl TunnelMode {
    pub(crate) fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "stream" => Self::Stream,
            "poll" => Self::Poll,
            "auto" => Self::Auto,
            "ws" => Self::Ws,
            _ => Self::Legacy,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Stream => "stream",
            Self::Poll => "poll",
            Self::Auto => "auto",
            Self::Ws => "ws",
        }
    }

    pub(crate) fn uses_http_tunnel(self) -> bool {
        !matches!(self, Self::Legacy)
    }
}

pub(crate) fn normalize_path_root(root: &str) -> String {
    let trimmed = root.trim().trim_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        format!("/{trimmed}")
    } else {
        String::new()
    }
}

pub(crate) fn join_path_root(root: &str, path: &str) -> String {
    let norm = normalize_path_root(root);
    if norm.is_empty() {
        return path.to_owned();
    }
    if path.is_empty() {
        return norm;
    }
    if path.starts_with('/') {
        format!("{norm}{path}")
    } else {
        format!("{norm}/{path}")
    }
}

pub(crate) fn strip_path_root<'a>(root: &str, full_path: &'a str) -> Option<&'a str> {
    let norm = normalize_path_root(root);
    if norm.is_empty() {
        return Some(full_path);
    }
    let rest = full_path.strip_prefix(&norm)?;
    if rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

pub(crate) fn looks_like_http_request_start(peek4: &[u8]) -> bool {
    if peek4.len() < 4 {
        return false;
    }
    matches!(
        &peek4[..4],
        b"GET " | b"POST" | b"HEAD" | b"PUT " | b"OPTI" | b"PATC" | b"DELE"
    )
}

fn rand_usize(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let mut b = [0u8; 8];
    let _ = aws_rand::fill(&mut b);
    (u64::from_le_bytes(b) as usize) % n
}

fn trim_port_for_host(host: &str) -> &str {
    if let Some(rest) = host.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return &rest[..end];
    }
    if let Some((h, _)) = host.rsplit_once(':')
        && !h.contains(':')
    {
        return h;
    }
    host
}

pub(crate) async fn write_random_request_header<W: AsyncWrite + Unpin>(
    w: &mut W,
    host: &str,
    path_root: &str,
) -> io::Result<()> {
    let path = join_path_root(path_root, ALLOWED_PATHS[rand_usize(ALLOWED_PATHS.len())]);
    let ua = USER_AGENTS[rand_usize(USER_AGENTS.len())];
    let header = if rand_usize(10) < 2 {
        let mut key_bytes = [0u8; 16];
        let _ = aws_rand::fill(&mut key_bytes);
        let ws_key = B64_STD.encode(key_bytes);
        let host_no_port = trim_port_for_host(host);
        format!(
            "GET {path} HTTP/1.1\r\n\
Host: {host}\r\n\
User-Agent: {ua}\r\n\
Accept: */*\r\n\
Connection: Upgrade\r\n\
Upgrade: websocket\r\n\
Sec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Key: {ws_key}\r\n\
Origin: https://{host_no_port}\r\n\r\n"
        )
    } else {
        let cl = 4096 + rand_usize(10 * 1024 * 1024 - 4096);
        format!(
            "POST {path} HTTP/1.1\r\n\
Host: {host}\r\n\
User-Agent: {ua}\r\n\
Accept: application/octet-stream\r\n\
Connection: keep-alive\r\n\
Cache-Control: no-cache\r\n\
Pragma: no-cache\r\n\
Content-Type: application/octet-stream\r\n\
Content-Length: {cl}\r\n\r\n"
        )
    };
    w.write_all(header.as_bytes()).await?;
    w.flush().await
}

/// 消耗 legacy HTTP/1.1 请求头，返回消耗的原始字节；失败时返回已读字节以便回放。
pub(crate) async fn consume_legacy_header<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<Vec<u8>, (io::Error, Vec<u8>)> {
    let mut consumed = Vec::with_capacity(512);
    let mut line = Vec::new();
    match read_bounded_line(reader, &mut line, MAX_HTTP_HEADER_BYTES).await {
        Ok(0) => {
            return Err((
                io::Error::new(io::ErrorKind::UnexpectedEof, "legacy http eof"),
                consumed,
            ));
        }
        Ok(_) => consumed.extend_from_slice(&line),
        Err(e) => {
            consumed.extend_from_slice(&line);
            return Err((e, consumed));
        }
    }
    let valid_method = [
        b"POST ".as_slice(),
        b"GET ".as_slice(),
        b"HEAD ".as_slice(),
        b"PUT ".as_slice(),
        b"DELETE ".as_slice(),
        b"OPTIONS ".as_slice(),
        b"PATCH ".as_slice(),
    ]
    .iter()
    .any(|p| line.starts_with(p));
    if !valid_method {
        return Err((
            io::Error::new(io::ErrorKind::InvalidData, "invalid legacy http method"),
            consumed,
        ));
    }

    loop {
        line.clear();
        let remaining = MAX_HTTP_HEADER_BYTES.saturating_sub(consumed.len());
        if remaining == 0 {
            return Err((
                io::Error::new(io::ErrorKind::InvalidData, "legacy http header too large"),
                consumed,
            ));
        }
        match read_bounded_line(reader, &mut line, remaining).await {
            Ok(0) => {
                return Err((
                    io::Error::new(io::ErrorKind::UnexpectedEof, "legacy http truncated"),
                    consumed,
                ));
            }
            Ok(_) => {
                consumed.extend_from_slice(&line);
                if line == b"\r\n" || line == b"\n" {
                    return Ok(consumed);
                }
            }
            Err(e) => {
                consumed.extend_from_slice(&line);
                return Err((e, consumed));
            }
        }
    }
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_len: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > max_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "http line too large",
                ));
            }
            out.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let take = avail.len();
        if total + take > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "http line too large",
            ));
        }
        out.extend_from_slice(avail);
        reader.consume(take);
        total += take;
    }
}

/// WebSocket HMAC-SHA256 反探测认证（对齐 `obfs_httpmask/ws_auth.go`）。
#[derive(Clone)]
pub(crate) struct TunnelAuth {
    key: [u8; 32],
    skew_secs: i64,
}

impl TunnelAuth {
    pub(crate) fn new(seed: &str) -> Option<Self> {
        let trimmed = seed.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut h = Sha256::new();
        h.update(b"sudoku-httpmask-auth-v1:");
        h.update(trimmed.as_bytes());
        let key: [u8; 32] = h.finalize().into();
        Some(Self {
            key,
            skew_secs: AUTH_SKEW_SECS,
        })
    }

    pub(crate) fn token(&self, mode: TunnelMode, method: &str, path: &str, ts: i64) -> String {
        let sig = self.sign(mode, method, path, ts);
        let mut buf = [0u8; 24];
        buf[..8].copy_from_slice(&(ts as u64).to_be_bytes());
        buf[8..].copy_from_slice(&sig);
        B64_URL.encode(buf)
    }

    pub(crate) fn verify(
        &self,
        val: &str,
        mode: TunnelMode,
        method: &str,
        path: &str,
        now_ts: i64,
    ) -> bool {
        let mut v = val.trim();
        if v.is_empty() {
            return false;
        }
        if v.len() > TUNNEL_AUTH_BEARER_PREFIX.len()
            && v[..TUNNEL_AUTH_BEARER_PREFIX.len()].eq_ignore_ascii_case(TUNNEL_AUTH_BEARER_PREFIX)
        {
            v = v[TUNNEL_AUTH_BEARER_PREFIX.len()..].trim();
        }
        let Ok(raw) = B64_URL.decode(v) else {
            return false;
        };
        if raw.len() != 24 {
            return false;
        }
        let ts = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]) as i64;
        if now_ts.abs_diff(ts) > self.skew_secs as u64 {
            return false;
        }
        let want = self.sign(mode, method, path, ts);
        want.ct_eq(&raw[8..]).into()
    }

    fn sign(&self, mode: TunnelMode, method: &str, path: &str, ts: i64) -> [u8; 16] {
        let method = {
            let m = method.trim().to_ascii_uppercase();
            if m.is_empty() { "GET".to_owned() } else { m }
        };
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(mode.as_str().as_bytes());
        ctx.update(&[0]);
        ctx.update(method.as_bytes());
        ctx.update(&[0]);
        ctx.update(path.trim().as_bytes());
        ctx.update(&[0]);
        ctx.update(&(ts as u64).to_be_bytes());
        let tag = ctx.sign();
        let mut out = [0u8; 16];
        out.copy_from_slice(&tag.as_ref()[..16]);
        out
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 预读前缀 + 底层流的组合适配器。
pub(crate) struct PreBufferedStream<S> {
    pub(crate) inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PreBufferedStream<S> {
    pub(crate) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PreBufferedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let take = buf.remaining().min(this.prefix.len() - this.pos);
            buf.put_slice(&this.prefix[this.pos..this.pos + take]);
            this.pos += take;
            if this.pos >= this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PreBufferedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 将 `WebSocketStream` 封装为承载二进制消息的 `AsyncRead + AsyncWrite`。
pub(crate) struct WsByteStream<S> {
    ws: WebSocketStream<S>,
    read_buf: Vec<u8>,
    read_pos: usize,
    flushing_write: bool,
    closed: bool,
}

impl<S> WsByteStream<S> {
    pub(crate) fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: Vec::new(),
            read_pos: 0,
            flushing_write: false,
            closed: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let take = buf.remaining().min(this.read_buf.len() - this.read_pos);
                buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + take]);
                this.read_pos += take;
                if this.read_pos >= this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.closed {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.ws).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if !data.is_empty() {
                        this.read_buf = data.to_vec();
                        this.read_pos = 0;
                    }
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    if !text.is_empty() {
                        this.read_buf = text.as_bytes().to_vec();
                        this.read_pos = 0;
                    }
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    this.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)))) => {
                    continue;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.flushing_write {
            match Pin::new(&mut this.ws).poll_ready_unpin(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Pending => return Poll::Pending,
            }
            if let Err(e) =
                Pin::new(&mut this.ws).start_send_unpin(Message::Binary(buf.to_vec().into()))
            {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
            }
            this.flushing_write = true;
        }
        match Pin::new(&mut this.ws).poll_flush_unpin(cx) {
            Poll::Ready(Ok(())) => {
                this.flushing_write = false;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(e)) => {
                this.flushing_write = false;
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.ws).poll_flush_unpin(cx) {
            Poll::Ready(Ok(())) => {
                this.flushing_write = false;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                this.flushing_write = false;
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.ws)
            .poll_close_unpin(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }
}

/// 跨 TCP 连接共享的 HTTPMask 隧道服务端（`stream` / `poll` / `auto` / `ws`）。
pub(crate) struct TunnelServer {
    mode: TunnelMode,
    path_root: String,
    auth: Option<TunnelAuth>,
    early_params: HandshakeParams,
    tables: Vec<Arc<Table>>,
    replay: ReplayCache,
    pass_through_on_reject: bool,
    pull_read_timeout: Duration,
    session_ttl: Duration,
    max_sessions: usize,
    sessions: Arc<Mutex<HashMap<String, Arc<TunnelSession>>>>,
    reaper_started: std::sync::atomic::AtomicBool,
    reaper_shutdown: CancellationToken,
    children: Option<crate::forward::TaskTracker>,
}

impl Drop for TunnelServer {
    fn drop(&mut self) {
        self.reaper_shutdown.cancel();
    }
}

struct TunnelSession {
    pipe_rx: Mutex<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    pipe_tx: Mutex<tokio::io::WriteHalf<tokio::io::DuplexStream>>,
    meta: Mutex<SessionMeta>,
    upload_state: Mutex<UploadState>,
    pull_state: Mutex<PullState>,
    closed_notify: Notify,
}

struct SessionMeta {
    last_active: Instant,
    uplink_closed: bool,
    downlink_closed: bool,
    closed: bool,
    active_pull: bool,
}

struct UploadState {
    next_seq: u64,
}

struct PullState {
    lease_seq: u64,
    cancel_tx: Option<watch::Sender<bool>>,
    pending_downlink: Vec<u8>,
}

pub(crate) enum HandleOutcome<S> {
    Done,
    PassThrough {
        stream: PreBufferedStream<S>,
        recorded: Vec<u8>,
        rejected: bool,
    },
    StartTunnel {
        stream: Box<dyn crate::forward::AsyncStream>,
        early: Option<EarlyServerState>,
    },
}

struct ParsedRequest {
    method: String,
    target: String,
    tunnel: String,
    upgrade: String,
    connection: String,
    authorization: String,
    transfer_encoding: String,
    content_length: Option<u64>,
}

impl ParsedRequest {
    fn is_ws_upgrade(&self) -> bool {
        if !self.upgrade.eq_ignore_ascii_case("websocket") {
            return false;
        }
        self.connection
            .split(',')
            .any(|p| p.trim().eq_ignore_ascii_case("upgrade"))
    }
}

fn parse_query_params(target: &str) -> (&str, Vec<(String, String)>) {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        pairs.push((percent_decode(k), percent_decode(v)));
    }
    (path, pairs)
}

fn query_get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Ok(s), true) = (std::str::from_utf8(&bytes[i + 1..i + 3]), true)
                    && let Some(dec) = hex_decode(s)
                    && dec.len() == 1
                {
                    out.push(dec[0]);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_request_header(header_bytes: &[u8]) -> io::Result<ParsedRequest> {
    let text = std::str::from_utf8(header_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 http header"))?;
    let mut lines = text.split('\n');
    let first = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty request line"))?
        .trim_end_matches('\r');
    let mut parts = first.splitn(3, ' ');
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?
        .to_owned();
    let target = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing target"))?
        .to_owned();
    let _proto = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing proto"))?;

    let mut req = ParsedRequest {
        method,
        target,
        tunnel: String::new(),
        upgrade: String::new(),
        connection: String::new(),
        authorization: String::new(),
        transfer_encoding: String::new(),
        content_length: None,
    };

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "x-sudoku-tunnel" if req.tunnel.is_empty() => req.tunnel = val.to_owned(),
            "upgrade" if req.upgrade.is_empty() => req.upgrade = val.to_owned(),
            "connection" if req.connection.is_empty() => req.connection = val.to_owned(),
            "authorization" if req.authorization.is_empty() => req.authorization = val.to_owned(),
            "transfer-encoding" if req.transfer_encoding.is_empty() => {
                req.transfer_encoding = val.to_owned()
            }
            "content-length" if req.content_length.is_none() => {
                req.content_length = val.parse::<u64>().ok();
            }
            _ => {}
        }
    }
    Ok(req)
}

async fn read_http_request_bytes<S: AsyncRead + Unpin>(
    br: &mut BufReader<PreBufferedStream<S>>,
) -> Result<(ParsedRequest, Vec<u8>), Vec<u8>> {
    let mut header = Vec::with_capacity(512);
    let mut line = Vec::new();
    loop {
        line.clear();
        let rem = MAX_HTTP_HEADER_BYTES.saturating_sub(header.len());
        if rem == 0 {
            return Err(header);
        }
        match read_bounded_line(br, &mut line, rem).await {
            Ok(0) => return Err(header),
            Ok(_) => {
                header.extend_from_slice(&line);
                if line == b"\r\n" || line == b"\n" {
                    break;
                }
            }
            Err(_) => {
                header.extend_from_slice(&line);
                return Err(header);
            }
        }
    }
    match parse_request_header(&header) {
        Ok(req) => {
            let buffered = br.buffer().to_vec();
            let mut replay = Vec::with_capacity(header.len() + buffered.len());
            replay.extend_from_slice(&header);
            replay.extend_from_slice(&buffered);
            Ok((req, replay))
        }
        Err(_) => Err(header),
    }
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

async fn write_simple_http_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    code: u16,
    body: &str,
) -> io::Result<()> {
    let body = if body.is_empty() {
        status_text(code)
    } else {
        body.trim_end_matches(['\r', '\n'])
    };
    let resp = format!(
        "HTTP/1.1 {code} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        status_text(code),
        body.len()
    );
    w.write_all(resp.as_bytes()).await?;
    w.flush().await
}

async fn read_chunked_body_bounded<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        if read_bounded_line(reader, &mut line, 256).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunk size eof",
            ));
        }
        let s = std::str::from_utf8(&line)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size utf8"))?
            .trim();
        let size_hex = s.split(';').next().unwrap_or(s).trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
        if size == 0 {
            // 消耗可选 trailers 直到空行
            loop {
                line.clear();
                if read_bounded_line(reader, &mut line, 4096).await? == 0 {
                    break;
                }
                if line == b"\r\n" || line == b"\n" {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(size) > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "upload too large",
            ));
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader.read_exact(&mut out[start..start + size]).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
    }
}

fn decode_upload_lines(encoded: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(encoded.len());
    for line in encoded.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_bytes(line);
        if trimmed.is_empty() {
            continue;
        }
        let decoded = B64_STD
            .decode(trimmed)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad base64 upload line"))?;
        out.extend_from_slice(&decoded);
    }
    Ok(out)
}

fn trim_ascii_bytes(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first.is_ascii_whitespace() {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last.is_ascii_whitespace() {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

/// 将单 POST Chunked HTTP/1.1 流包装为全双工 `AsyncRead + AsyncWrite`。
struct ChunkedBodyStream<S> {
    reader: BufReader<PreBufferedStream<S>>,
    chunked_req: bool,
    remaining_req: Option<u64>,
    read_chunk_rem: usize,
    read_skip_crlf: u8,
    read_chunk_line: Vec<u8>,
    read_eof: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_plain_len: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ChunkedBodyStream<S> {
    fn new(
        reader: BufReader<PreBufferedStream<S>>,
        chunked_req: bool,
        content_length: Option<u64>,
    ) -> Self {
        Self {
            reader,
            chunked_req,
            remaining_req: content_length,
            read_chunk_rem: 0,
            read_skip_crlf: 0,
            read_chunk_line: Vec::new(),
            read_eof: false,
            write_buf: Vec::new(),
            write_pos: 0,
            write_plain_len: 0,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ChunkedBodyStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.chunked_req {
            if let Some(rem) = this.remaining_req {
                if rem == 0 {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                let take = (buf.remaining() as u64).min(rem) as usize;
                let before = buf.filled().len();
                let mut sub = ReadBuf::new(buf.initialize_unfilled_to(take));
                std::task::ready!(Pin::new(&mut this.reader).poll_read(cx, &mut sub))?;
                let got = sub.filled().len();
                buf.advance(got);
                if got == 0 {
                    this.read_eof = true;
                } else {
                    this.remaining_req = Some(rem - got as u64);
                }
                let _ = before;
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.reader).poll_read(cx, buf);
        }

        // Chunked request decoding (Poll::Pending-safe across arbitrary TCP fragmentation)
        loop {
            while this.read_skip_crlf > 0 {
                let mut tmp = [0u8; 2];
                let need = this.read_skip_crlf as usize;
                let mut cb = ReadBuf::new(&mut tmp[..need]);
                std::task::ready!(Pin::new(&mut this.reader).poll_read(cx, &mut cb))?;
                let got = cb.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "chunk trailing crlf eof",
                    )));
                }
                this.read_skip_crlf -= got as u8;
            }
            if this.read_chunk_rem > 0 {
                let take = buf.remaining().min(this.read_chunk_rem);
                let mut sub = ReadBuf::new(buf.initialize_unfilled_to(take));
                std::task::ready!(Pin::new(&mut this.reader).poll_read(cx, &mut sub))?;
                let got = sub.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "chunk body eof",
                    )));
                }
                buf.advance(got);
                this.read_chunk_rem -= got;
                if this.read_chunk_rem == 0 {
                    this.read_skip_crlf = 2;
                }
                return Poll::Ready(Ok(()));
            }
            loop {
                match Pin::new(&mut this.reader).poll_fill_buf(cx) {
                    Poll::Ready(Ok(avail)) => {
                        if avail.is_empty() {
                            this.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                            this.read_chunk_line.extend_from_slice(&avail[..=pos]);
                            Pin::new(&mut this.reader).consume(pos + 1);
                            break;
                        } else {
                            let len = avail.len();
                            this.read_chunk_line.extend_from_slice(avail);
                            Pin::new(&mut this.reader).consume(len);
                            if this.read_chunk_line.len() > 256 {
                                this.read_chunk_line.clear();
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "chunk size line too long",
                                )));
                            }
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let line = std::mem::take(&mut this.read_chunk_line);
            let s = std::str::from_utf8(&line)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size utf8"))?
                .trim();
            if s.is_empty() {
                continue;
            }
            let size_hex = s.split(';').next().unwrap_or(s).trim();
            let size = usize::from_str_radix(size_hex, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
            if size == 0 {
                this.read_eof = true;
                return Poll::Ready(Ok(()));
            }
            this.read_chunk_rem = size;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ChunkedBodyStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_pos >= this.write_buf.len() {
            let hdr = format!("{:x}\r\n", buf.len());
            this.write_buf.clear();
            this.write_buf.reserve(hdr.len() + buf.len() + 2);
            this.write_buf.extend_from_slice(hdr.as_bytes());
            this.write_buf.extend_from_slice(buf);
            this.write_buf.extend_from_slice(b"\r\n");
            this.write_pos = 0;
            this.write_plain_len = buf.len();
        }
        while this.write_pos < this.write_buf.len() {
            let n = std::task::ready!(
                Pin::new(this.reader.get_mut()).poll_write(cx, &this.write_buf[this.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "chunked write zero",
                )));
            }
            this.write_pos += n;
        }
        this.write_buf.clear();
        this.write_pos = 0;
        let done = this.write_plain_len;
        this.write_plain_len = 0;
        Poll::Ready(Ok(done))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().reader.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos >= this.write_buf.len() {
            this.write_buf = b"0\r\n\r\n".to_vec();
            this.write_pos = 0;
        }
        while this.write_pos < this.write_buf.len() {
            let n = std::task::ready!(
                Pin::new(this.reader.get_mut()).poll_write(cx, &this.write_buf[this.write_pos..])
            )?;
            if n == 0 {
                break;
            }
            this.write_pos += n;
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Pin::new(this.reader.get_mut()).poll_shutdown(cx)
    }
}

impl TunnelServer {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_lifecycle(
        mode: TunnelMode,
        path_root: String,
        seed: String,
        early_params: HandshakeParams,
        tables: Vec<Arc<Table>>,
        replay: ReplayCache,
        pass_through_on_reject: bool,
        shutdown: CancellationToken,
        children: Option<crate::forward::TaskTracker>,
        max_sessions: usize,
    ) -> Self {
        let auth = TunnelAuth::new(&seed);
        Self {
            mode,
            path_root: normalize_path_root(&path_root),
            auth,
            early_params,
            tables,
            replay,
            pass_through_on_reject,
            pull_read_timeout: DEFAULT_PULL_TIMEOUT,
            session_ttl: DEFAULT_SESSION_TTL,
            max_sessions: max_sessions.max(1),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            reaper_started: std::sync::atomic::AtomicBool::new(false),
            reaper_shutdown: shutdown.child_token(),
            children,
        }
    }

    fn ensure_reaper(&self) {
        if self
            .reaper_started
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return;
        }
        let sessions = self.sessions.clone();
        let ttl = self.session_ttl;
        let cancel = self.reaper_shutdown.clone();
        let reaper = async move {
            let mut interval = tokio::time::interval(Duration::from_secs(15));
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let now = Instant::now();
                        let mut to_close = Vec::new();
                        {
                            let mut guard = sessions.lock().await;
                            guard.retain(|_, sess| {
                                let expired = sess.meta.try_lock().is_ok_and(|meta| {
                                    !meta.active_pull && now.duration_since(meta.last_active) >= ttl
                                });
                                if expired {
                                    to_close.push(sess.clone());
                                    false
                                } else {
                                    true
                                }
                            });
                        }
                        for sess in to_close {
                            Self::shutdown_session(sess).await;
                        }
                    }
                }
            }
        };
        if let Some(children) = &self.children {
            children.spawn(reaper);
        } else {
            tokio::spawn(reaper);
        }
    }

    async fn shutdown_session(sess: Arc<TunnelSession>) {
        {
            let mut meta = sess.meta.lock().await;
            meta.closed = true;
        }
        {
            let mut pull = sess.pull_state.lock().await;
            if let Some(tx) = pull.cancel_tx.take() {
                let _ = tx.send(true);
            }
        }
        sess.closed_notify.notify_waiters();
        let mut tx = sess.pipe_tx.lock().await;
        let _ = tx.shutdown().await;
    }

    pub(crate) async fn handle_conn<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>(
        &self,
        mut raw: S,
    ) -> io::Result<HandleOutcome<S>> {
        self.ensure_reaper();
        let mut first = [0u8; 4];
        let mut got = 0usize;
        let read_res = timeout(TUNNEL_HEADER_READ_TIMEOUT, async {
            while got < 4 {
                let n = raw.read(&mut first[got..]).await?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            Ok::<(), io::Error>(())
        })
        .await;

        match read_res {
            Ok(Ok(())) if got == 4 => {}
            Ok(Ok(())) if got > 0 => {
                let prefix = first[..got].to_vec();
                return Ok(HandleOutcome::PassThrough {
                    stream: PreBufferedStream::new(raw, prefix.clone()),
                    recorded: prefix,
                    rejected: false,
                });
            }
            Ok(Ok(())) => return Ok(HandleOutcome::Done),
            Ok(Err(e)) => {
                if got > 0 {
                    let prefix = first[..got].to_vec();
                    return Ok(HandleOutcome::PassThrough {
                        stream: PreBufferedStream::new(raw, prefix.clone()),
                        recorded: prefix,
                        rejected: false,
                    });
                }
                return Err(e);
            }
            Err(_) => {
                if got > 0 {
                    let prefix = first[..got].to_vec();
                    return Ok(HandleOutcome::PassThrough {
                        stream: PreBufferedStream::new(raw, prefix.clone()),
                        recorded: prefix,
                        rejected: false,
                    });
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "httpmask header timeout",
                ));
            }
        }

        if !looks_like_http_request_start(&first) {
            let prefix = first.to_vec();
            return Ok(HandleOutcome::PassThrough {
                stream: PreBufferedStream::new(raw, prefix.clone()),
                recorded: prefix,
                rejected: false,
            });
        }

        let mut br = BufReader::new(PreBufferedStream::new(raw, first.to_vec()));
        let (req, replay_prefix) =
            match timeout(TUNNEL_HEADER_READ_TIMEOUT, read_http_request_bytes(&mut br)).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(unparsed)) => {
                    let raw = br.into_inner().inner;
                    return Ok(HandleOutcome::PassThrough {
                        stream: PreBufferedStream::new(raw, unparsed.clone()),
                        recorded: unparsed,
                        rejected: false,
                    });
                }
                Err(_) => return Ok(HandleOutcome::Done),
            };

        let mut tunnel_hdr = req.tunnel.trim().to_ascii_lowercase();
        if req.is_ws_upgrade() {
            tunnel_hdr = "ws".to_owned();
        }
        if tunnel_hdr.is_empty() {
            let raw = br.into_inner().inner;
            return Ok(HandleOutcome::PassThrough {
                stream: PreBufferedStream::new(raw, replay_prefix.clone()),
                recorded: replay_prefix,
                rejected: false,
            });
        }

        let reject = |br: BufReader<PreBufferedStream<S>>,
                      replay_prefix: Vec<u8>,
                      code: u16,
                      body: &'static str| async move {
            if self.pass_through_on_reject {
                let raw = br.into_inner().inner;
                Ok(HandleOutcome::PassThrough {
                    stream: PreBufferedStream::new(raw, replay_prefix.clone()),
                    recorded: replay_prefix,
                    rejected: true,
                })
            } else {
                let mut raw = br.into_inner().inner;
                let _ = write_simple_http_response(&mut raw, code, body).await;
                let _ = raw.shutdown().await;
                Ok(HandleOutcome::Done)
            }
        };

        match tunnel_hdr.as_str() {
            "stream" => {
                if !matches!(self.mode, TunnelMode::Stream | TunnelMode::Auto) {
                    return reject(br, replay_prefix, 404, "not found").await;
                }
                self.handle_session(br, req, replay_prefix, false).await
            }
            "poll" => {
                if !matches!(self.mode, TunnelMode::Poll | TunnelMode::Auto) {
                    return reject(br, replay_prefix, 404, "not found").await;
                }
                self.handle_session(br, req, replay_prefix, true).await
            }
            "ws" => {
                if !matches!(self.mode, TunnelMode::Ws | TunnelMode::Auto) {
                    return reject(br, replay_prefix, 404, "not found").await;
                }
                self.handle_ws(br, req, replay_prefix).await
            }
            _ => reject(br, replay_prefix, 404, "not found").await,
        }
    }

    async fn reject_or_respond<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        br: BufReader<PreBufferedStream<S>>,
        replay_prefix: Vec<u8>,
        code: u16,
        body: &str,
    ) -> io::Result<HandleOutcome<S>> {
        if self.pass_through_on_reject {
            let raw = br.into_inner().inner;
            Ok(HandleOutcome::PassThrough {
                stream: PreBufferedStream::new(raw, replay_prefix.clone()),
                recorded: replay_prefix,
                rejected: true,
            })
        } else {
            let mut raw = br.into_inner().inner;
            let _ = write_simple_http_response(&mut raw, code, body).await;
            let _ = raw.shutdown().await;
            Ok(HandleOutcome::Done)
        }
    }

    async fn handle_session<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>(
        &self,
        mut br: BufReader<PreBufferedStream<S>>,
        req: ParsedRequest,
        replay_prefix: Vec<u8>,
        poll: bool,
    ) -> io::Result<HandleOutcome<S>> {
        let (full_path, query) = parse_query_params(&req.target);
        let Some(path) = strip_path_root(&self.path_root, full_path) else {
            return self
                .reject_or_respond(br, replay_prefix, 404, "not found")
                .await;
        };
        if !ALLOWED_PATHS.contains(&path) {
            return self
                .reject_or_respond(br, replay_prefix, 404, "not found")
                .await;
        }
        let token = query_get(&query, "token").unwrap_or("");
        let method = req.method.to_ascii_uppercase();

        match method.as_str() {
            "GET" => {
                if token.is_empty() && path == "/session" {
                    let early_payload = match query_get(&query, TUNNEL_EARLY_DATA_QUERY) {
                        Some(v) if !v.trim().is_empty() => match B64_URL.decode(v.trim()) {
                            Ok(b) => Some(b),
                            Err(_) => {
                                return self
                                    .reject_or_respond(br, replay_prefix, 400, "bad request")
                                    .await;
                            }
                        },
                        _ => None,
                    };
                    return self
                        .session_authorize(br, replay_prefix, early_payload)
                        .await;
                }
                if path != "/stream" || (token.is_empty() && !poll) {
                    return self
                        .reject_or_respond(br, replay_prefix, 400, "bad request")
                        .await;
                }
                if self.pass_through_on_reject && !self.session_has(token).await {
                    return self
                        .reject_or_respond(br, replay_prefix, 404, "not found")
                        .await;
                }
                let mut raw = br.into_inner().inner;
                self.handle_pull(&mut raw, token, poll).await;
                let _ = raw.shutdown().await;
                Ok(HandleOutcome::Done)
            }
            "POST" => {
                if path == "/api/v1/upload" && !token.is_empty() {
                    if query_get(&query, "close") == Some("1") {
                        self.session_close(token).await;
                        let mut raw = br.into_inner().inner;
                        let _ = write_simple_http_response(&mut raw, 200, "").await;
                        let _ = raw.shutdown().await;
                        return Ok(HandleOutcome::Done);
                    }
                    if query_get(&query, "fin") == Some("1") {
                        self.session_half_close_uplink(token).await;
                        let mut raw = br.into_inner().inner;
                        let _ = write_simple_http_response(&mut raw, 200, "").await;
                        let _ = raw.shutdown().await;
                        return Ok(HandleOutcome::Done);
                    }
                    if self.pass_through_on_reject && !self.session_has(token).await {
                        return self
                            .reject_or_respond(br, replay_prefix, 404, "not found")
                            .await;
                    }
                    let seq = match query_get(&query, TUNNEL_UPLOAD_SEQ_QUERY)
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .filter(|&v| v > 0)
                    {
                        Some(v) => v,
                        None => {
                            return self
                                .reject_or_respond(br, replay_prefix, 400, "bad request")
                                .await;
                        }
                    };
                    let chunked = req
                        .transfer_encoding
                        .to_ascii_lowercase()
                        .contains("chunked");
                    let body = if chunked {
                        read_chunked_body_bounded(&mut br, MAX_UPLOAD_BYTES + 1).await
                    } else if let Some(cl) = req.content_length {
                        if cl > MAX_UPLOAD_BYTES as u64 {
                            let mut raw = br.into_inner().inner;
                            let _ = write_simple_http_response(&mut raw, 413, "too large").await;
                            let _ = raw.shutdown().await;
                            return Ok(HandleOutcome::Done);
                        }
                        let mut buf = vec![0u8; cl as usize];
                        br.read_exact(&mut buf).await.map(|_| buf)
                    } else {
                        let mut buf = Vec::new();
                        (&mut br)
                            .take((MAX_UPLOAD_BYTES + 1) as u64)
                            .read_to_end(&mut buf)
                            .await
                            .map(|_| buf)
                    };
                    let mut raw = br.into_inner().inner;
                    let raw_body = match body {
                        Ok(b) => b,
                        Err(_) => {
                            let _ = write_simple_http_response(&mut raw, 400, "bad request").await;
                            let _ = raw.shutdown().await;
                            return Ok(HandleOutcome::Done);
                        }
                    };
                    if raw_body.len() > MAX_UPLOAD_BYTES {
                        let _ = write_simple_http_response(&mut raw, 413, "too large").await;
                        let _ = raw.shutdown().await;
                        return Ok(HandleOutcome::Done);
                    }
                    let payload = if poll {
                        match decode_upload_lines(&raw_body) {
                            Ok(p) => p,
                            Err(_) => {
                                let _ =
                                    write_simple_http_response(&mut raw, 400, "bad request").await;
                                let _ = raw.shutdown().await;
                                return Ok(HandleOutcome::Done);
                            }
                        }
                    } else {
                        raw_body
                    };
                    let (code, msg) = self.handle_push(token, seq, &payload).await;
                    let _ = write_simple_http_response(&mut raw, code, msg).await;
                    let _ = raw.shutdown().await;
                    return Ok(HandleOutcome::Done);
                }

                if poll {
                    let msg = if path == "/api/v1/upload" {
                        "missing token"
                    } else {
                        "bad request"
                    };
                    return self.reject_or_respond(br, replay_prefix, 400, msg).await;
                }

                // stream-one: tokenless POST full duplex
                let resp_hdr = "HTTP/1.1 200 OK\r\n\
Content-Type: application/octet-stream\r\n\
Transfer-Encoding: chunked\r\n\
Cache-Control: no-store\r\n\
Pragma: no-cache\r\n\
Connection: keep-alive\r\n\
X-Accel-Buffering: no\r\n\r\n";
                br.get_mut().inner.write_all(resp_hdr.as_bytes()).await?;
                br.get_mut().inner.flush().await?;
                let chunked = req
                    .transfer_encoding
                    .to_ascii_lowercase()
                    .contains("chunked");
                let stream = ChunkedBodyStream::new(br, chunked, req.content_length);
                Ok(HandleOutcome::StartTunnel {
                    stream: Box::new(stream),
                    early: None,
                })
            }
            _ => {
                self.reject_or_respond(br, replay_prefix, 400, "bad request")
                    .await
            }
        }
    }

    async fn ensure_session_capacity(&self) -> bool {
        let mut expired = Vec::new();
        let has_capacity = {
            let mut guard = self.sessions.lock().await;
            if guard.len() < self.max_sessions {
                true
            } else {
                let now = Instant::now();
                guard.retain(|_, s| {
                    let is_expired = s.meta.try_lock().is_ok_and(|m| {
                        m.closed
                            || (!m.active_pull
                                && now.duration_since(m.last_active) >= self.session_ttl)
                    });
                    if is_expired {
                        expired.push(s.clone());
                        false
                    } else {
                        true
                    }
                });
                guard.len() < self.max_sessions
            }
        };
        for s in expired {
            Self::shutdown_session(s).await;
        }
        has_capacity
    }

    async fn session_authorize<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        br: BufReader<PreBufferedStream<S>>,
        replay_prefix: Vec<u8>,
        early_payload: Option<Vec<u8>>,
    ) -> io::Result<HandleOutcome<S>> {
        if !self.ensure_session_capacity().await {
            let mut raw = br.into_inner().inner;
            let _ = write_simple_http_response(&mut raw, 503, "service unavailable").await;
            let _ = raw.shutdown().await;
            return Ok(HandleOutcome::Done);
        }

        let mut early_state = None;
        if let Some(payload) = early_payload
            && !payload.is_empty()
        {
            match process_early_client_payload(
                &self.early_params,
                &self.tables,
                &payload,
                &self.replay,
            )
            .await
            {
                Ok(st) => early_state = Some(st),
                Err(_) => {
                    return self
                        .reject_or_respond(br, replay_prefix, 404, "not found")
                        .await;
                }
            }
        }

        let mut tok_bytes = [0u8; 16];
        aws_rand::fill(&mut tok_bytes).map_err(|_| io::Error::other("token rng failed"))?;
        let token = B64_URL.encode(tok_bytes);

        let (c1, c2) = tokio::io::duplex(DUPLEX_BUF_SIZE);
        let (rx, tx) = tokio::io::split(c2);
        let sess = Arc::new(TunnelSession {
            pipe_rx: Mutex::new(rx),
            pipe_tx: Mutex::new(tx),
            meta: Mutex::new(SessionMeta {
                last_active: Instant::now(),
                uplink_closed: false,
                downlink_closed: false,
                closed: false,
                active_pull: false,
            }),
            upload_state: Mutex::new(UploadState { next_seq: 1 }),
            pull_state: Mutex::new(PullState {
                lease_seq: 0,
                cancel_tx: None,
                pending_downlink: Vec::new(),
            }),
            closed_notify: Notify::new(),
        });
        {
            let mut guard = self.sessions.lock().await;
            if guard.len() >= self.max_sessions {
                drop(guard);
                let mut raw = br.into_inner().inner;
                let _ = write_simple_http_response(&mut raw, 503, "service unavailable").await;
                let _ = raw.shutdown().await;
                return Ok(HandleOutcome::Done);
            }
            guard.insert(token.clone(), sess);
        }

        let mut body = format!("token={token}");
        if let Some(st) = &early_state
            && !st.response_payload.is_empty()
        {
            body.push_str("\ned=");
            body.push_str(&B64_URL.encode(&st.response_payload));
        }
        body.push_str("\ncap=");
        body.push_str(TUNNEL_UPLOAD_SEQ_CAP);
        let resp = format!(
            "HTTP/1.1 200 OK\r\n\
Content-Type: application/octet-stream\r\n\
Cache-Control: no-store\r\n\
Pragma: no-cache\r\n\
Content-Length: {}\r\n\
Connection: close\r\n\r\n{body}",
            body.len()
        );
        let mut raw = br.into_inner().inner;
        if let Err(e) = raw.write_all(resp.as_bytes()).await {
            self.session_close(&token).await;
            let _ = raw.shutdown().await;
            return Err(e);
        }
        let _ = raw.flush().await;
        let _ = raw.shutdown().await;

        Ok(HandleOutcome::StartTunnel {
            stream: Box::new(c1),
            early: early_state,
        })
    }

    async fn session_has(&self, token: &str) -> bool {
        self.sessions.lock().await.contains_key(token)
    }

    async fn session_get(&self, token: &str) -> Option<Arc<TunnelSession>> {
        let sess = self.sessions.lock().await.get(token).cloned()?;
        let mut meta = sess.meta.lock().await;
        if meta.closed {
            return None;
        }
        meta.last_active = Instant::now();
        drop(meta);
        Some(sess)
    }

    async fn session_close(&self, token: &str) {
        let removed = self.sessions.lock().await.remove(token);
        if let Some(sess) = removed {
            Self::shutdown_session(sess).await;
        }
    }

    async fn session_half_close_uplink(&self, token: &str) {
        let Some(sess) = self.session_get(token).await else {
            return;
        };
        let (close_write, remove) = {
            let mut meta = sess.meta.lock().await;
            let cw = !meta.uplink_closed;
            meta.uplink_closed = true;
            meta.last_active = Instant::now();
            (cw, meta.uplink_closed && meta.downlink_closed)
        };
        if close_write {
            let mut tx = sess.pipe_tx.lock().await;
            let _ = tx.shutdown().await;
        }
        if remove {
            self.sessions.lock().await.remove(token);
            Self::shutdown_session(sess).await;
        }
    }

    async fn session_half_close_downlink(&self, token: &str, sess: &Arc<TunnelSession>) {
        let remove = {
            let mut meta = sess.meta.lock().await;
            meta.downlink_closed = true;
            meta.last_active = Instant::now();
            meta.uplink_closed && meta.downlink_closed
        };
        if remove {
            self.sessions.lock().await.remove(token);
            Self::shutdown_session(sess.clone()).await;
        }
    }

    async fn handle_push(&self, token: &str, seq: u64, payload: &[u8]) -> (u16, &'static str) {
        let Some(sess) = self.session_get(token).await else {
            return (403, "forbidden");
        };
        let mut up = sess.upload_state.lock().await;
        {
            let mut meta = sess.meta.lock().await;
            if meta.closed {
                return (410, "gone");
            }
            meta.last_active = Instant::now();
        }
        if seq < up.next_seq {
            return (200, "");
        }
        if seq > up.next_seq {
            return (409, "sequence gap");
        }
        if !payload.is_empty() {
            let mut tx = sess.pipe_tx.lock().await;
            if timeout(Duration::from_secs(30), tx.write_all(payload))
                .await
                .is_err()
            {
                drop(tx);
                drop(up);
                self.session_close(token).await;
                return (410, "gone");
            }
            let _ = tx.flush().await;
        }
        up.next_seq += 1;
        (200, "")
    }

    async fn handle_pull<S: AsyncWrite + Unpin>(&self, raw: &mut S, token: &str, poll: bool) {
        let Some(sess) = self.session_get(token).await else {
            let _ = write_simple_http_response(raw, 403, "forbidden").await;
            return;
        };

        // 申请新的 pull 租约，并通知旧 pull 退出
        let (lease_seq, mut cancel_rx) = {
            let mut ps = sess.pull_state.lock().await;
            if let Some(old_tx) = ps.cancel_tx.take() {
                let _ = old_tx.send(true);
            }
            ps.lease_seq += 1;
            let (tx, rx) = watch::channel(false);
            ps.cancel_tx = Some(tx);
            (ps.lease_seq, rx)
        };
        {
            let mut meta = sess.meta.lock().await;
            meta.active_pull = true;
            meta.last_active = Instant::now();
        }

        let hdr = format!(
            "HTTP/1.1 200 OK\r\n\
Content-Type: application/octet-stream\r\n\
Transfer-Encoding: chunked\r\n\
Trailer: {TUNNEL_STREAM_EOF_HEADER}\r\n\
Cache-Control: no-store\r\n\
Pragma: no-cache\r\n\
Connection: keep-alive\r\n\
X-Accel-Buffering: no\r\n\r\n"
        );
        if raw.write_all(hdr.as_bytes()).await.is_err() || raw.flush().await.is_err() {
            self.end_pull(token, &sess, lease_seq).await;
            return;
        }

        let mut pipe_rx = sess.pipe_rx.lock().await;
        let mut end_bytes: Option<Vec<u8>> = Some(b"0\r\n\r\n".to_vec());
        let mut read_buf = vec![0u8; 32 * 1024];

        loop {
            if *cancel_rx.borrow() {
                break;
            }
            let pending = {
                let mut ps = sess.pull_state.lock().await;
                if ps.lease_seq != lease_seq {
                    break;
                }
                std::mem::take(&mut ps.pending_downlink)
            };
            let payload = if !pending.is_empty() {
                pending
            } else {
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => break,
                    _ = sess.closed_notify.notified() => {
                        end_bytes = Some(format!("0\r\n{TUNNEL_STREAM_EOF_HEADER}: 1\r\n\r\n").into_bytes());
                        break;
                    }
                    res = timeout(self.pull_read_timeout, pipe_rx.read(&mut read_buf)) => {
                        match res {
                            Ok(Ok(0)) => {
                                end_bytes = Some(format!("0\r\n{TUNNEL_STREAM_EOF_HEADER}: 1\r\n\r\n").into_bytes());
                                drop(pipe_rx);
                                self.session_half_close_downlink(token, &sess).await;
                                if let Some(end) = end_bytes {
                                    let _ = raw.write_all(&end).await;
                                    let _ = raw.flush().await;
                                }
                                self.end_pull(token, &sess, lease_seq).await;
                                return;
                            }
                            Ok(Ok(n)) => read_buf[..n].to_vec(),
                            Ok(Err(_)) => {
                                drop(pipe_rx);
                                self.session_close(token).await;
                                break;
                            }
                            Err(_) => {
                                if poll {
                                    end_bytes = Some(b"1\r\n\n\r\n0\r\n\r\n".to_vec());
                                }
                                break;
                            }
                        }
                    }
                }
            };

            let frame = if poll {
                let enc = B64_STD.encode(&payload);
                format!("{:x}\r\n{enc}\r\n1\r\n\n\r\n", enc.len()).into_bytes()
            } else {
                let mut f = format!("{:x}\r\n", payload.len()).into_bytes();
                f.extend_from_slice(&payload);
                f.extend_from_slice(b"\r\n");
                f
            };
            let write_ok = timeout(self.pull_read_timeout, async {
                raw.write_all(&frame).await?;
                raw.flush().await
            })
            .await
            .is_ok_and(|r| r.is_ok());
            if !write_ok {
                let mut ps = sess.pull_state.lock().await;
                if ps.lease_seq == lease_seq {
                    ps.pending_downlink = payload;
                }
                end_bytes = None;
                break;
            }
            {
                let mut meta = sess.meta.lock().await;
                meta.last_active = Instant::now();
            }
        }

        if let Some(end) = end_bytes {
            let _ = raw.write_all(&end).await;
            let _ = raw.flush().await;
        }
        self.end_pull(token, &sess, lease_seq).await;
    }

    async fn end_pull(&self, _token: &str, sess: &Arc<TunnelSession>, lease_seq: u64) {
        let mut ps = sess.pull_state.lock().await;
        if ps.lease_seq == lease_seq {
            ps.cancel_tx = None;
            let mut meta = sess.meta.lock().await;
            meta.active_pull = false;
            meta.last_active = Instant::now();
        }
    }

    async fn handle_ws<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>(
        &self,
        br: BufReader<PreBufferedStream<S>>,
        req: ParsedRequest,
        replay_prefix: Vec<u8>,
    ) -> io::Result<HandleOutcome<S>> {
        let (full_path, query) = parse_query_params(&req.target);
        let Some(path) = strip_path_root(&self.path_root, full_path) else {
            return self
                .reject_or_respond(br, replay_prefix, 404, "not found")
                .await;
        };
        if path != "/ws" {
            return self
                .reject_or_respond(br, replay_prefix, 404, "not found")
                .await;
        }
        if !req.method.eq_ignore_ascii_case("GET") || !req.is_ws_upgrade() {
            return self
                .reject_or_respond(br, replay_prefix, 400, "bad request")
                .await;
        }

        let auth_val = if !req.authorization.is_empty() {
            req.authorization.as_str()
        } else {
            query_get(&query, TUNNEL_AUTH_QUERY).unwrap_or("")
        };
        if let Some(auth) = &self.auth
            && !auth.verify(auth_val, TunnelMode::Ws, &req.method, path, now_unix_secs())
        {
            return self
                .reject_or_respond(br, replay_prefix, 404, "not found")
                .await;
        }

        let early_state = match query_get(&query, TUNNEL_EARLY_DATA_QUERY) {
            Some(v) if !v.trim().is_empty() => {
                let Ok(decoded) = B64_URL.decode(v.trim()) else {
                    return self
                        .reject_or_respond(br, replay_prefix, 400, "bad request")
                        .await;
                };
                match process_early_client_payload(
                    &self.early_params,
                    &self.tables,
                    &decoded,
                    &self.replay,
                )
                .await
                {
                    Ok(st) => Some(st),
                    Err(_) => {
                        return self
                            .reject_or_respond(br, replay_prefix, 404, "not found")
                            .await;
                    }
                }
            }
            _ => None,
        };

        let early_resp_hdr = early_state
            .as_ref()
            .filter(|st| !st.response_payload.is_empty())
            .map(|st| B64_URL.encode(&st.response_payload));

        let raw = br.into_inner().inner;
        let ws_raw = PreBufferedStream::new(raw, replay_prefix);
        let ws = accept_hdr_async(
            ws_raw,
            #[allow(clippy::result_large_err)]
            move |_req: &ServerWsRequest, mut resp: ServerWsResponse| {
                if let Some(val) = &early_resp_hdr
                    && let Ok(hv) = HeaderValue::from_str(val)
                {
                    resp.headers_mut().insert(TUNNEL_EARLY_DATA_HEADER, hv);
                }
                Ok(resp)
            },
        )
        .await
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ws upgrade failed: {e}"),
            )
        })?;

        Ok(HandleOutcome::StartTunnel {
            stream: Box::new(WsByteStream::new(ws)),
            early: early_state,
        })
    }
}

/// 客户端 HTTPMask 拨号选项。
#[derive(Clone)]
pub(crate) struct ClientTunnelOptions {
    pub(crate) mode: TunnelMode,
    pub(crate) server_address: String,
    pub(crate) host_override: Option<String>,
    pub(crate) path_root: String,
    pub(crate) tls_enabled: bool,
    pub(crate) tls_connector: Option<tokio_rustls::TlsConnector>,
    pub(crate) server_name: Option<String>,
    pub(crate) seed: String,
}

fn format_header_host(
    server_addr: &str,
    host_override: Option<&str>,
    tls: bool,
) -> (String, String) {
    let default_port = if tls { "443" } else { "80" };
    let (host, port) = if let Some(rest) = server_addr.strip_prefix('[')
        && let Some((h, p)) = rest.split_once(']')
    {
        (
            h.to_owned(),
            p.strip_prefix(':').unwrap_or(default_port).to_owned(),
        )
    } else if let Some((h, p)) = server_addr.rsplit_once(':') {
        (h.to_owned(), p.to_owned())
    } else {
        (server_addr.to_owned(), default_port.to_owned())
    };
    let (h_host, h_port) = if let Some(ov) = host_override.map(str::trim).filter(|s| !s.is_empty())
    {
        if let Some((oh, op)) = ov.rsplit_once(':')
            && !oh.contains(':')
        {
            (oh.to_owned(), op.to_owned())
        } else {
            (ov.to_owned(), port)
        }
    } else {
        (host, port)
    };
    let display = if h_host.contains(':') {
        format!("[{h_host}]")
    } else {
        h_host.clone()
    };
    let header_host = if h_port == default_port {
        display
    } else {
        format!("{display}:{h_port}")
    };
    (header_host, h_host)
}

async fn connect_raw_http<F, Fut>(
    dial: &F,
    opts: &ClientTunnelOptions,
) -> io::Result<Box<dyn crate::forward::AsyncStream>>
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = io::Result<Box<dyn crate::forward::AsyncStream>>>,
{
    let raw = dial().await?;
    if !opts.tls_enabled {
        return Ok(raw);
    }
    let Some(connector) = &opts.tls_connector else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "httpmask.tls=true 需要配置 security.type=tls",
        ));
    };
    let (_, sni_host) =
        format_header_host(&opts.server_address, opts.host_override.as_deref(), true);
    let sni_str = opts.server_name.as_deref().unwrap_or(&sni_host);
    let server_name = rustls::pki_types::ServerName::try_from(sni_str.to_owned())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
    let tls_stream = connector.connect(server_name, raw).await?;
    Ok(Box::new(tls_stream))
}

/// 客户端拨号 HTTPMask 隧道（`stream` / `poll` / `auto` / `ws`）。
pub(crate) async fn dial_tunnel<F, Fut>(
    opts: ClientTunnelOptions,
    dial: F,
    mut early: Option<&mut EarlyClientState>,
) -> io::Result<Box<dyn crate::forward::AsyncStream>>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = io::Result<Box<dyn crate::forward::AsyncStream>>>
        + Send
        + 'static,
{
    let dial = Arc::new(dial);
    match opts.mode {
        TunnelMode::Legacy => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "legacy mode does not use http tunnel",
        )),
        TunnelMode::Ws => dial_ws(opts, dial, early).await,
        TunnelMode::Stream => dial_split_tunnel(opts, dial, false, early).await,
        TunnelMode::Poll => dial_split_tunnel(opts, dial, true, early).await,
        TunnelMode::Auto => {
            match dial_split_tunnel(opts.clone(), dial.clone(), false, early.as_deref_mut()).await {
                Ok(s) => Ok(s),
                Err(stream_err) => {
                    dial_split_tunnel(opts, dial, true, early)
                        .await
                        .map_err(|poll_err| {
                            io::Error::new(
                                poll_err.kind(),
                                format!("auto tunnel failed: stream={stream_err}; poll={poll_err}"),
                            )
                        })
                }
            }
        }
    }
}

async fn dial_ws<F, Fut>(
    opts: ClientTunnelOptions,
    dial: Arc<F>,
    early: Option<&mut EarlyClientState>,
) -> io::Result<Box<dyn crate::forward::AsyncStream>>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = io::Result<Box<dyn crate::forward::AsyncStream>>>
        + Send
        + 'static,
{
    let stream = connect_raw_http(dial.as_ref(), &opts).await?;
    let (header_host, _) = format_header_host(
        &opts.server_address,
        opts.host_override.as_deref(),
        opts.tls_enabled,
    );
    let scheme = if opts.tls_enabled { "wss" } else { "ws" };
    let path = join_path_root(&opts.path_root, "/ws");
    let mut query_parts = Vec::new();
    if let Some(st) = &early
        && !st.request_payload.is_empty()
    {
        query_parts.push(format!(
            "{TUNNEL_EARLY_DATA_QUERY}={}",
            B64_URL.encode(&st.request_payload)
        ));
    }
    let auth_token =
        TunnelAuth::new(&opts.seed).map(|a| a.token(TunnelMode::Ws, "GET", "/ws", now_unix_secs()));
    if let Some(tok) = &auth_token {
        query_parts.push(format!("{TUNNEL_AUTH_QUERY}={tok}"));
    }
    let uri = if query_parts.is_empty() {
        format!("{scheme}://{header_host}{path}")
    } else {
        format!("{scheme}://{header_host}{path}?{}", query_parts.join("&"))
    };
    let mut ws_key = [0u8; 16];
    let _ = aws_rand::fill(&mut ws_key);
    let mut builder = WsRequest::builder()
        .uri(&uri)
        .header("Host", &header_host)
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", B64_STD.encode(ws_key))
        .header("X-Sudoku-Tunnel", "ws")
        .header("X-Sudoku-Version", "1");
    if let Some(tok) = &auth_token {
        builder = builder.header("Authorization", format!("Bearer {tok}"));
    }
    let req = builder
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let (ws, resp) = client_async(req, stream).await.map_err(|e| {
        io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("ws dial failed: {e}"),
        )
    })?;
    if let Some(st) = early
        && let Some(hv) = resp.headers().get(TUNNEL_EARLY_DATA_HEADER)
        && let Ok(val) = hv.to_str()
        && let Ok(decoded) = B64_URL.decode(val.trim())
    {
        st.process_response(&decoded).await?;
    }
    Ok(Box::new(WsByteStream::new(ws)))
}

struct SplitTunnelStream {
    inner: tokio::io::DuplexStream,
    cancel: CancellationToken,
    pull_abort: AbortHandle,
    push_abort: AbortHandle,
}

impl Drop for SplitTunnelStream {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.pull_abort.abort();
        self.push_abort.abort();
    }
}

impl AsyncRead for SplitTunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SplitTunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn dial_split_tunnel<F, Fut>(
    opts: ClientTunnelOptions,
    dial: Arc<F>,
    poll: bool,
    early: Option<&mut EarlyClientState>,
) -> io::Result<Box<dyn crate::forward::AsyncStream>>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = io::Result<Box<dyn crate::forward::AsyncStream>>>
        + Send
        + 'static,
{
    let (header_host, _) = format_header_host(
        &opts.server_address,
        opts.host_override.as_deref(),
        opts.tls_enabled,
    );
    let mode_str = if poll { "poll" } else { "stream" };
    let mut auth_path = join_path_root(&opts.path_root, "/session");
    if let Some(st) = &early
        && !st.request_payload.is_empty()
    {
        auth_path.push_str("?ed=");
        auth_path.push_str(&B64_URL.encode(&st.request_payload));
    }

    let mut conn = connect_raw_http(dial.as_ref(), &opts).await?;
    let req = format!(
        "GET {auth_path} HTTP/1.1\r\n\
Host: {header_host}\r\n\
User-Agent: {}\r\n\
Accept: application/octet-stream\r\n\
Connection: close\r\n\
Cache-Control: no-cache\r\n\
X-Sudoku-Tunnel: {mode_str}\r\n\r\n",
        USER_AGENTS[0]
    );
    conn.write_all(req.as_bytes()).await?;
    conn.flush().await?;
    let mut resp_bytes = Vec::new();
    timeout(SPLIT_IO_TIMEOUT, async {
        (&mut conn)
            .take((MAX_AUTHORIZE_RESP_BYTES + 1) as u64)
            .read_to_end(&mut resp_bytes)
            .await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "authorize response timeout"))??;
    if resp_bytes.len() > MAX_AUTHORIZE_RESP_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "authorize response too large",
        ));
    }
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    let Some((hdr, body)) = resp_str.split_once("\r\n\r\n") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid authorize response",
        ));
    };
    if !hdr.starts_with("HTTP/1.1 200") && !hdr.starts_with("HTTP/1.0 200") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("authorize failed: {}", hdr.lines().next().unwrap_or("")),
        ));
    }
    let mut token = String::new();
    let mut early_resp = None;
    let mut has_cap = false;
    for line in body.lines() {
        let l = line.trim();
        if let Some(t) = l.strip_prefix("token=") {
            token = t.trim().to_owned();
        } else if let Some(ed) = l.strip_prefix("ed=") {
            early_resp = Some(
                B64_URL
                    .decode(ed.trim())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad early ed"))?,
            );
        } else if let Some(cap) = l.strip_prefix("cap=") {
            has_cap = cap.trim() == TUNNEL_UPLOAD_SEQ_CAP;
        }
    }
    if token.is_empty() || !has_cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing token or upload-seq capability",
        ));
    }
    if let Some(st) = early
        && let Some(ed) = early_resp
    {
        st.process_response(&ed).await?;
    }

    let (client_io, pipe_io) = tokio::io::duplex(DUPLEX_BUF_SIZE);
    let (mut pipe_rx, mut pipe_tx) = tokio::io::split(pipe_io);
    let cancel = CancellationToken::new();
    let pull_cancel = cancel.clone();
    let pull_opts = opts.clone();
    let pull_dial = dial.clone();
    let pull_host = header_host.clone();
    let pull_token = token.clone();
    let pull_path = join_path_root(&opts.path_root, &format!("/stream?token={pull_token}"));

    // Pull task
    let pull_handle = tokio::spawn(async move {
        let mut backoff = Duration::from_millis(10);
        'outer: loop {
            if pull_cancel.is_cancelled() {
                break;
            }
            let conn = tokio::select! {
                _ = pull_cancel.cancelled() => break 'outer,
                res = connect_raw_http(pull_dial.as_ref(), &pull_opts) => match res {
                    Ok(c) => c,
                    Err(_) => break 'outer,
                },
            };
            let mut conn = conn;
            let req = format!(
                "GET {pull_path} HTTP/1.1\r\n\
Host: {pull_host}\r\n\
User-Agent: {}\r\n\
Accept: application/octet-stream\r\n\
Connection: close\r\n\
Cache-Control: no-cache\r\n\
X-Sudoku-Tunnel: {mode_str}\r\n\r\n",
                USER_AGENTS[0]
            );
            if conn.write_all(req.as_bytes()).await.is_err() || conn.flush().await.is_err() {
                break;
            }
            let mut br = BufReader::new(conn);
            let mut hdr_line = Vec::new();
            let mut status_ok = false;
            let mut first_line = true;
            loop {
                hdr_line.clear();
                match timeout(
                    SPLIT_IO_TIMEOUT,
                    read_bounded_line(&mut br, &mut hdr_line, MAX_HTTP_HEADER_BYTES),
                )
                .await
                {
                    Ok(Ok(0)) => break 'outer,
                    Ok(Ok(_)) => {
                        if first_line {
                            first_line = false;
                            let s = String::from_utf8_lossy(&hdr_line);
                            status_ok =
                                s.starts_with("HTTP/1.1 200") || s.starts_with("HTTP/1.0 200");
                        }
                        if hdr_line == b"\r\n" || hdr_line == b"\n" {
                            break;
                        }
                    }
                    _ => break 'outer,
                }
            }
            if !status_ok {
                break;
            }
            let mut saw_eof_trailer = false;
            let mut got_data = false;
            loop {
                hdr_line.clear();
                let line_res = tokio::select! {
                    _ = pull_cancel.cancelled() => break 'outer,
                    res = timeout(SPLIT_IO_TIMEOUT, read_bounded_line(&mut br, &mut hdr_line, 256)) => res,
                };
                match line_res {
                    Ok(Ok(0)) => break,
                    Ok(Ok(_)) => {
                        let s = String::from_utf8_lossy(&hdr_line);
                        let sz = s.trim().split(';').next().unwrap_or("").trim();
                        let Ok(len) = usize::from_str_radix(sz, 16) else {
                            break 'outer;
                        };
                        if len == 0 {
                            loop {
                                hdr_line.clear();
                                match timeout(
                                    SPLIT_IO_TIMEOUT,
                                    read_bounded_line(&mut br, &mut hdr_line, 4096),
                                )
                                .await
                                {
                                    Ok(Ok(0)) => break,
                                    Ok(Ok(_)) => {
                                        let t = String::from_utf8_lossy(&hdr_line);
                                        if t.to_ascii_lowercase().starts_with(
                                            &TUNNEL_STREAM_EOF_HEADER.to_ascii_lowercase(),
                                        ) {
                                            saw_eof_trailer = true;
                                        }
                                        if hdr_line == b"\r\n" || hdr_line == b"\n" {
                                            break;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            break;
                        }
                        if len > MAX_CHUNK_BYTES {
                            break 'outer;
                        }
                        let mut data = vec![0u8; len];
                        let body_res = tokio::select! {
                            _ = pull_cancel.cancelled() => break 'outer,
                            res = timeout(SPLIT_IO_TIMEOUT, async {
                                br.read_exact(&mut data).await?;
                                let mut crlf = [0u8; 2];
                                br.read_exact(&mut crlf).await
                            }) => res,
                        };
                        if !matches!(body_res, Ok(Ok(_))) {
                            break 'outer;
                        }
                        let decoded = if poll {
                            match decode_upload_lines(&data) {
                                Ok(d) => d,
                                Err(_) => break 'outer,
                            }
                        } else {
                            data
                        };
                        if !decoded.is_empty() {
                            got_data = true;
                            if pipe_tx.write_all(&decoded).await.is_err()
                                || pipe_tx.flush().await.is_err()
                            {
                                break 'outer;
                            }
                        }
                    }
                    _ => break 'outer,
                }
            }
            if saw_eof_trailer {
                break;
            }
            if got_data {
                backoff = Duration::from_millis(10);
            } else {
                tokio::select! {
                    _ = pull_cancel.cancelled() => break 'outer,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_millis(250));
            }
        }
        let _ = pipe_tx.shutdown().await;
    });

    // Push task
    let push_cancel = cancel.clone();
    let push_path_base = join_path_root(&opts.path_root, "/api/v1/upload");
    let push_handle = tokio::spawn(async move {
        let mut seq = 1u64;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let read_res = tokio::select! {
                _ = push_cancel.cancelled() => break,
                res = pipe_rx.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    if let Ok(mut conn) = connect_raw_http(dial.as_ref(), &opts).await {
                        let req = format!(
                            "POST {push_path_base}?token={token}&fin=1 HTTP/1.1\r\n\
Host: {header_host}\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\
X-Sudoku-Tunnel: {mode_str}\r\n\r\n"
                        );
                        let _ = conn.write_all(req.as_bytes()).await;
                        let _ = conn.flush().await;
                        let mut discard = [0u8; 256];
                        let _ = conn.read(&mut discard).await;
                    }
                    break;
                }
                Ok(n) => {
                    let body = if poll {
                        let mut line = B64_STD.encode(&buf[..n]).into_bytes();
                        line.push(b'\n');
                        line
                    } else {
                        buf[..n].to_vec()
                    };
                    let Ok(mut conn) = connect_raw_http(dial.as_ref(), &opts).await else {
                        break;
                    };
                    let req = format!(
                        "POST {push_path_base}?seq={seq}&token={token} HTTP/1.1\r\n\
Host: {header_host}\r\n\
Content-Type: application/octet-stream\r\n\
Content-Length: {}\r\n\
Connection: close\r\n\
X-Sudoku-Tunnel: {mode_str}\r\n\r\n",
                        body.len()
                    );
                    if conn.write_all(req.as_bytes()).await.is_err()
                        || conn.write_all(&body).await.is_err()
                        || conn.flush().await.is_err()
                    {
                        break;
                    }
                    let mut resp = [0u8; 512];
                    match timeout(SPLIT_IO_TIMEOUT, conn.read(&mut resp)).await {
                        Ok(Ok(m)) if m > 0 => {
                            let s = String::from_utf8_lossy(&resp[..m]);
                            if !s.starts_with("HTTP/1.1 200") && !s.starts_with("HTTP/1.0 200") {
                                break;
                            }
                        }
                        _ => break,
                    }
                    seq += 1;
                }
                Err(_) => break,
            }
        }
    });

    Ok(Box::new(SplitTunnelStream {
        inner: client_io,
        cancel,
        pull_abort: pull_handle.abort_handle(),
        push_abort: push_handle.abort_handle(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_hmac_auth_accepts_valid_and_rejects_skew_or_tamper() {
        let auth = TunnelAuth::new("test-seed").unwrap();
        let now = 1_700_000_000i64;
        let tok = auth.token(TunnelMode::Ws, "GET", "/ws", now);
        assert!(auth.verify(&tok, TunnelMode::Ws, "GET", "/ws", now));
        assert!(auth.verify(
            &format!("Bearer {tok}"),
            TunnelMode::Ws,
            "GET",
            "/ws",
            now + 60
        ));
        assert!(!auth.verify(&tok, TunnelMode::Ws, "GET", "/ws", now + 61));
        assert!(!auth.verify(&tok, TunnelMode::Ws, "GET", "/other", now));
        assert!(!auth.verify(&tok, TunnelMode::Ws, "POST", "/ws", now));
        let other = TunnelAuth::new("wrong-seed").unwrap();
        assert!(!other.verify(&tok, TunnelMode::Ws, "GET", "/ws", now));
    }

    #[test]
    fn path_root_helpers() {
        assert_eq!(normalize_path_root("  /cdn1/ "), "/cdn1");
        assert_eq!(normalize_path_root("a/b"), "");
        assert_eq!(join_path_root("cdn1", "/session"), "/cdn1/session");
        assert_eq!(strip_path_root("cdn1", "/cdn1/ws"), Some("/ws"));
        assert_eq!(strip_path_root("cdn1", "/other/ws"), None);
    }

    #[tokio::test]
    async fn tunnel_server_enforces_max_sessions_503_and_stops_reaper_on_cancel() {
        let shutdown = CancellationToken::new();
        let tracker = crate::forward::TaskTracker::new();
        let srv = TunnelServer::new_with_lifecycle(
            TunnelMode::Stream,
            String::new(),
            "test-seed".to_owned(),
            HandshakeParams {
                seed: "test-seed".to_owned(),
                method: super::super::record::AeadMethod::ChaCha20Poly1305,
                padding_min: 0,
                padding_max: 0,
                pure_downlink: true,
            },
            Vec::new(),
            ReplayCache::new(),
            false,
            shutdown.clone(),
            Some(tracker.clone()),
            1,
        );

        let req = b"GET /session HTTP/1.1\r\nHost: localhost\r\nX-Sudoku-Tunnel: stream\r\n\r\n";

        // 第 1 个会话允许创建
        let (mut c1, s1) = tokio::io::duplex(4096);
        let h1 = tokio::spawn(async move {
            c1.write_all(req).await.unwrap();
            let mut out = Vec::new();
            c1.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        });
        let outcome1 = srv.handle_conn(s1).await.unwrap();
        assert!(matches!(outcome1, HandleOutcome::StartTunnel { .. }));
        let resp1 = h1.await.unwrap();
        assert!(resp1.starts_with("HTTP/1.1 200 OK"), "got: {resp1}");

        // 第 2 个会话超出 max_sessions=1，应返回 503 Service Unavailable
        let (mut c2, s2) = tokio::io::duplex(4096);
        let h2 = tokio::spawn(async move {
            c2.write_all(req).await.unwrap();
            let mut out = Vec::new();
            c2.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        });
        let outcome2 = srv.handle_conn(s2).await.unwrap();
        assert!(matches!(outcome2, HandleOutcome::Done));
        let resp2 = h2.await.unwrap();
        assert!(
            resp2.starts_with("HTTP/1.1 503 Service Unavailable"),
            "got: {resp2}"
        );

        // 取消 shutdown 后 reaper 任务应立即退出
        tracker.close();
        shutdown.cancel();
        timeout(Duration::from_secs(2), tracker.wait())
            .await
            .expect("reaper task did not exit on cancellation");
    }
}
