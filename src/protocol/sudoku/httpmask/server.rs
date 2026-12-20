//! 跨 TCP 连接共享的 HTTPMask 隧道服务端（`stream` / `poll` / `auto` / `ws`）。

use std::{
    collections::HashMap,
    io,
    sync::Arc,
    time::{Duration, Instant},
};

use aws_lc_rs::rand as aws_rand;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{Mutex, Notify, watch},
    time::timeout,
};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        handshake::server::{Request as ServerWsRequest, Response as ServerWsResponse},
        http::HeaderValue,
    },
};
use tokio_util::sync::CancellationToken;

use super::{
    ALLOWED_PATHS, DEFAULT_PULL_TIMEOUT, DEFAULT_SESSION_TTL, DUPLEX_BUF_SIZE, MAX_UPLOAD_BYTES,
    ParsedRequest, TUNNEL_AUTH_QUERY, TUNNEL_EARLY_DATA_HEADER, TUNNEL_EARLY_DATA_QUERY,
    TUNNEL_HEADER_READ_TIMEOUT, TUNNEL_STREAM_EOF_HEADER, TUNNEL_UPLOAD_SEQ_CAP,
    TUNNEL_UPLOAD_SEQ_QUERY, TunnelMode,
    auth::TunnelAuth,
    decode_upload_lines,
    legacy::looks_like_http_request_start,
    normalize_path_root, now_unix_secs, parse_chunk_size_line, parse_query_params, query_get,
    read_bounded_line, read_http_request_bytes,
    streams::{ChunkedBodyStream, PreBufferedStream, WsByteStream},
    strip_path_root,
};
use crate::protocol::sudoku::{
    kip::{EarlyServerState, HandshakeParams, ReplayCache, process_early_client_payload},
    table::Table,
};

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

async fn respond_and_close<S: AsyncWrite + Unpin>(
    mut raw: S,
    code: u16,
    body: &str,
) -> io::Result<HandleOutcome<S>> {
    let _ = write_simple_http_response(&mut raw, code, body).await;
    let _ = raw.shutdown().await;
    Ok(HandleOutcome::Done)
}

fn pass_through<S>(raw: S, prefix: Vec<u8>, rejected: bool) -> HandleOutcome<S> {
    HandleOutcome::PassThrough {
        stream: PreBufferedStream::new(raw, prefix.clone()),
        recorded: prefix,
        rejected,
    }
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
        let Some(size) = parse_chunk_size_line(&line)? else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"));
        };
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
        handshake: &mut Option<crate::admission::HandshakePermits>,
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
            _ if got > 0 => return Ok(pass_through(raw, first[..got].to_vec(), false)),
            Ok(Ok(())) => return Ok(HandleOutcome::Done),
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "httpmask header timeout",
                ));
            }
        }

        if !looks_like_http_request_start(&first) {
            return Ok(pass_through(raw, first.to_vec(), false));
        }

        let mut br = BufReader::new(PreBufferedStream::new(raw, first.to_vec()));
        let (req, replay_prefix) =
            match timeout(TUNNEL_HEADER_READ_TIMEOUT, read_http_request_bytes(&mut br)).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(unparsed)) => {
                    return Ok(pass_through(br.into_inner().inner, unparsed, false));
                }
                Err(_) => return Ok(HandleOutcome::Done),
            };

        let mut tunnel_hdr = req.tunnel.trim().to_ascii_lowercase();
        if req.is_ws_upgrade() {
            tunnel_hdr = "ws".to_owned();
        }
        if tunnel_hdr.is_empty() {
            return Ok(pass_through(br.into_inner().inner, replay_prefix, false));
        }

        match tunnel_hdr.as_str() {
            "stream" if matches!(self.mode, TunnelMode::Stream | TunnelMode::Auto) => {
                self.handle_session(br, req, replay_prefix, false, handshake)
                    .await
            }
            "poll" if matches!(self.mode, TunnelMode::Poll | TunnelMode::Auto) => {
                self.handle_session(br, req, replay_prefix, true, handshake)
                    .await
            }
            "ws" if matches!(self.mode, TunnelMode::Ws | TunnelMode::Auto) => {
                self.handle_ws(br, req, replay_prefix, handshake).await
            }
            _ => {
                self.reject_or_respond(br, replay_prefix, 404, "not found")
                    .await
            }
        }
    }

    async fn reject_or_respond<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        br: BufReader<PreBufferedStream<S>>,
        replay_prefix: Vec<u8>,
        code: u16,
        body: &str,
    ) -> io::Result<HandleOutcome<S>> {
        let raw = br.into_inner().inner;
        if self.pass_through_on_reject {
            Ok(pass_through(raw, replay_prefix, true))
        } else {
            respond_and_close(raw, code, body).await
        }
    }

    async fn handle_session<S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static>(
        &self,
        mut br: BufReader<PreBufferedStream<S>>,
        req: ParsedRequest,
        replay_prefix: Vec<u8>,
        poll: bool,
        handshake: &mut Option<crate::admission::HandshakePermits>,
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
                let session_exists = self.session_has(token).await;
                if self.pass_through_on_reject && !session_exists {
                    return self
                        .reject_or_respond(br, replay_prefix, 404, "not found")
                        .await;
                }
                if session_exists {
                    drop(handshake.take());
                }
                let mut raw = br.into_inner().inner;
                self.handle_pull(&mut raw, token, poll).await;
                let _ = raw.shutdown().await;
                Ok(HandleOutcome::Done)
            }
            "POST" => {
                if path == "/api/v1/upload" && !token.is_empty() {
                    let session_exists = self.session_has(token).await;
                    if self.pass_through_on_reject && !session_exists {
                        return self
                            .reject_or_respond(br, replay_prefix, 404, "not found")
                            .await;
                    }
                    if session_exists {
                        drop(handshake.take());
                    }
                    if query_get(&query, "close") == Some("1") {
                        self.session_close(token).await;
                        return respond_and_close(br.into_inner().inner, 200, "").await;
                    }
                    if query_get(&query, "fin") == Some("1") {
                        self.session_half_close_uplink(token).await;
                        return respond_and_close(br.into_inner().inner, 200, "").await;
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
                            return respond_and_close(br.into_inner().inner, 413, "too large")
                                .await;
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
                    let raw = br.into_inner().inner;
                    let raw_body = match body {
                        Ok(raw_body) => raw_body,
                        Err(err)
                            if err.kind() == io::ErrorKind::InvalidData
                                && err.to_string().contains("too large") =>
                        {
                            return respond_and_close(raw, 413, "too large").await;
                        }
                        Err(_) => return respond_and_close(raw, 400, "bad request").await,
                    };
                    if raw_body.len() > MAX_UPLOAD_BYTES {
                        return respond_and_close(raw, 413, "too large").await;
                    }
                    let payload = if poll {
                        match decode_upload_lines(&raw_body) {
                            Ok(p) => p,
                            Err(_) => return respond_and_close(raw, 400, "bad request").await,
                        }
                    } else {
                        raw_body
                    };
                    let (code, msg) = self.handle_push(token, seq, &payload).await;
                    return respond_and_close(raw, code, msg).await;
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
            return respond_and_close(br.into_inner().inner, 503, "service unavailable").await;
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
                return respond_and_close(br.into_inner().inner, 503, "service unavailable").await;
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
        handshake: &mut Option<crate::admission::HandshakePermits>,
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

        drop(handshake.take());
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

#[cfg(test)]
mod tests {
    use super::*;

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
                method: crate::protocol::sudoku::record::AeadMethod::ChaCha20Poly1305,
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
        let outcome1 = srv.handle_conn(s1, &mut None).await.unwrap();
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
        let outcome2 = srv.handle_conn(s2, &mut None).await.unwrap();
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

    #[tokio::test]
    async fn stream_releases_handshake_before_handle_pull_blocks() {
        let shutdown = CancellationToken::new();
        let srv = TunnelServer::new_with_lifecycle(
            TunnelMode::Stream,
            String::new(),
            "test-seed".to_owned(),
            HandshakeParams {
                seed: "test-seed".to_owned(),
                method: crate::protocol::sudoku::record::AeadMethod::ChaCha20Poly1305,
                padding_min: 0,
                padding_max: 0,
                pure_downlink: true,
            },
            Vec::new(),
            ReplayCache::new(),
            false,
            shutdown,
            None,
            4,
        );

        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        let mut handshake = Some(crate::admission::HandshakePermits::new(
            sem.acquire_owned().await.unwrap(),
            None,
        ));

        let (mut c1, s1) = tokio::io::duplex(4096);
        let req = b"GET /session HTTP/1.1\r\nHost: localhost\r\nX-Sudoku-Tunnel: stream\r\n\r\n";
        let client1 = tokio::spawn(async move {
            c1.write_all(req).await.unwrap();
            let mut out = Vec::new();
            c1.read_to_end(&mut out).await.unwrap();
            String::from_utf8_lossy(&out).into_owned()
        });
        let outcome = srv.handle_conn(s1, &mut handshake).await.unwrap();
        let HandleOutcome::StartTunnel { stream, .. } = outcome else {
            panic!("expected StartTunnel");
        };
        assert!(handshake.is_some(), "session authorize must keep handshake");
        let resp = client1.await.unwrap();
        let token = resp
            .lines()
            .find_map(|line| line.strip_prefix("token="))
            .expect("session token")
            .to_owned();

        let (mut c2, s2) = tokio::io::duplex(4096);
        let stream_req = format!(
            "GET /stream?token={token} HTTP/1.1\r\nHost: localhost\r\nX-Sudoku-Tunnel: stream\r\n\r\n"
        );
        c2.write_all(stream_req.as_bytes()).await.unwrap();
        let res = timeout(
            Duration::from_millis(100),
            srv.handle_conn(s2, &mut handshake),
        )
        .await;
        assert!(res.is_err(), "handle_pull should still be blocking");
        assert!(
            handshake.is_none(),
            "handshake must be released before handle_pull"
        );
        drop(c2);
        drop(stream);
    }
}
