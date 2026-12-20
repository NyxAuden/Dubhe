//! 客户端 HTTPMask 拨号器（`stream` / `poll` / `auto` / `ws`）。

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use aws_lc_rs::rand as aws_rand;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    task::AbortHandle,
    time::timeout,
};
use tokio_tungstenite::{client_async, tungstenite::handshake::client::Request as WsRequest};
use tokio_util::sync::CancellationToken;

use super::{
    DUPLEX_BUF_SIZE, MAX_AUTHORIZE_RESP_BYTES, MAX_CHUNK_BYTES, MAX_HTTP_HEADER_BYTES,
    SPLIT_IO_TIMEOUT, TUNNEL_AUTH_QUERY, TUNNEL_EARLY_DATA_HEADER, TUNNEL_EARLY_DATA_QUERY,
    TUNNEL_STREAM_EOF_HEADER, TUNNEL_UPLOAD_SEQ_CAP, TunnelMode, USER_AGENTS, auth::TunnelAuth,
    decode_upload_lines, join_path_root, now_unix_secs, parse_chunk_size_line, read_bounded_line,
    streams::WsByteStream,
};
use crate::protocol::sudoku::kip::EarlyClientState;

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
                        let Ok(Some(len)) = parse_chunk_size_line(&hdr_line) else {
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
