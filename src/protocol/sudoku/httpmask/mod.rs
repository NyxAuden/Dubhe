//! Sudoku HTTPMask：`legacy` 头部伪装与完整 `stream` / `poll` / `auto` / `ws` 隧道。

use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64_STD};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};

use super::ed25519::hex_decode;

pub(crate) mod auth;
pub(crate) mod client;
pub(crate) mod legacy;
pub(crate) mod server;
pub(crate) mod streams;

pub(crate) use client::{ClientTunnelOptions, dial_tunnel};
pub(crate) use legacy::{
    consume_legacy_header, looks_like_http_request_start, write_random_request_header,
};
pub(crate) use server::{HandleOutcome, TunnelServer};
pub(crate) use streams::PreBufferedStream;

pub(super) const TUNNEL_EARLY_DATA_QUERY: &str = "ed";
pub(super) const TUNNEL_EARLY_DATA_HEADER: &str = "X-Sudoku-Early";
pub(super) const TUNNEL_STREAM_EOF_HEADER: &str = "X-Sudoku-Stream-EOF";
pub(super) const TUNNEL_UPLOAD_SEQ_QUERY: &str = "seq";
pub(super) const TUNNEL_UPLOAD_SEQ_CAP: &str = "upload-seq";
pub(super) const TUNNEL_AUTH_QUERY: &str = "auth";
pub(super) const TUNNEL_AUTH_BEARER_PREFIX: &str = "Bearer ";
pub(super) const TUNNEL_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
pub(super) const MAX_UPLOAD_BYTES: usize = 1 << 20;
pub(super) const MAX_AUTHORIZE_RESP_BYTES: usize = 64 * 1024;
pub(super) const MAX_CHUNK_BYTES: usize = 1 << 20;
pub(crate) const DEFAULT_MAX_SESSIONS: usize = 1024;
pub(super) const SPLIT_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const DEFAULT_PULL_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(120);
pub(super) const AUTH_SKEW_SECS: i64 = 60;
pub(super) const DUPLEX_BUF_SIZE: usize = 256 * 1024;

pub(super) const ALLOWED_PATHS: &[&str] = &[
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

pub(super) const USER_AGENTS: &[&str] = &[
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

pub(super) fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(super) async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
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

/// 解析 HTTP chunked 长度行：空行返回 `Ok(None)`，合法十六进制长度（忽略 `;ext`）返回 `Ok(Some(len))`。
pub(super) fn parse_chunk_size_line(line: &[u8]) -> io::Result<Option<usize>> {
    let s = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk size utf8"))?
        .trim();
    if s.is_empty() {
        return Ok(None);
    }
    let size_hex = s.split(';').next().unwrap_or(s).trim();
    let size = usize::from_str_radix(size_hex, 16)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
    Ok(Some(size))
}

pub(super) fn decode_upload_lines(encoded: &[u8]) -> io::Result<Vec<u8>> {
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

pub(super) struct ParsedRequest {
    pub(super) method: String,
    pub(super) target: String,
    pub(super) tunnel: String,
    pub(super) upgrade: String,
    pub(super) connection: String,
    pub(super) authorization: String,
    pub(super) transfer_encoding: String,
    pub(super) content_length: Option<u64>,
}

impl ParsedRequest {
    pub(super) fn is_ws_upgrade(&self) -> bool {
        self.upgrade.eq_ignore_ascii_case("websocket")
            && self
                .connection
                .split(',')
                .any(|p| p.trim().eq_ignore_ascii_case("upgrade"))
    }
}

pub(super) fn parse_query_params(target: &str) -> (&str, Vec<(String, String)>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let pairs = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            (percent_decode(k), percent_decode(v))
        })
        .collect();
    (path, pairs)
}

pub(super) fn query_get<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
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
                if let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 3])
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

pub(super) fn parse_request_header(header_bytes: &[u8]) -> io::Result<ParsedRequest> {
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
        let val = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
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

pub(super) async fn read_http_request_bytes<S: AsyncRead + Unpin>(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_root_helpers() {
        assert_eq!(normalize_path_root("  /cdn1/ "), "/cdn1");
        assert_eq!(normalize_path_root("a/b"), "");
        assert_eq!(join_path_root("cdn1", "/session"), "/cdn1/session");
        assert_eq!(strip_path_root("cdn1", "/cdn1/ws"), Some("/ws"));
        assert_eq!(strip_path_root("cdn1", "/other/ws"), None);
    }
}
