//! Legacy HTTP/1.1 伪装请求头生成与消费。

use std::io;

use aws_lc_rs::rand as aws_rand;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64_STD};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

use super::{ALLOWED_PATHS, MAX_HTTP_HEADER_BYTES, USER_AGENTS, join_path_root, read_bounded_line};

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
