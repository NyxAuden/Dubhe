//! Hysteria2 未认证请求的伪装响应（`string` / `file` / `proxy`）。
//!
//! `proxy` 类型把未认证的 HTTP/3 请求经 HTTP/1.1 反向代理到上游 HTTP/HTTPS
//! 站点，供主动探测与浏览器访问呈现与目标站点一致的响应，同时保持边界受限
//! （请求/响应头和体均有硬上限，绝不回显内部错误细节）。

use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::Semaphore,
    time::{Instant, sleep_until, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::MasqueradeProxyUrl,
    forward::Context,
    session::{Host, Target},
};

use super::{H3Connection, H3RequestStream, invalid};

/// 单个伪装文件或反代响应体的上限（4 MiB）。
const MAX_MASQUERADE_BODY: usize = 4 * 1024 * 1024;
/// 反代响应头上限（32 KiB）。
const MAX_RESPONSE_HEADER_BYTES: usize = 32 * 1024;
/// 反代响应头条目上限。
const MAX_RESPONSE_HEADERS: usize = 128;
/// 转发到上游的客户端请求头数量与总字节上限。
const MAX_FORWARDED_REQUEST_HEADERS: usize = 64;
const MAX_FORWARDED_REQUEST_HEADER_BYTES: usize = 16 * 1024;
/// 单次伪装请求处理总超时。
const MASQUERADE_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// 伪装连接空闲超时（覆盖 QUIC keepalive 防止未认证连接永久驻留）。
const MASQUERADE_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// 单条伪装连接的最大总存活时长与最大请求数。
const MAX_MASQUERADE_CONN_LIFETIME: Duration = Duration::from_secs(30);
const MAX_MASQUERADE_REQUESTS: usize = 32;
/// 单个 `masquerade.proxy` 后端允许的并发上游拨号上限。
pub(crate) const MAX_MASQUERADE_UPSTREAM_CONCURRENCY: usize = 32;

/// 预构造的 `masquerade.proxy` 上游目标。
#[derive(Clone)]
pub(crate) struct ProxyBackend {
    pub url: MasqueradeProxyUrl,
    pub rewrite_host: bool,
    pub tls: Option<(
        tokio_rustls::TlsConnector,
        rustls::pki_types::ServerName<'static>,
    )>,
    pub permits: Arc<Semaphore>,
    pub api_listen: Option<SocketAddr>,
}

impl std::fmt::Debug for ProxyBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyBackend")
            .field("url", &self.url)
            .field("rewrite_host", &self.rewrite_host)
            .field("tls", &self.tls.is_some())
            .finish()
    }
}

/// 预构造的 masquerade 响应；路径、内容与反代上游在启动时固定。
#[derive(Clone, Debug)]
pub(crate) enum Masquerade {
    String { status: u16, content: bytes::Bytes },
    File { directory: PathBuf },
    Proxy(Arc<ProxyBackend>),
}

pub(crate) async fn serve_masquerade_connection(
    mut connection: H3Connection,
    masquerade: Masquerade,
    ctx: Arc<Context>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    let conn_deadline = Instant::now() + MAX_MASQUERADE_CONN_LIFETIME;
    for _ in 0..MAX_MASQUERADE_REQUESTS {
        let idle_deadline = (Instant::now() + MASQUERADE_IDLE_TIMEOUT).min(conn_deadline);
        tokio::select! {
            biased;
            _ = force.cancelled() => return Ok(()),
            _ = stop.cancelled() => return Ok(()),
            _ = sleep_until(idle_deadline) => return Ok(()),
            accepted = connection.accept() => {
                let Some(resolver) = accepted.map_err(|_| invalid("HTTP/3 请求无效"))? else {
                    return Ok(());
                };
                // 将 resolve_request 与上游反代统一纳入单请求超时，防止未认证流无限挂起。
                let handled = timeout(MASQUERADE_REQUEST_TIMEOUT, async {
                    let (request, mut stream) = resolver
                        .resolve_request()
                        .await
                        .map_err(|_| invalid("HTTP/3 请求无效"))?;
                    respond_masquerade(&mut stream, &request, &masquerade, &ctx).await
                })
                .await;
                if handled.is_err() {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

pub(crate) async fn respond_masquerade(
    stream: &mut H3RequestStream,
    request: &http::Request<()>,
    masquerade: &Masquerade,
    ctx: &Arc<Context>,
) -> io::Result<()> {
    match masquerade {
        Masquerade::String { status, content } => {
            send_simple_response(
                stream,
                request.method(),
                *status,
                "text/plain; charset=utf-8",
                content.clone(),
            )
            .await
        }
        Masquerade::File { directory } => {
            let (status, content_type, body) =
                match read_masquerade_file(directory, request.uri().path()).await {
                    Ok((content_type, body)) => (200u16, content_type, bytes::Bytes::from(body)),
                    Err(_) => (
                        404u16,
                        "text/plain; charset=utf-8",
                        bytes::Bytes::from_static(b"not found"),
                    ),
                };
            send_simple_response(stream, request.method(), status, content_type, body).await
        }
        Masquerade::Proxy(backend) => respond_proxy(stream, request, backend, ctx).await,
    }
}

async fn send_simple_response(
    stream: &mut H3RequestStream,
    method: &http::Method,
    status: u16,
    content_type: &str,
    body: bytes::Bytes,
) -> io::Result<()> {
    let response = http::Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("content-length", body.len().to_string())
        .body(())
        .map_err(|_| invalid("HTTP/3 响应头无效"))?;
    stream
        .send_response(response)
        .await
        .map_err(|_| invalid("HTTP/3 响应发送失败"))?;
    if *method != http::Method::HEAD && !body.is_empty() {
        stream
            .send_data(body)
            .await
            .map_err(|_| invalid("HTTP/3 响应发送失败"))?;
    }
    stream
        .finish()
        .await
        .map_err(|_| invalid("HTTP/3 响应结束失败"))
}

async fn respond_proxy(
    stream: &mut H3RequestStream,
    request: &http::Request<()>,
    backend: &ProxyBackend,
    ctx: &Arc<Context>,
) -> io::Result<()> {
    // 伪装反代仅允许只读安全方法（GET/HEAD），防止未认证探测向后端发起写操作或放大请求体内存。
    if *request.method() != http::Method::GET && *request.method() != http::Method::HEAD {
        return send_simple_response(
            stream,
            request.method(),
            http::StatusCode::METHOD_NOT_ALLOWED.as_u16(),
            "text/plain; charset=utf-8",
            bytes::Bytes::from_static(b"method not allowed"),
        )
        .await;
    }

    let Ok(wire_request) = build_upstream_http1_request(request, backend) else {
        return send_simple_response(
            stream,
            request.method(),
            http::StatusCode::BAD_REQUEST.as_u16(),
            "text/plain; charset=utf-8",
            bytes::Bytes::from_static(b"bad request"),
        )
        .await;
    };

    let Ok(_permit) = backend.permits.clone().try_acquire_owned() else {
        return send_simple_response(
            stream,
            request.method(),
            http::StatusCode::SERVICE_UNAVAILABLE.as_u16(),
            "text/plain; charset=utf-8",
            bytes::Bytes::from_static(b"service unavailable"),
        )
        .await;
    };

    let upstream_result = forward_http1(backend, ctx, &wire_request, request.method()).await;
    let Ok(upstream_response) = upstream_result else {
        return send_simple_response(
            stream,
            request.method(),
            http::StatusCode::BAD_GATEWAY.as_u16(),
            "text/plain; charset=utf-8",
            bytes::Bytes::from_static(b"bad gateway"),
        )
        .await;
    };

    let mut builder = http::Response::builder().status(upstream_response.status);
    for (name, value) in &upstream_response.headers {
        builder = builder.header(name, value);
    }
    let response = builder
        .header("content-length", upstream_response.body.len().to_string())
        .body(())
        .map_err(|_| invalid("HTTP/3 响应头无效"))?;
    stream
        .send_response(response)
        .await
        .map_err(|_| invalid("HTTP/3 响应发送失败"))?;
    if *request.method() != http::Method::HEAD && !upstream_response.body.is_empty() {
        stream
            .send_data(bytes::Bytes::from(upstream_response.body))
            .await
            .map_err(|_| invalid("HTTP/3 响应发送失败"))?;
    }
    stream
        .finish()
        .await
        .map_err(|_| invalid("HTTP/3 响应结束失败"))
}

fn build_upstream_http1_request(
    request: &http::Request<()>,
    backend: &ProxyBackend,
) -> io::Result<Vec<u8>> {
    let method = request.method().as_str();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(invalid("HTTP 方法无效"));
    }
    let target_path = join_upstream_path(&backend.url.base_path, request.uri())?;
    let host_header = if backend.rewrite_host {
        backend.url.host_header.clone()
    } else if let Some(host) = request
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|v| is_safe_header_value(v))
    {
        host.to_owned()
    } else if let Some(authority) = request
        .uri()
        .authority()
        .map(|a| a.as_str())
        .filter(|v| is_safe_header_value(v))
    {
        authority.to_owned()
    } else {
        backend.url.host_header.clone()
    };

    let connection_tokens = collect_connection_tokens(request.headers());
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(format!("{method} {target_path} HTTP/1.1\r\n").as_bytes());
    out.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    out.extend_from_slice(b"Connection: close\r\n");

    let mut header_count = 0usize;
    let mut header_bytes = 0usize;
    for (name, value) in request.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if is_hop_by_hop_request_header(&lower) || connection_tokens.contains(&lower) {
            continue;
        }
        let Ok(value_str) = value.to_str() else {
            continue;
        };
        if !is_safe_header_value(value_str) {
            continue;
        }
        header_count += 1;
        header_bytes = header_bytes.saturating_add(name.as_str().len() + value_str.len() + 4);
        if header_count > MAX_FORWARDED_REQUEST_HEADERS
            || header_bytes > MAX_FORWARDED_REQUEST_HEADER_BYTES
        {
            return Err(invalid("伪装请求头超出上限"));
        }
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value_str.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    out.extend_from_slice(b"\r\n");
    Ok(out)
}

fn join_upstream_path(base_path: &str, uri: &http::Uri) -> io::Result<String> {
    let incoming_path = uri.path();
    let base = base_path.trim_end_matches('/');
    let mut joined = String::with_capacity(base.len() + incoming_path.len() + 16);
    if base.is_empty() {
        if incoming_path.is_empty() {
            joined.push('/');
        } else {
            joined.push_str(incoming_path);
        }
    } else {
        joined.push_str(base);
        if incoming_path.is_empty() {
            // 保留 base 自身路径。
        } else if incoming_path.starts_with('/') {
            joined.push_str(incoming_path);
        } else {
            joined.push('/');
            joined.push_str(incoming_path);
        }
    }
    if let Some(query) = uri.query() {
        joined.push('?');
        joined.push_str(query);
    }
    if joined.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(invalid("请求路径包含非法字符"));
    }
    Ok(joined)
}

fn is_safe_header_value(value: &str) -> bool {
    !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn collect_connection_tokens(headers: &http::HeaderMap) -> HashSet<String> {
    let mut tokens = HashSet::new();
    for value in headers.get_all(http::header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    tokens.insert(trimmed.to_ascii_lowercase());
                }
            }
        }
    }
    tokens
}

fn is_hop_by_hop_request_header(lower: &str) -> bool {
    lower.starts_with("x-forwarded-")
        || matches!(
            lower,
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "host"
                | "content-length"
                | "forwarded"
                | "x-real-ip"
                | "hysteria-auth"
                | "hysteria-cc-rx"
                | "hysteria-padding"
        )
}

fn is_hop_by_hop_response_header(lower: &str) -> bool {
    matches!(
        lower,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
    )
}

struct UpstreamResponse {
    status: http::StatusCode,
    headers: Vec<(http::header::HeaderName, http::header::HeaderValue)>,
    body: Vec<u8>,
}

fn is_blocked_proxy_address(address: SocketAddr, api_listen: Option<SocketAddr>) -> bool {
    let canonical = address.ip().to_canonical();
    if api_listen.is_some_and(|api| {
        api.port() == address.port()
            && (api.ip().to_canonical() == canonical || api.ip().is_unspecified())
    }) {
        return true;
    }
    match canonical {
        IpAddr::V4(ip) => {
            ip.is_unspecified() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified() || ip.is_multicast() || (ip.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

async fn forward_http1(
    backend: &ProxyBackend,
    ctx: &Arc<Context>,
    wire_request: &[u8],
    method: &http::Method,
) -> io::Result<UpstreamResponse> {
    let target = Target {
        host: backend
            .url
            .host
            .parse::<std::net::IpAddr>()
            .map(Host::Ip)
            .unwrap_or_else(|_| Host::Domain(backend.url.host.clone())),
        port: backend.url.port,
    };
    let attempt_timeout = Duration::from_millis(ctx.limits.dial_attempt_timeout_ms);
    let addresses: Vec<SocketAddr> = ctx
        .dns
        .resolve(&target)
        .await?
        .into_iter()
        .filter(|addr| !is_blocked_proxy_address(*addr, backend.api_listen))
        .collect();
    if addresses.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "伪装反代目标地址被安全策略拦截",
        ));
    }
    let tcp = dial_first_tcp(&addresses, attempt_timeout).await?;

    if let Some((connector, server_name)) = &backend.tls {
        let mut tls_stream = timeout(attempt_timeout, connector.connect(server_name.clone(), tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "上游 TLS 握手超时"))??;
        exchange_http1(&mut tls_stream, wire_request, method).await
    } else {
        let mut tcp = tcp;
        exchange_http1(&mut tcp, wire_request, method).await
    }
}

async fn dial_first_tcp(addresses: &[SocketAddr], attempt: Duration) -> io::Result<TcpStream> {
    let mut last_error = None;
    for &address in addresses {
        match timeout(attempt, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(err)) => last_error = Some(err),
            Err(_) => last_error = Some(io::Error::new(io::ErrorKind::TimedOut, "拨号超时")),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "无可用地址")))
}

async fn exchange_http1<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    wire_request: &[u8],
    method: &http::Method,
) -> io::Result<UpstreamResponse> {
    stream.write_all(wire_request).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let mut header_bytes =
        read_bounded_line(&mut reader, &mut status_line, MAX_RESPONSE_HEADER_BYTES).await?;
    let status = parse_status_line(&status_line)?;

    let mut raw_headers: Vec<(String, String)> = Vec::new();
    let mut connection_tokens = HashSet::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;

    loop {
        let mut line = String::new();
        let read = read_bounded_line(
            &mut reader,
            &mut line,
            MAX_RESPONSE_HEADER_BYTES.saturating_sub(header_bytes),
        )
        .await?;
        header_bytes = header_bytes.saturating_add(read);
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if raw_headers.len() >= MAX_RESPONSE_HEADERS {
            return Err(invalid("上游响应头数量超限"));
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            return Err(invalid("上游响应头格式无效"));
        };
        let name = name.trim();
        let value = value.trim();
        let lower = name.to_ascii_lowercase();
        if lower == "connection" {
            for token in value.split(',') {
                let token = token.trim();
                if !token.is_empty() {
                    connection_tokens.insert(token.to_ascii_lowercase());
                }
            }
        } else if lower == "transfer-encoding" {
            if value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        } else if lower == "content-length" {
            let parsed = value
                .parse::<usize>()
                .map_err(|_| invalid("上游 Content-Length 无效"))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(invalid("上游 Content-Length 冲突"));
            }
            content_length = Some(parsed);
        }
        raw_headers.push((name.to_owned(), value.to_owned()));
    }

    let mut headers = Vec::with_capacity(raw_headers.len());
    for (name, value) in raw_headers {
        let lower = name.to_ascii_lowercase();
        if is_hop_by_hop_response_header(&lower) || connection_tokens.contains(&lower) {
            continue;
        }
        if let (Ok(hname), Ok(hvalue)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::header::HeaderValue::from_str(&value),
        ) {
            headers.push((hname, hvalue));
        }
    }

    let body = if *method == http::Method::HEAD
        || status.is_informational()
        || status == http::StatusCode::NO_CONTENT
        || status == http::StatusCode::NOT_MODIFIED
    {
        Vec::new()
    } else if chunked {
        read_chunked_body(&mut reader, MAX_MASQUERADE_BODY).await?
    } else if let Some(len) = content_length {
        if len > MAX_MASQUERADE_BODY {
            return Err(invalid("上游响应体超限"));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        buf
    } else {
        let mut buf = Vec::new();
        let mut limited = reader.take((MAX_MASQUERADE_BODY + 1) as u64);
        limited.read_to_end(&mut buf).await?;
        if buf.len() > MAX_MASQUERADE_BODY {
            return Err(invalid("上游响应体超限"));
        }
        buf
    };

    Ok(UpstreamResponse {
        status,
        headers,
        body,
    })
}

async fn read_bounded_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    out: &mut String,
    limit: usize,
) -> io::Result<usize> {
    if limit == 0 {
        return Err(invalid("上游响应头超限"));
    }
    let mut raw = Vec::new();
    let mut total = 0usize;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "上游提前关闭"));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total.saturating_add(take) > limit {
                return Err(invalid("上游响应头行超限"));
            }
            raw.extend_from_slice(&buf[..take]);
            reader.consume(take);
            total += take;
            break;
        }
        let take = buf.len();
        if total.saturating_add(take) > limit {
            return Err(invalid("上游响应头行超限"));
        }
        raw.extend_from_slice(buf);
        reader.consume(take);
        total += take;
    }
    let text = String::from_utf8(raw).map_err(|_| invalid("上游响应头编码无效"))?;
    out.push_str(&text);
    Ok(total)
}

fn parse_status_line(line: &str) -> io::Result<http::StatusCode> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.splitn(3, ' ');
    let version = parts.next().ok_or_else(|| invalid("上游响应状态行无效"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(invalid("上游响应协议版本无效"));
    }
    let code_str = parts.next().ok_or_else(|| invalid("上游状态码缺失"))?;
    if code_str.len() != 3 {
        return Err(invalid("上游状态码无效"));
    }
    let code: u16 = code_str.parse().map_err(|_| invalid("上游状态码无效"))?;
    http::StatusCode::from_u16(code).map_err(|_| invalid("上游状态码无效"))
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let mut size_line = String::new();
        read_bounded_line(reader, &mut size_line, 1024).await?;
        let trimmed = size_line.trim_end_matches(['\r', '\n']);
        let hex = trimmed.split(';').next().unwrap_or("").trim();
        let chunk_len =
            usize::from_str_radix(hex, 16).map_err(|_| invalid("chunked 分块长度无效"))?;
        if chunk_len == 0 {
            // 读取并丢弃可选 trailer 直至空行（设置行数上限防恶意无限 trailer）。
            let mut trailer_lines = 0usize;
            loop {
                let mut trailer = String::new();
                read_bounded_line(reader, &mut trailer, 4096).await?;
                if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
                trailer_lines += 1;
                if trailer_lines > 64 {
                    return Err(invalid("chunked trailer 行数超限"));
                }
            }
            break;
        }
        if body.len().saturating_add(chunk_len) > max_bytes {
            return Err(invalid("上游响应体超限"));
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        reader.read_exact(&mut body[start..]).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        if crlf != *b"\r\n" {
            return Err(invalid("chunked 结尾缺少 CRLF"));
        }
    }
    Ok(body)
}

async fn read_masquerade_file(directory: &Path, path: &str) -> io::Result<(&'static str, Vec<u8>)> {
    let directory = directory.to_path_buf();
    let path = path.to_owned();
    let (file, body) =
        tokio::task::spawn_blocking(move || -> io::Result<(std::path::PathBuf, Vec<u8>)> {
            let decoded = percent_decode(&path);
            let relative = decoded.trim_start_matches('/');
            if relative.contains('\0') || relative.split('/').any(|segment| segment == "..") {
                return Err(invalid("masquerade 路径无效"));
            }
            let mut file = directory.join(relative);
            if relative.is_empty() || path.ends_with('/') {
                file.push("index.html");
            }
            if std::fs::metadata(&file)?.is_dir() {
                file.push("index.html");
            }
            // 只挡 `..` 不够：站点目录里的符号链接可以指向任意路径。
            // 打开前按真实路径规范化，必须仍在站点根目录之下。
            let root = std::fs::canonicalize(directory)?;
            let resolved = std::fs::canonicalize(&file)?;
            if !resolved.starts_with(&root) {
                return Err(invalid("masquerade 文件在站点目录之外"));
            }
            let metadata = std::fs::metadata(&resolved)?;
            if !metadata.is_file() || metadata.len() > MAX_MASQUERADE_BODY as u64 {
                return Err(invalid("masquerade 文件无效"));
            }
            let body = std::fs::read(&resolved)?;
            Ok((resolved, body))
        })
        .await
        .map_err(|_| io::Error::other("masquerade 读取任务失败"))??;
    Ok((masquerade_content_type(&file), body))
}

fn masquerade_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[index + 1..index + 3])
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            output.push(byte);
            index += 3;
            continue;
        }
        output.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_h1(bytes: &[u8]) {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    if let Ok(text) = std::str::from_utf8(bytes) {
        let _ = percent_decode(text);
    }

    struct SliceIo<'a>(std::io::Cursor<&'a [u8]>);
    impl AsyncRead for SliceIo<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for SliceIo<'_> {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let mut cx = Context::from_waker(Waker::noop());
    let mut io = SliceIo(std::io::Cursor::new(bytes));
    let _ = std::pin::pin!(exchange_http1(&mut io, b"", &http::Method::GET)).poll(&mut cx);
    let mut reader = tokio::io::BufReader::new(std::io::Cursor::new(bytes));
    let _ = std::pin::pin!(read_chunked_body(&mut reader, 64 * 1024)).poll(&mut cx);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_masquerade_proxy_url;

    #[test]
    fn join_upstream_path_handles_base_path_and_query() {
        let uri: http::Uri = "/hello/world?a=1&b=2".parse().unwrap();
        assert_eq!(
            join_upstream_path("", &uri).unwrap(),
            "/hello/world?a=1&b=2"
        );
        assert_eq!(
            join_upstream_path("/prefix/", &uri).unwrap(),
            "/prefix/hello/world?a=1&b=2"
        );
    }

    #[test]
    fn build_request_rewrites_or_preserves_host_and_strips_hysteria_headers() {
        let url = parse_masquerade_proxy_url("http://backend.example:8080/api").unwrap();
        let backend = ProxyBackend {
            url,
            rewrite_host: true,
            tls: None,
            permits: Arc::new(Semaphore::new(MAX_MASQUERADE_UPSTREAM_CONCURRENCY)),
            api_listen: None,
        };
        let req = http::Request::builder()
            .method("GET")
            .uri("https://hysteria/v1/ping?ok=1")
            .header("host", "client.example")
            .header("hysteria-auth", "secret")
            .header("x-forwarded-for", "1.2.3.4")
            .header("x-custom", "keep")
            .header("connection", "x-hop")
            .header("x-hop", "drop")
            .body(())
            .unwrap();
        let wire =
            String::from_utf8(build_upstream_http1_request(&req, &backend).unwrap()).unwrap();
        assert!(wire.starts_with("GET /api/v1/ping?ok=1 HTTP/1.1\r\n"));
        assert!(wire.contains("Host: backend.example:8080\r\n"));
        assert!(wire.contains("x-custom: keep\r\n"));
        assert!(!wire.to_ascii_lowercase().contains("hysteria-auth"));
        assert!(!wire.to_ascii_lowercase().contains("x-forwarded-for"));
        assert!(!wire.to_ascii_lowercase().contains("x-hop"));

        let preserve = ProxyBackend {
            rewrite_host: false,
            ..backend
        };
        let wire_keep =
            String::from_utf8(build_upstream_http1_request(&req, &preserve).unwrap()).unwrap();
        assert!(wire_keep.contains("Host: client.example\r\n"));
    }

    #[tokio::test]
    async fn exchange_http1_decodes_chunked_response() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let _ = server.read(&mut buf).await.unwrap();
            server
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Test: yes\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let resp = exchange_http1(
            &mut client,
            b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            &http::Method::GET,
        )
        .await
        .unwrap();
        server_task.await.unwrap();
        assert_eq!(resp.status, http::StatusCode::OK);
        assert_eq!(resp.body, b"hello world");
        assert!(
            resp.headers
                .iter()
                .any(|(k, v)| k == "x-test" && v == "yes")
        );
    }
}
