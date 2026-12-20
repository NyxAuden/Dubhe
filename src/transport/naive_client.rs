//! Naive原生H1/H2/H3普通CONNECT客户端，不是Chromium/Cronet指纹模拟。
//! H1裸流或显式首8块padding，H2/H3按响应协商；派生任务由实例取消和TaskTracker管理。

use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{HeaderValue, Request, StatusCode};
use tokio::{sync::mpsc, time::timeout};
use tokio_util::sync::CancellationToken;

#[cfg(test)]
use super::http_connect::client_core::Write;
#[cfg(test)]
use bytes::Buf;
#[cfg(test)]
use std::task::{Context as TaskContext, Poll};
#[cfg(test)]
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::oneshot,
};

use super::{
    h2_progress::{FlushIo, H2Data, H2Progress},
    h2_stream::H2Reader,
    http_connect::{
        client_core::{
            ClientReader, ClientStream, ClientWriter as Writer, H3ClientReader, Lifetime,
            MAX_BLOCK, MAX_HEAD, Shared, WRITE_QUEUE, check_head_size, closed as core_closed,
            connect_h3_peer, format_authority, h2_pump, h3_pump, io_err, spawn_io,
        },
        h3_connect,
    },
    naive_padding::{self, PaddedStream},
};
use crate::{
    config::{NaiveClientOptions, NaiveHttpVersion},
    forward::{Context, TaskTracker, Upstream},
    route::ProxyOutbound,
    session::{Host, Target},
};

mod connect_h1;
mod udp;
pub(crate) use udp::open as open_udp;

const LABEL: &str = "Naive";
const DROP_REASON: &[u8] = b"naive session dropped";
const STREAM_WINDOW: u32 = 64 * 1024;
const CONN_WINDOW: u32 = 256 * 1024;
pub(super) const UOT_HOST: &str = crate::udp::UOT_V2_MAGIC;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn closed() -> io::Error {
    core_closed(LABEL)
}

fn options(proxy: &ProxyOutbound) -> io::Result<&NaiveClientOptions> {
    proxy
        .driver::<crate::outbound::drivers::NaiveDriver>()
        .map(|driver| driver.options.as_ref())
        .ok_or_else(|| invalid("Naive出站未初始化"))
}

fn authority(target: &Target) -> io::Result<String> {
    format_authority(target, Some(UOT_HOST), LABEL)
}

fn request(proxy: &ProxyOutbound, target: &Target) -> io::Result<Request<()>> {
    let options = options(proxy)?;
    options
        .validate()
        .map_err(|_| invalid("Naive出站参数无效"))?;
    let (username, password) = &proxy
        .driver::<crate::outbound::drivers::NaiveDriver>()
        .ok_or_else(|| invalid("Naive缺少Basic身份"))?
        .credentials;
    let mut authorization = HeaderValue::from_str(&format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    ))
    .map_err(|_| invalid("Naive Basic身份无效"))?;
    authorization.set_sensitive(true);
    let authority = authority(target)?;
    let mut request = Request::builder()
        .method(http::Method::CONNECT)
        .uri(&authority)
        .header("proxy-authorization", authorization)
        .header(
            "padding",
            HeaderValue::from_bytes(&naive_padding::request_header_value()?).map_err(io_err)?,
        );
    for (name, value) in &options.extra_headers {
        request = request.header(name, value);
    }
    let request = request.body(()).map_err(io_err)?;
    check_head_size(&request, &authority, 128, LABEL)?;
    Ok(request)
}

fn response_padding(response: &http::Response<()>) -> io::Result<bool> {
    if response.status() != StatusCode::OK {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Naive上游拒绝CONNECT",
        ));
    }
    let mut padding = response.headers().get_all("padding").iter();
    let enabled = padding.next().is_some_and(|value| !value.is_empty());
    if padding.next().is_some() {
        return Err(invalid("Naive响应重复Padding头"));
    }
    Ok(enabled)
}

/// 生产根路径；H1/H2保留原TCP/via工厂，H3只使用独立QUIC。
pub(crate) fn connect<'a>(
    ctx: &'a Context,
    proxy: &'a ProxyOutbound,
    target: &'a Target,
) -> Pin<Box<dyn Future<Output = io::Result<Upstream>> + Send + 'a>> {
    Box::pin(async move {
        match options(proxy)?.http_version {
            NaiveHttpVersion::H1 | NaiveHttpVersion::H2 => {
                let wire = ctx.dial_proxy_transport(proxy, false).await?;
                connect_tcp(
                    wire,
                    proxy,
                    target,
                    ctx.children.clone(),
                    ctx.outbound_stop.clone(),
                    Duration::from_millis(ctx.limits.dial_timeout_ms),
                )
                .await
            }
            NaiveHttpVersion::H3 => connect_h3(ctx, proxy, target).await,
        }
    })
}

/// 根与链中间跳共享TCP版本分派；调用方已按所选版本完成真实TLS/ALPN校验。
pub(crate) fn connect_tcp<'a>(
    wire: Upstream,
    proxy: &'a ProxyOutbound,
    target: &'a Target,
    tracker: TaskTracker,
    stop: CancellationToken,
    wait: Duration,
) -> Pin<Box<dyn Future<Output = io::Result<Upstream>> + Send + 'a>> {
    Box::pin(async move {
        match options(proxy)?.http_version {
            NaiveHttpVersion::H1 => {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "Naive实例已停止")),
                    result = timeout(wait, connect_h1::connect(wire, proxy, target)) => {
                        result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Naive H1握手超时"))?
                    }
                }
            }
            NaiveHttpVersion::H2 => connect_h2(wire, proxy, target, tracker, stop, wait).await,
            NaiveHttpVersion::H3 => Err(invalid("Naive H3不能使用TCP承载")),
        }
    })
}

#[allow(dead_code)]
enum Keepalive {
    H2(h2::client::SendRequest<H2Data>),
    H3(h3::client::SendRequest<h3_connect::Opener, Bytes>),
}

/// H2调用方必须已完成真实TLS并核ALPN h2。
pub(crate) async fn connect_h2(
    wire: Upstream,
    proxy: &ProxyOutbound,
    target: &Target,
    tracker: TaskTracker,
    stop: CancellationToken,
    wait: Duration,
) -> io::Result<Upstream> {
    let request = request(proxy, target)?;
    let local = wire.local_addr().ok();
    let shared = Shared::new();
    let lifetime = Lifetime::new(&shared, DROP_REASON);
    let progress = Arc::new(H2Progress::default());
    let io = FlushIo {
        inner: wire,
        progress: progress.clone(),
    };
    let (mut sender, driver) = h2::client::Builder::new()
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW)
        .max_header_list_size(MAX_HEAD as u32)
        .max_frame_size(MAX_BLOCK as u32)
        .max_concurrent_streams(1)
        .handshake::<_, H2Data>(io)
        .await
        .map_err(io_err)?;
    let driver_progress = progress.clone();
    spawn_io(&tracker, &shared, stop.clone(), LABEL, async move {
        tokio::pin!(driver);
        poll_fn(|cx| {
            driver_progress.driver_waker.register(cx.waker());
            driver.as_mut().poll(cx)
        })
        .await
        .map_err(io_err)
    });
    poll_fn(|cx| sender.poll_ready(cx)).await.map_err(io_err)?;
    let (response, send) = sender.send_request(request, false).map_err(io_err)?;
    let response = response.await.map_err(io_err)?;
    let (parts, body) = response.into_parts();
    let padded = response_padding(&http::Response::from_parts(parts, ()))?;
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    spawn_io(
        &tracker,
        &shared,
        stop,
        LABEL,
        h2_pump(send, rx, progress, wait, LABEL),
    );
    let stream = ClientStream {
        reader: ClientReader::H2(H2Reader::new(body)),
        writer: Writer::with_label(tx, shared.clone(), LABEL),
        shared,
        read_eof: false,
        _keepalive: Keepalive::H2(sender),
        _lifetime: Some(lifetime),
    };
    Ok(Upstream::new_send(PaddedStream::new(stream, padded), local))
}

async fn connect_h3(ctx: &Context, proxy: &ProxyOutbound, target: &Target) -> io::Result<Upstream> {
    if proxy.via.is_some() {
        return Err(invalid("Naive H3不能嵌入TCP链"));
    }
    let request = request(proxy, target)?;
    let tls = proxy.tls.as_ref().ok_or_else(|| invalid("Naive缺少TLS"))?;
    let addresses = ctx.dns.resolve(&proxy.endpoint).await?;
    if addresses.is_empty() {
        return Err(invalid("Naive上游无地址"));
    }
    let attempt = Duration::from_millis(ctx.limits.dial_attempt_timeout_ms);
    let deadline = Instant::now() + Duration::from_millis(ctx.limits.dial_timeout_ms);
    let mut last_error = None;
    let mut established = None;
    for peer in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match connect_h3_peer(
            ctx,
            tls,
            peer,
            attempt.min(remaining),
            STREAM_WINDOW,
            CONN_WINDOW,
            LABEL,
            DROP_REASON,
        )
        .await
        {
            Ok(value) => {
                established = Some(value);
                break;
            }
            Err(error) => last_error = Some(error),
        }
    }
    let Some((endpoint, connection, shared, lifetime)) = established else {
        return Err(last_error.unwrap_or_else(|| invalid("Naive H3连接失败")));
    };
    let negotiated = connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    if negotiated
        .as_ref()
        .and_then(|data| data.protocol.as_deref())
        != Some(b"h3".as_slice())
    {
        return Err(invalid("Naive H3 ALPN不匹配"));
    }
    let local = endpoint.local_addr().ok();
    let backend = h3_connect::Connect::new(connection.clone(), &request, LABEL)?;
    let (mut driver, mut sender) = h3::client::builder()
        .max_field_section_size(MAX_HEAD as u64)
        .build::<_, _, Bytes>(backend)
        .await
        .map_err(io_err)?;
    let cancel = shared.cancel.clone();
    let stop = ctx.outbound_stop.clone();
    let status = shared.clone();
    ctx.children.spawn(async move {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {},
            _ = stop.cancelled() => status.fail(io::Error::new(io::ErrorKind::ConnectionAborted, "Naive实例已停止")),
            _ = poll_fn(|cx| driver.poll_close(cx)) => status.fail(closed()),
        }
        connection.close(0u32.into(), b"naive driver stopped");
        endpoint.close(0u32.into(), b"naive driver stopped");
    });
    let mut request_stream = sender.send_request(request).await.map_err(io_err)?;
    let response = request_stream.recv_response().await.map_err(io_err)?;
    let padded = response_padding(&response)?;
    let (send, recv) = request_stream.split();
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    spawn_io(
        &ctx.children,
        &shared,
        ctx.outbound_stop.clone(),
        LABEL,
        h3_pump(
            send,
            rx,
            Duration::from_millis(ctx.limits.dial_timeout_ms),
            LABEL,
        ),
    );
    let stream = ClientStream {
        reader: ClientReader::H3(Box::new(H3ClientReader::new(recv))),
        writer: Writer::with_label(tx, shared.clone(), LABEL),
        shared,
        read_eof: false,
        _keepalive: Keepalive::H3(sender),
        _lifetime: Some(lifetime),
    };
    Ok(Upstream::new_send(PaddedStream::new(stream, padded), local))
}

#[cfg(test)]
mod tests;
