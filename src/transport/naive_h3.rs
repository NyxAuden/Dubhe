//! Naive HTTP/3 普通 CONNECT：复用固定依赖的 QUIC/TLS/H3，不使用
//! 扩展CONNECT。padding按固定forwardproxy行为，仅在请求声明后开启。

use std::{io, sync::Arc, time::Duration};

use http::{HeaderValue, Response, StatusCode};
use tokio::{net::UdpSocket, sync::Semaphore, sync::mpsc};
use tokio_util::sync::CancellationToken;

use super::{
    h2_stream::Tunnel,
    http_connect::{
        h3_io::{AbortOnDrop, H3Reader, H3Writer, h3_error, pump_h3_write},
        h3_server::{H3RequestStream, H3ServerOptions, serve_h3_endpoint},
    },
    naive_padding::{self, PaddedStream},
};
use crate::{
    config::Inbound,
    forward::{Context, TaskTracker},
    protocol::http as proxy_http,
};

const LABEL: &str = "Naive";

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve(
    socket: UdpSocket,
    tls: Arc<rustls::ServerConfig>,
    config: Arc<Inbound>,
    ctx: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    slots: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    streams: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    if !matches!(&config.spec, crate::config::InboundSpec::Naive(_)) {
        return Err(io::Error::other("入口不是Naive"));
    }
    let options = H3ServerOptions {
        label: LABEL,
        max_field_section_size: 8192,
        stream_receive_window: 2 * 1024 * 1024,
        receive_window: 8 * 1024 * 1024,
        send_window: 8 * 1024 * 1024,
    };
    let handler = Arc::new(
        move |request, stream, ctx, writers, _stop, force, wait, handshake_slot| {
            let config = config.clone();
            async move {
                handle(
                    request,
                    stream,
                    &config,
                    ctx,
                    writers,
                    force,
                    wait,
                    handshake_slot,
                )
                .await
            }
        },
    );
    serve_h3_endpoint(
        socket, tls, ctx, shared, slots, handshakes, streams, stop, force, options, handler,
    )
    .await
}

async fn reject(
    stream: &mut H3RequestStream,
    status: StatusCode,
    ctx: &crate::forward::Context,
) -> io::Result<()> {
    let mut response = Response::builder().status(status);
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        // 认证失败计入 rejected：运维需要区分「无人连接」与
        // 「有人在反复猜密码」。与 H1/H2 及 Hysteria2/TUIC 的修复一致。
        ctx.stats.reject();
        response = response.header("proxy-authenticate", "Basic realm=\"proxy\"");
    }
    stream
        .send_response(response.body(()).expect("合法响应"))
        .await
        .map_err(h3_error)?;
    stream.finish().await.map_err(h3_error)
}

#[allow(clippy::too_many_arguments)]
async fn handle(
    request: http::Request<()>,
    mut stream: H3RequestStream,
    config: &Inbound,
    ctx: Arc<Context>,
    writers: TaskTracker,
    force: CancellationToken,
    wait: Duration,
    handshake_slot: Arc<std::sync::Mutex<Option<crate::admission::HandshakePermits>>>,
) -> io::Result<()> {
    let crate::config::InboundSpec::Naive(naive) = &config.spec else {
        return Err(io::Error::other("入口不是Naive"));
    };
    let tag = config.tag.as_str();
    let users_arc = ctx.auth.snapshot().naive(tag).cloned();
    let users = users_arc
        .as_deref()
        .map(Vec::as_slice)
        .unwrap_or(naive.users.as_slice());
    // Naive使用普通CONNECT：只有 :authority，不接受扩展 :protocol、scheme/path。
    if request.method() != http::Method::CONNECT
        || request.extensions().get::<h3::ext::Protocol>().is_some()
        || request.uri().scheme().is_some()
        || !request.uri().path().is_empty()
    {
        return reject(&mut stream, StatusCode::BAD_REQUEST, &ctx).await;
    }
    let target = match request
        .uri()
        .authority()
        .and_then(|authority| super::naive::authority_target(authority.as_str()).ok())
    {
        Some(target) => target,
        None => return reject(&mut stream, StatusCode::BAD_REQUEST, &ctx).await,
    };
    let mut auth = request.headers().get_all("proxy-authorization").iter();
    let authorization = auth.next().and_then(|value| value.to_str().ok());
    if auth.next().is_some() {
        return reject(&mut stream, StatusCode::PROXY_AUTHENTICATION_REQUIRED, &ctx).await;
    }
    let user = match proxy_http::authenticate_header(authorization, users) {
        Ok(user) => {
            handshake_slot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            user
        }
        Err(_) => {
            return reject(&mut stream, StatusCode::PROXY_AUTHENTICATION_REQUIRED, &ctx).await;
        }
    };
    let padding = request
        .headers()
        .get("padding")
        .is_some_and(|value| !value.is_empty());
    let uot = (target.port == 0)
        .then(|| crate::udp::uot_version(&target))
        .flatten();
    // 准入在拨号与回 200 之前：到期账户不应触发上游连接。
    if !ctx.stats.admit_user(tag, user.as_deref()) {
        return reject(&mut stream, StatusCode::FORBIDDEN, &ctx).await;
    }
    if let Some(version) = uot {
        let mut response = Response::builder().status(StatusCode::OK);
        if padding {
            response = response.header(
                "padding",
                HeaderValue::from_bytes(&naive_padding::header_value()?).map_err(h3_error)?,
            );
        }
        stream
            .send_response(response.body(()).expect("合法响应"))
            .await
            .map_err(h3_error)?;
        let (send, recv) = stream.split();
        let (tx, rx) = mpsc::channel(8);
        let writer = writers.spawn(
            ctx.children
                .track_future(pump_h3_write(send, rx, force, wait, LABEL)),
        );
        let _abort = AbortOnDrop(writer.abort_handle());
        let tunnel = Tunnel::new(H3Reader::new(recv), H3Writer::new(tx, LABEL));
        let tunnel = PaddedStream::new(tunnel, padding);
        let result = crate::udp::uot(
            tunnel,
            ctx.clone(),
            tag.to_owned(),
            version,
            user.as_deref(),
        )
        .await;
        let sent = writer.await.map_err(h3_error)?;
        result?;
        return sent;
    }
    ctx.run_for_user(tag, user.as_deref(), async {
        let upstream = match ctx.connect(tag, &target).await {
            Ok(target) => target,
            Err(_) => return reject(&mut stream, StatusCode::BAD_GATEWAY, &ctx).await,
        };
        let mut response = Response::builder().status(StatusCode::OK);
        if padding {
            response = response.header(
                "padding",
                HeaderValue::from_bytes(&naive_padding::header_value()?).map_err(h3_error)?,
            );
        }
        stream
            .send_response(response.body(()).expect("合法响应"))
            .await
            .map_err(h3_error)?;
        let (send, recv) = stream.split();
        let (tx, rx) = mpsc::channel(8);
        let writer = writers.spawn(
            ctx.children
                .track_future(pump_h3_write(send, rx, force, wait, LABEL)),
        );
        let _abort = AbortOnDrop(writer.abort_handle());
        let tunnel = Tunnel::new(H3Reader::new(recv), H3Writer::new(tx, LABEL));
        let tunnel = PaddedStream::new(tunnel, padding);
        let tunnel = ctx.stats.count_user(tag, user.as_deref(), tunnel);
        let result = crate::forward::relay(tunnel, upstream, ctx.stats.clone()).await;
        let sent = writer.await.map_err(h3_error)?;
        result?;
        sent
    })
    .await
}
