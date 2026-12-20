//! TrustTunnel HTTP/3 入站（QUIC + ALPN `h3`）。

use std::{io, sync::Arc, time::Duration};

use http::{Method, Response, StatusCode};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{Inbound, InboundSpec},
    forward::{Context, TaskTracker},
    transport::{
        h2_stream::Tunnel,
        http_connect::{
            h3_io::{AbortOnDrop, H3Reader, H3Writer, h3_error, pump_h3_write},
            h3_server::{H3RequestStream, H3ServerOptions, serve_h3_endpoint},
        },
        trusttunnel::{
            protocol::{
                ConnectRoute, DEFAULT_UDP_IDLE_TIMEOUT_SECS, authenticate_request,
                extract_authority, parse_connect_route,
            },
            udp::serve_udp_mux_split,
        },
    },
};

const LABEL: &str = "TrustTunnel";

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
    if !matches!(&config.spec, InboundSpec::TrustTunnel(_)) {
        return Err(io::Error::other("入口不是 TrustTunnel"));
    }
    let options = H3ServerOptions {
        label: LABEL,
        max_field_section_size: 8192,
        stream_receive_window: 4 * 1024 * 1024,
        receive_window: 16 * 1024 * 1024,
        send_window: 16 * 1024 * 1024,
    };
    let handler = Arc::new(
        move |request, stream, ctx, writers, stop, force, wait, handshake_slot| {
            let config = config.clone();
            async move {
                handle_stream(
                    request,
                    stream,
                    &config,
                    ctx,
                    writers,
                    stop,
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

async fn reject(stream: &mut H3RequestStream, status: StatusCode, ctx: &Context) -> io::Result<()> {
    let mut response = Response::builder().status(status);
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        ctx.stats.reject();
        response = response.header("proxy-authenticate", "Basic realm=\"TrustTunnel\"");
    }
    stream
        .send_response(response.body(()).expect("合法响应"))
        .await
        .map_err(h3_error)?;
    stream.finish().await.map_err(h3_error)
}

#[allow(clippy::too_many_arguments)]
async fn handle_stream(
    request: http::Request<()>,
    mut stream: H3RequestStream,
    config: &Inbound,
    ctx: Arc<Context>,
    writers: TaskTracker,
    stop: CancellationToken,
    force: CancellationToken,
    wait: Duration,
    handshake_slot: Arc<std::sync::Mutex<Option<crate::admission::HandshakePermits>>>,
) -> io::Result<()> {
    let InboundSpec::TrustTunnel(tt) = &config.spec else {
        return Err(io::Error::other("入口不是 TrustTunnel"));
    };
    if request.method() != Method::CONNECT {
        return reject(&mut stream, StatusCode::METHOD_NOT_ALLOWED, &ctx).await;
    }
    if request.extensions().get::<h3::ext::Protocol>().is_some()
        || request.uri().scheme().is_some()
        || !request.uri().path().is_empty()
    {
        return reject(&mut stream, StatusCode::BAD_REQUEST, &ctx).await;
    }

    let tag = config.tag.as_str();
    let users_arc = ctx
        .auth
        .snapshot()
        .trusttunnel(tag)
        .cloned()
        .unwrap_or_else(|| Arc::new(crate::forward::auth::prepare_basic_users(&tt.users)));

    let Some(user) = authenticate_request(&request, &users_arc) else {
        return reject(&mut stream, StatusCode::PROXY_AUTHENTICATION_REQUIRED, &ctx).await;
    };
    handshake_slot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();

    let Some(authority) = extract_authority(&request) else {
        return reject(&mut stream, StatusCode::BAD_REQUEST, &ctx).await;
    };
    let route = match parse_connect_route(&authority) {
        Ok(route) => route,
        Err(_) => return reject(&mut stream, StatusCode::BAD_REQUEST, &ctx).await,
    };

    match route {
        ConnectRoute::Check => reject(&mut stream, StatusCode::OK, &ctx).await,
        ConnectRoute::Icmp => reject(&mut stream, StatusCode::NOT_IMPLEMENTED, &ctx).await,
        ConnectRoute::Udp2 => {
            if !ctx.stats.admit_user(tag, Some(&user)) {
                return reject(&mut stream, StatusCode::FORBIDDEN, &ctx).await;
            }
            let idle = Duration::from_secs(
                tt.udp_idle_timeout_secs
                    .unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT_SECS),
            );
            ctx.run_for_user(tag, Some(&user), async {
                stream
                    .send_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .expect("合法响应"),
                    )
                    .await
                    .map_err(h3_error)?;
                // 保留客户端在 200 OK 前发送的乐观 0-RTT 数据帧。
                let (send, recv) = stream.split();
                let (tx, rx) = mpsc::channel(64);
                let writer = writers.spawn(ctx.children.track_future(pump_h3_write(
                    send,
                    rx,
                    force.clone(),
                    wait,
                    LABEL,
                )));
                let _abort = AbortOnDrop(writer.abort_handle());
                let result = serve_udp_mux_split(
                    H3Reader::new(recv),
                    H3Writer::new(tx, LABEL),
                    ctx.clone(),
                    tag.to_owned(),
                    Some(user.clone()),
                    idle,
                    stop,
                    force,
                )
                .await;
                let sent = writer.await.map_err(h3_error)?;
                result?;
                sent
            })
            .await
        }
        ConnectRoute::Tcp(target) => {
            if !ctx.stats.admit_user(tag, Some(&user)) {
                return reject(&mut stream, StatusCode::FORBIDDEN, &ctx).await;
            }
            ctx.run_for_user(tag, Some(&user), async {
                let upstream = match ctx.connect(tag, &target).await {
                    Ok(upstream) => upstream,
                    Err(error) => {
                        let status = if crate::forward::is_route_rejection(&error) {
                            StatusCode::FORBIDDEN
                        } else {
                            StatusCode::BAD_GATEWAY
                        };
                        return reject(&mut stream, status, &ctx).await;
                    }
                };
                stream
                    .send_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .expect("合法响应"),
                    )
                    .await
                    .map_err(h3_error)?;
                // 保留客户端在 200 OK 前发送的乐观 0-RTT 数据帧。
                let (send, recv) = stream.split();
                let (tx, rx) = mpsc::channel(64);
                let writer = writers.spawn(
                    ctx.children
                        .track_future(pump_h3_write(send, rx, force, wait, LABEL)),
                );
                let _abort = AbortOnDrop(writer.abort_handle());
                let tunnel = Tunnel::new(H3Reader::new(recv), H3Writer::new(tx, LABEL));
                let tunnel = ctx.stats.count_user(tag, Some(&user), tunnel);
                let result = crate::forward::relay(tunnel, upstream, ctx.stats.clone()).await;
                let sent = writer.await.map_err(h3_error)?;
                result?;
                sent
            })
            .await
        }
    }
}
