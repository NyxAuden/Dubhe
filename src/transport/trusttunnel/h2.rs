//! TrustTunnel HTTP/2 入站（TLS + ALPN `h2`）。

use std::{io, sync::Arc, time::Duration};

use bytes::Bytes;
use h2::server::SendResponse;
use http::{Method, Response, StatusCode};
use tokio::{
    net::TcpStream,
    sync::Semaphore,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::{Inbound, InboundSpec},
    forward::Context,
    transport::{
        h2_stream::{H2Reader, H2Writer, Tunnel},
        http_connect::h2_server::{H2ServerOptions, serve_h2},
        trusttunnel::{
            protocol::{
                ConnectRoute, DEFAULT_UDP_IDLE_TIMEOUT_SECS, authenticate_request,
                extract_authority, parse_connect_route,
            },
            udp::serve_udp_mux_split,
        },
    },
};

const INITIAL_STREAM_WINDOW: u32 = 1 << 20;
const INITIAL_CONN_WINDOW: u32 = 4 << 20;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve(
    stream: TcpStream,
    config: Arc<Inbound>,
    tls: Option<crate::tls::ServerTls>,
    ctx: Arc<Context>,
    handshake: crate::admission::HandshakePermits,
    global_streams: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let acceptor = tls.ok_or_else(|| io::Error::other("TrustTunnel 入口需要 TLS"))?;
    let accepted = timeout_at(deadline, acceptor.accept_tcp(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TrustTunnel TLS 握手超时"))??;
    if accepted.alpn_protocol() != Some(b"h2".as_slice()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TrustTunnel TCP 入口仅支持 ALPN h2",
        ));
    }
    let options = H2ServerOptions {
        label: "TrustTunnel",
        max_header_list_size: 8192,
        initial_stream_window: Some(INITIAL_STREAM_WINDOW),
        initial_conn_window: Some(INITIAL_CONN_WINDOW),
    };
    let ctx_for_stream = ctx.clone();
    serve_h2(
        accepted,
        &ctx,
        deadline,
        handshake,
        global_streams,
        stop,
        force,
        options,
        move |request, respond, auth, stop, force| {
            let config = config.clone();
            let ctx = ctx_for_stream.clone();
            async move { handle_stream(request, respond, &config, &ctx, &auth, stop, force).await }
        },
    )
    .await
}

async fn handle_stream(
    request: http::Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
    config: &Inbound,
    ctx: &Arc<Context>,
    auth: &tokio::sync::watch::Sender<bool>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    let InboundSpec::TrustTunnel(tt) = &config.spec else {
        return Err(io::Error::other("入口不是 TrustTunnel"));
    };
    if request.method() != Method::CONNECT {
        return send_status(&mut respond, StatusCode::METHOD_NOT_ALLOWED);
    }

    let tag = config.tag.as_str();
    let users_arc = ctx
        .auth
        .snapshot()
        .trusttunnel(tag)
        .cloned()
        .unwrap_or_else(|| Arc::new(crate::forward::auth::prepare_basic_users(&tt.users)));

    let Some(user) = authenticate_request(&request, &users_arc) else {
        ctx.stats.reject();
        return respond
            .send_response(
                Response::builder()
                    .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                    .header("proxy-authenticate", "Basic realm=\"TrustTunnel\"")
                    .body(())
                    .expect("响应头合法"),
                true,
            )
            .map(|_| ())
            .map_err(io::Error::other);
    };
    auth.send_replace(true);

    let Some(authority) = extract_authority(&request) else {
        return send_status(&mut respond, StatusCode::BAD_REQUEST);
    };
    let route = match parse_connect_route(&authority) {
        Ok(route) => route,
        Err(_) => return send_status(&mut respond, StatusCode::BAD_REQUEST),
    };

    match route {
        ConnectRoute::Check => send_status(&mut respond, StatusCode::OK),
        ConnectRoute::Icmp => send_status(&mut respond, StatusCode::NOT_IMPLEMENTED),
        ConnectRoute::Udp2 => {
            if !ctx.stats.admit_user(tag, Some(&user)) {
                return send_status(&mut respond, StatusCode::FORBIDDEN);
            }
            let idle = Duration::from_secs(
                tt.udp_idle_timeout_secs
                    .unwrap_or(DEFAULT_UDP_IDLE_TIMEOUT_SECS),
            );
            ctx.run_for_user(tag, Some(&user), async {
                let send = respond
                    .send_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .expect("响应头合法"),
                        false,
                    )
                    .map_err(io::Error::other)?;
                // 保留客户端在 200 OK 前发送的乐观 0-RTT 数据帧。
                serve_udp_mux_split(
                    H2Reader::new(request.into_body()),
                    H2Writer::new(send),
                    ctx.clone(),
                    tag.to_owned(),
                    Some(user.clone()),
                    idle,
                    stop,
                    force,
                )
                .await
            })
            .await
        }
        ConnectRoute::Tcp(target) => {
            if !ctx.stats.admit_user(tag, Some(&user)) {
                return send_status(&mut respond, StatusCode::FORBIDDEN);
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
                        let _ = send_status(&mut respond, status);
                        return Err(error);
                    }
                };
                let send = respond
                    .send_response(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .expect("响应头合法"),
                        false,
                    )
                    .map_err(io::Error::other)?;
                // 保留客户端在 200 OK 前发送的乐观 0-RTT 数据帧。
                let tunnel = Tunnel::new(H2Reader::new(request.into_body()), H2Writer::new(send));
                let tunnel = ctx.stats.count_user(tag, Some(&user), tunnel);
                crate::forward::relay(tunnel, upstream, ctx.stats.clone()).await
            })
            .await
        }
    }
}

fn send_status(respond: &mut SendResponse<Bytes>, status: StatusCode) -> io::Result<()> {
    respond
        .send_response(
            Response::builder()
                .status(status)
                .body(())
                .expect("响应头合法"),
            true,
        )
        .map(|_| ())
        .map_err(io::Error::other)
}
