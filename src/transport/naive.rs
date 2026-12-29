//! Naive 入站：TLS 上的 HTTP CONNECT 代理，支持 HTTP/1.1 与 HTTP/2 多路复用。
//!
//! 只负责H1/H2承载与代理认证；H3见 `naive_h3`，拨号/路由/统计共用运行时。
//! H1默认裸流对齐forwardproxy；显式h1_padding对齐sing-box，不根据相同能力头猜测。

use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use http::{HeaderValue, Response, StatusCode};
use tokio::net::TcpStream;
#[cfg(test)]
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout_at};

use crate::config::Inbound;
use crate::forward::Context;
use crate::plugin::TcpConnectionContext;
use crate::protocol::http as proxy_http;
use crate::transport::h2_stream::{H2Reader, H2Writer, Tunnel};
use crate::transport::http_connect::h2_server::{H2ServerOptions, serve_h2};

mod h1;

pub(crate) async fn serve(
    stream: TcpStream,
    config: Arc<Inbound>,
    tls: Option<crate::tls::ServerTls>,
    conn: TcpConnectionContext,
) -> io::Result<()> {
    let TcpConnectionContext {
        ctx,
        handshake,
        grpc_slots: global_streams,
        stop,
        force,
        ..
    } = conn;
    let deadline = Instant::now() + Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let acceptor = tls.ok_or_else(|| io::Error::other("Naive 入口需要 TLS"))?;
    let accepted = timeout_at(deadline, acceptor.accept_tcp(stream))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Naive TLS握手超时"))??;
    let alpn = accepted.alpn_protocol().map(<[u8]>::to_vec);
    let crate::config::InboundSpec::Naive(naive) = &config.spec else {
        return Err(io::Error::other("入口不是 Naive"));
    };
    let h1_padding = naive.h1_padding;
    match alpn.as_deref() {
        Some(b"h2") => {
            let options = H2ServerOptions {
                label: "Naive",
                max_header_list_size: 8192,
                initial_stream_window: None,
                initial_conn_window: None,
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
                move |request, respond, auth, _stop, _force| {
                    let config = config.clone();
                    let ctx = ctx_for_stream.clone();
                    async move { handle_stream(request, respond, &config, &ctx, &auth).await }
                },
            )
            .await
        }
        Some(b"http/1.1") | None => {
            // H1 优先读取热重载后的最新用户表，无热表时回退到启动快照。
            let (tag, fallback_users) = match &config.spec {
                crate::config::InboundSpec::Naive(naive) => {
                    (config.tag.as_str(), naive.users.as_slice())
                }
                _ => return Err(io::Error::other("入口不是 Naive")),
            };
            let users_arc = ctx.auth.snapshot().naive(tag).cloned();
            let users = users_arc
                .as_deref()
                .map(Vec::as_slice)
                .unwrap_or(fallback_users);
            if h1_padding {
                return h1::serve(accepted, tag, users, ctx, deadline, handshake).await;
            }
            let timeout = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            crate::runtime::serve_http(
                accepted, tag, users, None, ctx, timeout, handshake, stop, force,
            )
            .await
        }
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Naive ALPN不受支持",
        )),
    }
}

async fn handle_stream(
    request: ::http::Request<h2::RecvStream>,
    mut respond: SendResponse<Bytes>,
    config: &Inbound,
    ctx: &Arc<Context>,
    auth: &tokio::sync::watch::Sender<bool>,
) -> io::Result<()> {
    let crate::config::InboundSpec::Naive(naive) = &config.spec else {
        return Err(io::Error::other("入口不是 Naive"));
    };
    let tag = config.tag.as_str();
    let users_arc = ctx.auth.snapshot().naive(tag).cloned();
    let users = users_arc
        .as_deref()
        .map(Vec::as_slice)
        .unwrap_or(naive.users.as_slice());
    if request.method() != ::http::Method::CONNECT {
        reject(&mut respond, StatusCode::METHOD_NOT_ALLOWED)?;
        return Ok(());
    }
    let authority = request
        .uri()
        .authority()
        .map(|value| value.as_str().to_owned())
        .or_else(|| Some(request.uri().path().to_owned()))
        .unwrap_or_default();
    let target = match authority_target(&authority) {
        Ok(target) => target,
        Err(_) => {
            reject(&mut respond, StatusCode::BAD_REQUEST)?;
            return Ok(());
        }
    };
    // 客户端以 CONNECT 请求中的 `padding` 头声明能力；服务端仅在声明时
    // 启用 PaddedData，避免改变普通浏览器/未实现该扩展客户端的字节流。
    let padding = request
        .headers()
        .get("padding")
        .is_some_and(|value| !value.is_empty());
    let mut credentials = request.headers().get_all("proxy-authorization").iter();
    let authorization = credentials.next().and_then(|value| value.to_str().ok());
    // 只认证一次：此前对同一份凭据做了两遍（先 `is_err` 再取用户名）。
    let user = match credentials.next() {
        Some(_) => None,
        None => proxy_http::authenticate_header(authorization, users)
            .ok()
            .flatten(),
    };
    if credentials.next().is_some() || (user.is_none() && !users.is_empty()) {
        // 认证失败必须计入 rejected：运维需要区分「无人连接」与
        // 「有人在反复猜密码」。与 Hysteria2/TUIC 的同类修复保持一致。
        ctx.stats.reject();
        let _ = respond.send_response(
            Response::builder()
                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                .header("proxy-authenticate", "Basic realm=\"proxy\"")
                .body(())
                .expect("响应头合法"),
            true,
        );
        // 认证失败不是连接级致命错误：回 407 后让其它流继续。
        return Ok(());
    }
    if user.is_some() {
        // 首次认证成功：立刻归还握手许可，不等隧道结束。
        auth.send_replace(true);
    }
    // 准入在拨号与回 200 之前：到期账户不应触发上游连接。
    if !ctx.stats.admit_user(tag, user.as_deref()) {
        reject(&mut respond, StatusCode::FORBIDDEN)?;
        return Ok(());
    }
    let uot = (target.port == 0)
        .then(|| crate::udp::uot_version(&target))
        .flatten();
    if let Some(version) = uot {
        let mut response = Response::builder().status(StatusCode::OK);
        if padding {
            let value = crate::transport::naive_padding::header_value()?;
            response = response.header(
                "padding",
                HeaderValue::from_bytes(&value).map_err(io::Error::other)?,
            );
        }
        let send = respond
            .send_response(response.body(()).expect("响应头合法"), false)
            .map_err(io::Error::other)?;
        let tunnel = Tunnel::new(H2Reader::new(request.into_body()), H2Writer::new(send));
        let tunnel = crate::transport::naive_padding::PaddedStream::new(tunnel, padding);
        return crate::udp::uot(
            tunnel,
            ctx.clone(),
            tag.to_owned(),
            version,
            user.as_deref(),
        )
        .await;
    }
    ctx.run_for_user(tag, user.as_deref(), async {
        let upstream = match ctx.connect(tag, &target).await {
            Ok(target) => target,
            Err(error) => {
                reject(&mut respond, StatusCode::BAD_GATEWAY)?;
                return Err(error);
            }
        };
        let mut response = Response::builder().status(StatusCode::OK);
        if padding {
            let value = crate::transport::naive_padding::header_value()?;
            response = response.header(
                "padding",
                HeaderValue::from_bytes(&value).map_err(io::Error::other)?,
            );
        }
        let send = respond
            .send_response(response.body(()).expect("响应头合法"), false)
            .map_err(io::Error::other)?;
        let tunnel = Tunnel::new(H2Reader::new(request.into_body()), H2Writer::new(send));
        let tunnel = crate::transport::naive_padding::PaddedStream::new(tunnel, padding);
        // 按账户归因业务字节（此前 Naive H2 连用户名都没传下来）。
        let tunnel = ctx.stats.count_user(tag, user.as_deref(), tunnel);
        crate::forward::relay(tunnel, upstream, ctx.stats.clone()).await
    })
    .await
}

/// 只有正式UoT魔数（v1/v2）允许0端口占位；普通HTTP代理目标规则保持不变。
pub(super) fn authority_target(value: &str) -> io::Result<crate::session::Target> {
    if let Ok(authority) = value.parse::<http::uri::Authority>()
        && authority.port_u16() == Some(0)
        && crate::udp::is_uot_domain(authority.host())
    {
        return Ok(crate::session::Target {
            host: crate::session::Host::Domain(authority.host().to_owned()),
            port: 0,
        });
    }
    proxy_http::authority_target(value)
}

fn reject(respond: &mut SendResponse<Bytes>, status: StatusCode) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use super::authority_target;
    use crate::session::Host;

    #[test]
    fn authority_target_allows_uot_v1_and_v2_port_zero_only() {
        for magic in ["sp.udp-over-tcp.arpa", "sp.v2.udp-over-tcp.arpa"] {
            let target = authority_target(&format!("{magic}:0")).expect("应放行 UoT 魔数");
            assert_eq!(target.host, Host::Domain(magic.to_owned()));
            assert_eq!(target.port, 0);
        }
        assert!(authority_target("example.com:0").is_err());
    }
}
