//! 原生 h2/gRPC 入站承载：只负责连接驱动、RPC 准入、消息framing与半关闭。
//! 协议认证、路由与业务封装仍由各协议层完成。

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use h2::RecvStream;
use h2::server::SendResponse;
use http::{Request, StatusCode};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

mod codec;
mod guard;
mod rpc;
#[cfg(test)]
mod tests;

use guard::{
    AckIo, FrameGuard, Io, IoBudget, ServerConnection, accept_budgeted, structure_deadline,
};
use rpc::{accept_rpc, reject, rpc_deadline};

use crate::config::Inbound;
use crate::forward::Context;
use crate::protocol::vmess;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn serve(
    stream: TcpStream,
    inbound: Arc<Inbound>,
    security: Option<crate::tls::InboundSecurity>,
    vmess: Option<Arc<vmess::Prepared>>,
    ctx: Arc<Context>,
    handshake: crate::admission::HandshakePermits,
    slots: Arc<Semaphore>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    let duration = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let deadline = Instant::now() + duration;
    let per_connection = ctx.limits.max_grpc_streams_per_connection;
    stream.set_nodelay(true)?;
    let (ack_tx, mut ack_rx) = watch::channel(false);
    let budget = IoBudget::new();
    // 首HEADERS起点记录上限为每连接流上限加reset保留数，不按任意ID建无界map。
    let heads = Arc::new(Mutex::new(BTreeMap::new()));
    let head_limit = per_connection + 32;
    let deadlines = Arc::new(Mutex::new(None));
    // 真实TLS必须协商h2；明文只允许HTTP/2 prior knowledge。
    let ack_io: Box<dyn Io> = match security {
        Some(security) => match security.accept(stream, &ctx, deadline).await? {
            crate::tls::AcceptedInbound::Fallback => return Ok(()),
            crate::tls::AcceptedInbound::Stream { io, alpn } => {
                if alpn.as_deref() != Some(b"h2") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "gRPC TLS/REALITY 必须协商 h2 ALPN",
                    ));
                }
                Box::new(AckIo::new(io, ack_tx))
            }
        },
        None => Box::new(AckIo::new(stream, ack_tx)),
    };
    let io = FrameGuard::new(
        ack_io,
        budget.clone(),
        heads.clone(),
        duration,
        head_limit,
        deadlines.clone(),
    );

    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(per_connection as u32)
        .initial_window_size(1024 * 1024)
        .initial_connection_window_size(4 * 1024 * 1024)
        .max_frame_size(16_384)
        .header_table_size(4_096)
        .max_header_list_size(8_192)
        .max_send_buffer_size(65_536)
        .max_concurrent_reset_streams(32)
        .max_pending_accept_reset_streams(16)
        .max_local_error_reset_streams(Some(64))
        .data_frame_budget(32_768);
    // 握手阶段同样按driver poll重置预算，避免初始写入耗尽后被永久Pending。
    let mut handshake_future = Box::pin(builder.handshake(io));
    let mut connection: ServerConnection = timeout_at(
        deadline,
        poll_fn(|cx| {
            budget.reset();
            handshake_future.as_mut().poll(cx)
        }),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "gRPC h2握手超时"))?
    .map_err(io::Error::other)?;

    let connection_slots = Arc::new(Semaphore::new(per_connection));
    let mut rpcs = JoinSet::new();
    let grpc = match &inbound.transport {
        Some(crate::config::InboundTransport::Grpc(grpc)) => grpc.clone(),
        _ => return Err(io::Error::other("入口不是gRPC")),
    };
    // 许可由**认证成功**释放，不是「收到 RPC」：把可共享的槽传进
    // `accept_rpc` → `dispatch`，由各协议握手成功处调用 `release()`。
    let auth = crate::admission::AuthSlot::new(handshake);
    // 物理准备完成前pipeline的合法RPC先有界持有，不进入协议业务。
    let mut pending: Vec<(Request<RecvStream>, SendResponse<bytes::Bytes>)> = Vec::new();

    // handshake Ready只到preface；必须观察到本端SETTINGS ACK完整写出。
    while !*ack_rx.borrow() {
        tokio::select! {
            result = timeout_at(deadline, accept_budgeted(&mut connection, &budget)) => {
                match result {
                    Ok(Some(Ok((request, respond)))) => {
                        if pending.len() >= per_connection {
                            ctx.stats.reject();
                            rpcs.spawn(reject(respond, StatusCode::SERVICE_UNAVAILABLE));
                        } else {
                            pending.push((request, respond));
                        }
                    }
                    Ok(Some(Err(error))) => return Err(io::Error::other(error)),
                    Ok(None) => return Ok(()),
                    Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "gRPC SETTINGS ACK超时")),
                }
            }
            _ = ack_rx.changed() => {}
        }
    }
    // 此处**不再**提前归还握手许可。此前在 SETTINGS ACK 后就 `drop`，于是
    // 一条不发任何 RPC 的连接可以无限期占住全局连接槽，并绕过每源 IP 的
    // 并发握手限额（许可已归还，计数器归零）。许可保留到首个 RPC 的内层认证成功。
    for (request, respond) in pending.drain(..) {
        let rpc_deadline = rpc_deadline(&respond, &heads, duration).min(deadline);
        accept_rpc(
            request,
            respond,
            &auth,
            rpc_deadline,
            &inbound,
            &grpc,
            &vmess,
            &ctx,
            &slots,
            &connection_slots,
            &mut rpcs,
        );
    }

    let mut stopping = false;
    let mut drain_deadline: Option<Instant> = None;
    loop {
        let timer = async {
            match drain_deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let structure = structure_deadline(&deadlines);
        tokio::select! {
            biased;
            _ = force.cancelled() => break,
            _ = tokio::time::sleep_until(deadline), if auth.pending() => {
                // RPC 子任务可能在本轮 select 等待期间完成认证。
                if auth.pending() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "gRPC 首个 RPC 认证超时",
                    ));
                }
            }
            _ = timer => break,
            result = structure => {
                // Ok(()) 表示到达绝对期限；Err 表示预算表不可用。两者都失败关闭。
                return Err(match result {
                    Ok(()) => io::Error::new(
                        io::ErrorKind::TimedOut,
                        "gRPC h2帧/头块组装超过绝对期限",
                    ),
                    Err(error) => error,
                });
            }
            _ = stop.cancelled(), if !stopping => {
                stopping = true;
                connection.graceful_shutdown();
                if rpcs.is_empty() {
                    break;
                }
                drain_deadline = Some(
                    Instant::now() + Duration::from_millis(ctx.limits.shutdown_timeout_ms),
                );
            }
            result = accept_budgeted(&mut connection, &budget) => {
                match result {
                    Some(Ok((request, respond))) => {
                        if stopping {
                            ctx.stats.reject();
                            rpcs.spawn(reject(respond, StatusCode::SERVICE_UNAVAILABLE));
                            continue;
                        }
                        let mut rpc_deadline = rpc_deadline(&respond, &heads, duration);
                        if auth.pending() {
                            rpc_deadline = rpc_deadline.min(deadline);
                        }
                        accept_rpc(
                            request,
                            respond,
                            &auth,
                            rpc_deadline,
                            &inbound,
                            &grpc,
                            &vmess,
                            &ctx,
                            &slots,
                            &connection_slots,
                            &mut rpcs,
                        );
                    }
                    Some(Err(error)) => return Err(io::Error::other(error)),
                    None => break,
                }
            }
            joined = rpcs.join_next(), if !rpcs.is_empty() => {
                if joined.is_some_and(|result| result.is_err()) {
                    return Err(io::Error::other("gRPC RPC任务异常"));
                }
                if stopping && rpcs.is_empty() {
                    break;
                }
            }
        }
    }
    // 有限drain：先把已接受RPC正常结束，期限到才强制取消；不丢整个driver。
    if !rpcs.is_empty() {
        rpcs.abort_all();
        while rpcs.join_next().await.is_some() {}
    }
    // 有限刷新GOAWAY/尾部帧后关闭，不能等待对端无限保持连接。
    // h2 在连接已关闭时可能让 accept() 立即反复 Ready；除外层 timeout 外
    // 再加期限检查、接受上限和每轮 yield，避免忙循环饿死计时器与同线程任务。
    let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(500);
    let _ = timeout(Duration::from_millis(500), async {
        let mut accepted = 0usize;
        while accepted < 128 {
            if tokio::time::Instant::now() >= drain_deadline {
                break;
            }
            if connection.accept().await.is_none() {
                break;
            }
            accepted += 1;
            tokio::task::yield_now().await;
        }
    })
    .await;
    Ok(())
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode_payload(payload: &[u8], multi: bool) {
    let _ = codec::decode_payload(payload, multi);
}
