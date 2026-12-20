//! TrustTunnel `_udp2` 多路复用 UDP 会话处理器。
//!
//! 关键兼容性设计：
//! - 按四元组 `(src_ip, src_port, dst_ip, dst_port)` 维护每条 `_udp2` 流有界会话表
//!   （最多 256 条，空闲超时默认 120s），既兼容 Mihomo（`src=0.0.0.0:0` 多目标），
//!   也兼容 AdGuard 官方客户端（真实虚拟 TUN 四元组）；
//! - 回包时将远端地址填入 `src_ip/src_port`，将原客户端 `src_ip/src_port` 回填至
//!   `dst_ip/dst_port`。

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, mpsc},
    task::JoinSet,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    forward::Context,
    session::Target,
    telemetry::{Gauge, UserCounters},
    transport::trusttunnel::protocol::{
        encode_server_udp_packet_into, read_client_udp_packet_skip_app,
    },
    udp::{QueuedUplink, RoutedDatagram, RoutedUdp},
};

const MAX_UDP_SESSIONS: usize = 256;
const CLEANUP_INTERVAL: Duration = Duration::from_secs(15);
const MIN_QUEUE_PACKETS: usize = 256;
const BATCH_MAX_BYTES: usize = 64 * 1024;
const BATCH_MAX_PACKETS: usize = 64;
const ROUTED_NEW_TIMEOUT: Duration = Duration::from_secs(2);

struct UdpSession {
    tx: mpsc::Sender<QueuedUplink>,
    last_used: Instant,
    abort: tokio::task::AbortHandle,
}

struct ReplyPacket {
    src: SocketAddr,
    dst: SocketAddr,
    datagram: RoutedDatagram,
}

enum SessionStep {
    Outbound(Option<QueuedUplink>),
    Inbound(io::Result<RoutedDatagram>),
}

#[allow(dead_code)]
pub(super) async fn serve_udp_mux<S>(
    stream: S,
    ctx: Arc<Context>,
    tag: String,
    idle_timeout: Duration,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    serve_udp_mux_split(reader, writer, ctx, tag, None, idle_timeout, stop, force).await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_udp_mux_split<R, W>(
    reader: R,
    writer: W,
    ctx: Arc<Context>,
    tag: String,
    user: Option<String>,
    idle_timeout: Duration,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let Ok(udp_slot) = ctx.udp_slots.clone().try_acquire_owned() else {
        ctx.stats.reject();
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "TrustTunnel UDP 关联上限",
        ));
    };
    let _udp_slot = udp_slot;
    let _gauge = ctx.stats.enter(Gauge::Udp);

    let queue_cap = ctx.limits.udp_queue_packets.max(MIN_QUEUE_PACKETS);
    let (reply_tx, reply_rx) = mpsc::channel::<ReplyPacket>(queue_cap);
    let writer_cancel = CancellationToken::new();
    let traffic = user
        .as_deref()
        .map(|name| ctx.stats.user_counter(&tag, name));
    let uplink_traffic = traffic.clone();
    let writer_force = force.clone();
    let writer_cancel_signal = writer_cancel.clone();
    let writer_ctx = ctx.clone();
    let writer_task = tokio::spawn(ctx.children.track_future(async move {
        let result = write_replies(writer, reply_rx, &writer_ctx, traffic, &writer_force).await;
        if result.is_err() {
            writer_cancel_signal.cancel();
        }
        result
    }));

    let max_payload = ctx.limits.max_udp_payload.min(65_535);
    let max_sessions = MAX_UDP_SESSIONS.min(ctx.limits.max_udp_targets.max(1));
    let mut reader = reader;
    let mut sessions: HashMap<(SocketAddr, SocketAddr), UdpSession> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut last_prune = Instant::now();
    let mut recv_buf = Vec::with_capacity(1500);

    let result = loop {
        tokio::select! {
            biased;
            _ = force.cancelled() => break Ok(()),
            _ = stop.cancelled() => break Ok(()),
            _ = writer_cancel.cancelled() => break Ok(()),
            packet = read_client_udp_packet_skip_app(&mut reader, max_payload, &mut recv_buf) => {
                let (src, dst) = match packet {
                    Ok(Some(addrs)) => addrs,
                    Ok(None) => break Ok(()),
                    Err(err) => break Err(err),
                };
                if dst.port() == 0 {
                    ctx.stats.drop_packet();
                    continue;
                }
                let now = Instant::now();
                if now.duration_since(last_prune) >= CLEANUP_INTERVAL
                    || sessions.len() >= max_sessions
                {
                    last_prune = now;
                    sessions.retain(|_, session| {
                        let keep = !session.tx.is_closed();
                        if !keep {
                            session.abort.abort();
                        }
                        keep
                    });
                    while tasks.try_join_next().is_some() {}
                }
                let Ok(permit_bytes) = u32::try_from(recv_buf.len().max(1)) else {
                    ctx.stats.drop_packet();
                    continue;
                };
                let key = (src, dst);
                if let Some(session) = sessions.get_mut(&key) {
                    if !session.tx.is_closed() {
                        session.last_used = now;
                        let tx = session.tx.clone();
                        let Some(permit) = acquire_uplink_permit(&ctx, permit_bytes).await
                        else {
                            ctx.stats.drop_packet();
                            continue;
                        };
                        let payload_len = recv_buf.len();
                        let queued = QueuedUplink::from_reserved(recv_buf.clone(), permit);
                        if send_with_retry(&tx, queued).await {
                            if let Some(traffic) = &uplink_traffic {
                                traffic.add(true, payload_len);
                            }
                        } else {
                            ctx.stats.drop_packet();
                        }
                        continue;
                    }
                    session.abort.abort();
                    sessions.remove(&key);
                }
                // 会话表达到上限时保留未关闭条目，仍超限则淘汰最久未活跃项。
                if sessions.len() >= max_sessions {
                    sessions.retain(|_, session| {
                        let keep = !session.tx.is_closed();
                        if !keep {
                            session.abort.abort();
                        }
                        keep
                    });
                }
                if sessions.len() >= max_sessions
                    && let Some(oldest_key) = sessions
                        .iter()
                        .min_by_key(|(_, session)| session.last_used)
                        .map(|(k, _)| *k)
                    && let Some(evicted) = sessions.remove(&oldest_key)
                {
                    evicted.abort.abort();
                }
                let target = Target::from(dst);
                let mut routed = match tokio::time::timeout(
                    ROUTED_NEW_TIMEOUT,
                    RoutedUdp::new_child(ctx.clone(), tag.clone(), target),
                )
                .await
                {
                    Ok(Ok(routed)) => routed,
                    _ => {
                        ctx.stats.drop_packet();
                        continue;
                    }
                };
                let Some(permit) = acquire_uplink_permit(&ctx, permit_bytes).await else {
                    ctx.stats.drop_packet();
                    continue;
                };
                let payload_len = recv_buf.len();
                let queued = QueuedUplink::from_reserved(recv_buf.clone(), permit);
                let (pkt_tx, mut pkt_rx) = mpsc::channel::<QueuedUplink>(queue_cap);
                if !send_with_retry(&pkt_tx, queued).await {
                    ctx.stats.drop_packet();
                    continue;
                }
                if let Some(traffic) = &uplink_traffic {
                    traffic.add(true, payload_len);
                }
                let reply_tx = reply_tx.clone();
                let (orig_src, orig_dst) = key;
                let session_force = force.clone();
                let session_stop = stop.clone();
                let handle = tasks.spawn(ctx.children.track_future(async move {
                    let mut deadline = Instant::now() + idle_timeout;
                    loop {
                        let step = tokio::select! {
                            biased;
                            _ = session_force.cancelled() => break,
                            _ = session_stop.cancelled() => break,
                            _ = tokio::time::sleep_until(deadline) => break,
                            step = async {
                                tokio::select! {
                                    outbound = pkt_rx.recv() => SessionStep::Outbound(outbound),
                                    inbound = routed.recv() => SessionStep::Inbound(inbound),
                                }
                            } => step,
                        };
                        match step {
                            SessionStep::Outbound(Some(queued)) => {
                                if routed.send_queued(queued).await.is_err() {
                                    break;
                                }
                                deadline = Instant::now() + idle_timeout;
                            }
                            SessionStep::Outbound(None) => break,
                            SessionStep::Inbound(Ok(datagram)) => {
                                let reply = ReplyPacket {
                                    src: orig_dst,
                                    dst: orig_src,
                                    datagram,
                                };
                                if reply_tx.send(reply).await.is_err() {
                                    break;
                                }
                                deadline = Instant::now() + idle_timeout;
                            }
                            SessionStep::Inbound(Err(_)) => break,
                        }
                    }
                }));
                sessions.insert(
                    key,
                    UdpSession {
                        tx: pkt_tx,
                        last_used: now,
                        abort: handle,
                    },
                );
            }
        }
    };

    for (_, session) in sessions.drain() {
        session.abort.abort();
    }
    drop(reply_tx);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    if force.is_cancelled() {
        writer_task.abort();
    }
    let writer_result = match writer_task.await {
        Ok(result) => result,
        Err(_) if force.is_cancelled() => Ok(()),
        Err(error) => Err(io::Error::other(format!(
            "TrustTunnel UDP 写出任务失败: {error}"
        ))),
    };
    result.and(writer_result)
}

async fn acquire_uplink_permit(ctx: &Context, bytes: u32) -> Option<OwnedSemaphorePermit> {
    match ctx.udp_bytes.clone().try_acquire_many_owned(bytes) {
        Ok(permit) => Some(permit),
        Err(_) => {
            tokio::task::yield_now().await;
            ctx.udp_bytes.clone().try_acquire_many_owned(bytes).ok()
        }
    }
}

async fn send_with_retry(tx: &mpsc::Sender<QueuedUplink>, mut queued: QueuedUplink) -> bool {
    match tx.try_send(queued) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(returned)) => {
            queued = returned;
            tokio::task::yield_now().await;
            tx.try_send(queued).is_ok()
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

async fn write_replies<W>(
    mut writer: W,
    mut reply_rx: mpsc::Receiver<ReplyPacket>,
    ctx: &Context,
    traffic: Option<Arc<UserCounters>>,
    force: &CancellationToken,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut write_buf = Vec::with_capacity(4096);
    loop {
        let Some(first) = reply_rx.recv().await else {
            break;
        };
        write_buf.clear();
        let mut batch_payload_bytes = 0usize;
        let mut batch_packets = 0usize;
        let mut current = Some(first);
        while let Some(reply) = current.take() {
            let payload_len = reply.datagram.payload.len();
            encode_server_udp_packet_into(
                reply.src,
                reply.dst,
                &reply.datagram.payload,
                &mut write_buf,
            )?;
            batch_payload_bytes += payload_len;
            batch_packets += 1;
            if batch_packets < BATCH_MAX_PACKETS && write_buf.len() < BATCH_MAX_BYTES {
                current = reply_rx.try_recv().ok();
            }
        }
        if !write_buf.is_empty() {
            writer.write_all(&write_buf).await?;
            writer.flush().await?;
            ctx.stats
                .downlink
                .fetch_add(batch_payload_bytes as u64, Ordering::Relaxed);
            if let Some(traffic) = &traffic {
                traffic.add(false, batch_payload_bytes);
            }
        }
    }
    if !force.is_cancelled() {
        let _ = writer.shutdown().await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Config,
        transport::trusttunnel::protocol::{encode_client_udp_packet, read_server_udp_packet},
    };
    use tokio::{io::split, net::UdpSocket, time::timeout};

    #[tokio::test]
    async fn split_mux_streams_burst_replies_without_frame_corruption() {
        let value = serde_json::json!({
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"},
            "limits": {"udp_queue_bytes": 2 * 1024 * 1024, "udp_queue_packets": 256}
        });
        let ctx = Arc::new(
            Context::new(&Config::from_json(&value.to_string()).unwrap())
                .expect("测试上下文可构造"),
        );
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut buf).await else {
                    break;
                };
                let _ = echo.send_to(&buf[..n], peer).await;
            }
        });

        let (client, server) = tokio::io::duplex(256 * 1024);
        let (mut client_read, mut client_write) = split(client);
        let (server_read, server_write) = split(server);
        let stop = CancellationToken::new();
        let force = CancellationToken::new();
        let server_task = tokio::spawn(serve_udp_mux_split(
            server_read,
            server_write,
            ctx,
            "socks".to_owned(),
            None,
            Duration::from_secs(10),
            stop,
            force.clone(),
        ));
        let reader_task = tokio::spawn(async move {
            let mut received = 0usize;
            loop {
                match read_server_udp_packet(&mut client_read, 65_535).await {
                    Ok(Some(packet)) => {
                        assert_eq!(packet.payload.len(), 1200);
                        received += 1;
                        if received >= 250 {
                            break Ok::<usize, io::Error>(received);
                        }
                    }
                    Ok(None) => {
                        break Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "回包读取提前结束",
                        ));
                    }
                    Err(err) => break Err(err),
                }
            }
        });

        let src: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        for index in 0..300u32 {
            let mut payload = vec![0x5A; 1200];
            payload[..4].copy_from_slice(&index.to_be_bytes());
            let frame = encode_client_udp_packet(src, echo_addr, b"", &payload).unwrap();
            client_write.write_all(&frame).await.unwrap();
        }
        client_write.flush().await.unwrap();

        let received = timeout(Duration::from_secs(10), reader_task)
            .await
            .expect("回包等待超时")
            .expect("读取任务异常")
            .expect("读取回包失败");
        assert!(received >= 250, "仅收到 {received} 个回包");
        force.cancel();
        let served = timeout(Duration::from_secs(5), server_task)
            .await
            .expect("服务任务收尾超时")
            .expect("服务任务异常");
        assert!(served.is_ok(), "隧道异常: {served:?}");
        drop(client_write);
        echo_task.abort();
    }
}
