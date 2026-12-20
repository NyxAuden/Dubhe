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
    sync::mpsc,
    task::JoinSet,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use crate::{
    forward::Context,
    session::Target,
    telemetry::Gauge,
    transport::trusttunnel::protocol::{
        encode_server_udp_packet_into, read_client_udp_packet_skip_app,
    },
    udp::{QueuedUplink, RoutedDatagram, RoutedUdp},
};

const MAX_UDP_SESSIONS: usize = 256;
const CLEANUP_INTERVAL: Duration = Duration::from_secs(15);
const REPLY_QUEUE_CAP: usize = 64;
const SESSION_SEND_QUEUE_CAP: usize = 32;
const BATCH_MAX_BYTES: usize = 64 * 1024;
const BATCH_MAX_PACKETS: usize = 32;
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
    let Ok(udp_slot) = ctx.udp_slots.clone().try_acquire_owned() else {
        ctx.stats.reject();
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "TrustTunnel UDP 关联上限",
        ));
    };
    let _udp_slot = udp_slot;
    let _gauge = ctx.stats.enter(Gauge::Udp);

    let (mut reader, mut writer) = tokio::io::split(stream);
    let (reply_tx, mut reply_rx) = mpsc::channel::<ReplyPacket>(REPLY_QUEUE_CAP);
    let mut sessions: HashMap<(SocketAddr, SocketAddr), UdpSession> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut cleanup = tokio::time::interval(CLEANUP_INTERVAL);
    cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let max_payload = ctx.limits.max_udp_payload.min(65_535);
    let max_sessions = MAX_UDP_SESSIONS.min(ctx.limits.max_udp_targets.max(1));
    let mut recv_buf = Vec::with_capacity(1500);
    let mut write_buf = Vec::with_capacity(4096);
    let result = loop {
        tokio::select! {
            biased;
            _ = force.cancelled() => break Ok(()),
            _ = stop.cancelled() => break Ok(()),
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            Some(first) = reply_rx.recv() => {
                write_buf.clear();
                let mut batch_payload_bytes = 0usize;
                let mut batch_packets = 0usize;
                let now = Instant::now();
                let mut encode_err = None;
                let mut current = Some(first);
                while let Some(reply) = current.take() {
                    let payload_len = reply.datagram.payload.len();
                    if let Err(err) = encode_server_udp_packet_into(
                        reply.src,
                        reply.dst,
                        &reply.datagram.payload,
                        &mut write_buf,
                    ) {
                        encode_err = Some(err);
                        break;
                    }
                    // 更新对应会话活跃时间；全局下行计数在整批写出后记账（上行已由 RoutedUdp/Association 计入）。
                    let key = (reply.dst, reply.src);
                    if let Some(session) = sessions.get_mut(&key) {
                        session.last_used = now;
                    }
                    batch_payload_bytes += payload_len;
                    batch_packets += 1;
                    if batch_packets < BATCH_MAX_PACKETS && write_buf.len() < BATCH_MAX_BYTES {
                        current = reply_rx.try_recv().ok();
                    }
                }
                if let Some(err) = encode_err {
                    break Err(err);
                }
                if !write_buf.is_empty() {
                    if let Err(err) = writer.write_all(&write_buf).await {
                        break Err(err);
                    }
                    if let Err(err) = writer.flush().await {
                        break Err(err);
                    }
                    ctx.stats
                        .downlink
                        .fetch_add(batch_payload_bytes as u64, Ordering::Relaxed);
                }
            }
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
                let Ok(permit_bytes) = u32::try_from(recv_buf.len().max(1)) else {
                    ctx.stats.drop_packet();
                    continue;
                };
                let key = (src, dst);
                let now = Instant::now();
                if let Some(session) = sessions.get_mut(&key) {
                    if !session.tx.is_closed() {
                        session.last_used = now;
                        let Ok(permit) = ctx.udp_bytes.clone().try_acquire_many_owned(permit_bytes)
                        else {
                            ctx.stats.drop_packet();
                            continue;
                        };
                        let queued = QueuedUplink::from_reserved(recv_buf.clone(), permit);
                        if session.tx.try_send(queued).is_err() {
                            ctx.stats.drop_packet();
                        }
                        continue;
                    }
                    session.abort.abort();
                    sessions.remove(&key);
                }
                // 会话表达到上限时先清理已关闭条目，仍超限则淘汰最久未活跃项。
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
                let Ok(permit) = ctx.udp_bytes.clone().try_acquire_many_owned(permit_bytes) else {
                    ctx.stats.drop_packet();
                    continue;
                };
                let queued = QueuedUplink::from_reserved(recv_buf.clone(), permit);
                let (pkt_tx, mut pkt_rx) = mpsc::channel::<QueuedUplink>(SESSION_SEND_QUEUE_CAP);
                if pkt_tx.try_send(queued).is_err() {
                    ctx.stats.drop_packet();
                    continue;
                }
                let reply_tx = reply_tx.clone();
                let (orig_src, orig_dst) = key;
                let session_force = force.clone();
                let session_stop = stop.clone();
                let handle = tasks.spawn(ctx.children.track_future(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = session_force.cancelled() => break,
                            _ = session_stop.cancelled() => break,
                            outbound = pkt_rx.recv() => {
                                let Some(queued) = outbound else { break };
                                if routed.send_queued(queued).await.is_err() {
                                    break;
                                }
                            }
                            inbound = routed.recv() => {
                                let Ok(datagram) = inbound else { break };
                                let reply = ReplyPacket {
                                    src: orig_dst,
                                    dst: orig_src,
                                    datagram,
                                };
                                if reply_tx.send(reply).await.is_err() {
                                    break;
                                }
                            }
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
            _ = cleanup.tick() => {
                let now = Instant::now();
                sessions.retain(|_, session| {
                    let keep = !session.tx.is_closed() && now.duration_since(session.last_used) < idle_timeout;
                    if !keep {
                        session.abort.abort();
                    }
                    keep
                });
                while tasks.try_join_next().is_some() {}
            }
        }
    };

    for (_, session) in sessions.drain() {
        session.abort.abort();
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    if !force.is_cancelled() {
        let _ = writer.shutdown().await;
    }
    result
}
