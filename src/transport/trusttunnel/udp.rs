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
    transport::trusttunnel::protocol::{read_client_udp_packet, write_server_udp_packet},
    udp::RoutedUdp,
};

const MAX_UDP_SESSIONS: usize = 256;
const CLEANUP_INTERVAL: Duration = Duration::from_secs(15);
const REPLY_QUEUE_CAP: usize = 64;
const SESSION_SEND_QUEUE_CAP: usize = 32;

struct UdpSession {
    tx: mpsc::Sender<Vec<u8>>,
    last_used: Instant,
    abort: tokio::task::AbortHandle,
}

struct ReplyPacket {
    src: SocketAddr,
    dst: SocketAddr,
    payload: Vec<u8>,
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
    let result = loop {
        tokio::select! {
            biased;
            _ = force.cancelled() => break Ok(()),
            _ = stop.cancelled() => break Ok(()),
            Some(reply) = reply_rx.recv() => {
                let len = reply.payload.len();
                if let Err(err) = write_server_udp_packet(&mut writer, reply.src, reply.dst, &reply.payload).await {
                    break Err(err);
                }
                // 更新对应会话活跃时间；全局下行计数在此记账（上行已由 RoutedUdp/Association 计入）。
                let key = (reply.dst, reply.src);
                if let Some(session) = sessions.get_mut(&key) {
                    session.last_used = Instant::now();
                }
                ctx.stats.downlink.fetch_add(len as u64, Ordering::Relaxed);
            }
            packet = read_client_udp_packet(&mut reader, max_payload) => {
                let packet = match packet {
                    Ok(Some(packet)) => packet,
                    Ok(None) => break Ok(()),
                    Err(err) => break Err(err),
                };
                if packet.dst.port() == 0 {
                    ctx.stats.drop_packet();
                    continue;
                }
                let key = (packet.src, packet.dst);
                let now = Instant::now();
                if let Some(session) = sessions.get_mut(&key) {
                    if !session.tx.is_closed() {
                        session.last_used = now;
                        if session.tx.try_send(packet.payload).is_err() {
                            ctx.stats.drop_packet();
                        }
                        continue;
                    }
                    session.abort.abort();
                    sessions.remove(&key);
                }
                // 会话表达到上限时淘汰最久未活跃项，避免单个 `_udp2` 流无限增长。
                if sessions.len() >= MAX_UDP_SESSIONS
                    && let Some(oldest_key) = sessions
                        .iter()
                        .min_by_key(|(_, session)| session.last_used)
                        .map(|(k, _)| *k)
                    && let Some(evicted) = sessions.remove(&oldest_key)
                {
                    evicted.abort.abort();
                }
                let target = Target::from(packet.dst);
                let mut routed = match RoutedUdp::new_child(ctx.clone(), tag.clone(), target).await {
                    Ok(routed) => routed,
                    Err(_) => {
                        ctx.stats.drop_packet();
                        continue;
                    }
                };
                let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(SESSION_SEND_QUEUE_CAP);
                let _ = pkt_tx.try_send(packet.payload);
                let reply_tx = reply_tx.clone();
                let (orig_src, orig_dst) = key;
                let session_force = force.clone();
                let session_stop = stop.clone();
                let handle = tasks.spawn(async move {
                    loop {
                        tokio::select! {
                            biased;
                            _ = session_force.cancelled() => break,
                            _ = session_stop.cancelled() => break,
                            outbound = pkt_rx.recv() => {
                                let Some(payload) = outbound else { break };
                                if routed.send(&payload).await.is_err() {
                                    break;
                                }
                            }
                            inbound = routed.recv() => {
                                let Ok(datagram) = inbound else { break };
                                let reply = ReplyPacket {
                                    src: orig_dst,
                                    dst: orig_src,
                                    payload: datagram.payload.to_vec(),
                                };
                                if reply_tx.send(reply).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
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
    let _ = writer.shutdown().await;
    result
}
