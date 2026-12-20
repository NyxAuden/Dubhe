//! Sudoku UoT (UDP-over-TCP) 帧编解码与服务端会话管理。

use std::{
    collections::HashMap,
    io,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
    task::AbortHandle,
};
use tokio_util::sync::CancellationToken;

use super::{COALESCE_MAX_BYTES, address::MAX_SOCKS5_ADDR_LEN, decode_address, encode_address};
use crate::{
    forward::Context,
    session::{Host, Target},
    udp::RoutedUdp,
};

const UOT_HEADER_SIZE: usize = 4;
const UOT_MAX_SESSIONS: usize = 256;
const UOT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// 将 UoT 数据报编码追加到复用缓冲：`[addr_len: u16 BE][payload_len: u16 BE][addr][payload]`。
fn encode_uot_datagram_into(target: &Target, payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    if payload.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "uot payload too large",
        ));
    }
    let addr = encode_address(target)?;
    out.reserve(UOT_HEADER_SIZE + addr.len() + payload.len());
    out.extend_from_slice(&(addr.len() as u16).to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(&addr);
    out.extend_from_slice(payload);
    Ok(())
}

/// 编码 UoT 数据报：`[addr_len: u16 BE][payload_len: u16 BE][addr][payload]`。
pub(crate) fn encode_uot_datagram(target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(UOT_HEADER_SIZE + 32 + payload.len());
    encode_uot_datagram_into(target, payload, &mut out)?;
    Ok(out)
}

async fn discard_bytes<R: AsyncRead + Unpin>(r: &mut R, mut remaining: usize) -> io::Result<()> {
    let mut scratch = [0u8; 512];
    while remaining > 0 {
        let take = remaining.min(scratch.len());
        r.read_exact(&mut scratch[..take]).await?;
        remaining -= take;
    }
    Ok(())
}

/// 读取一帧 UoT 数据报；若地址为非字面量域名则丢弃并返回 `Ok(None)`（对齐 `uot.go`）。
pub(crate) async fn read_uot_datagram<R: AsyncRead + Unpin>(
    r: &mut R,
    max_payload: usize,
) -> io::Result<Option<(Target, Vec<u8>)>> {
    let mut hdr = [0u8; UOT_HEADER_SIZE];
    r.read_exact(&mut hdr).await?;
    let addr_len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
    let payload_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    if addr_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "uot zero address length",
        ));
    }
    let read_addr_len = addr_len.min(MAX_SOCKS5_ADDR_LEN);
    let mut addr_buf = vec![0u8; read_addr_len];
    r.read_exact(&mut addr_buf).await?;
    if addr_len > read_addr_len {
        discard_bytes(r, addr_len - read_addr_len).await?;
    }
    let target = decode_address(&addr_buf)?;
    if payload_len > max_payload {
        discard_bytes(r, payload_len).await?;
        return Ok(None);
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        r.read_exact(&mut payload).await?;
    }
    // 对齐上游 uot.go：不解析域名，仅接受 IP 字面量。
    let ip_target = match target.host {
        Host::Ip(ip) => Target {
            host: Host::Ip(ip.to_canonical()),
            port: target.port,
        },
        Host::Domain(_) => return Ok(None),
    };
    Ok(Some((ip_target, payload)))
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct UotEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_used: Arc<std::sync::Mutex<Instant>>,
    abort: AbortHandle,
}

impl UotEntry {
    fn is_finished(&self) -> bool {
        self.abort.is_finished()
    }
}

impl Drop for UotEntry {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

/// 服务端 UoT UDP 会话服务（有界 256 会话表、120s 空闲清理、经 `RoutedUdp::new_child` 走路由 UDP）。
pub(crate) async fn serve_uot<S>(
    stream: S,
    ctx: Arc<Context>,
    inbound_tag: String,
    user: Option<String>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _udp_slot = ctx
        .udp_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "UDP 关联上限"))?;
    let _udp_gauge = ctx.stats.enter(crate::telemetry::Gauge::Udp);

    let (mut reader, mut writer) = tokio::io::split(stream);
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Target, Vec<u8>)>(ctx.limits.udp_queue_packets);

    let write_task = tokio::spawn(ctx.children.track_future(async move {
        let mut out_buf = Vec::with_capacity(4096);
        while let Some((target, payload)) = reply_rx.recv().await {
            out_buf.clear();
            if encode_uot_datagram_into(&target, &payload, &mut out_buf).is_err() {
                continue;
            }
            while out_buf.len() < COALESCE_MAX_BYTES {
                match reply_rx.try_recv() {
                    Ok((t2, p2)) => {
                        let _ = encode_uot_datagram_into(&t2, &p2, &mut out_buf);
                    }
                    Err(_) => break,
                }
            }
            if writer.write_all(&out_buf).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    }));
    let _write_guard = AbortOnDrop(write_task.abort_handle());

    let mut sessions: HashMap<Target, UotEntry> = HashMap::new();
    let max_payload = ctx.limits.max_udp_payload.min(u16::MAX as usize);
    let mut prune_tick = tokio::time::interval(Duration::from_secs(30));

    loop {
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = force.cancelled() => break,
            _ = prune_tick.tick() => {
                let now = Instant::now();
                sessions.retain(|_, entry| {
                    let idle = now.duration_since(
                        *entry.last_used.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                    );
                    !entry.is_finished() && idle < UOT_IDLE_TIMEOUT
                });
            }
            res = read_uot_datagram(&mut reader, max_payload) => {
                match res {
                    Ok(Some((target, payload))) => {
                        let _ = &user;
                        if let Some(entry) = sessions.get(&target)
                            && !entry.is_finished()
                        {
                            *entry.last_used.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
                            let _ = entry.tx.try_send(payload);
                            continue;
                        }
                        if sessions.len() >= UOT_MAX_SESSIONS {
                            let now = Instant::now();
                            sessions.retain(|_, entry| {
                                let idle = now.duration_since(
                                    *entry.last_used.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                                );
                                !entry.is_finished() && idle < UOT_IDLE_TIMEOUT
                            });
                            if sessions.len() >= UOT_MAX_SESSIONS {
                                continue;
                            }
                        }
                        let mut routed = match RoutedUdp::new_child(
                            ctx.clone(),
                            inbound_tag.clone(),
                            target.clone(),
                        )
                        .await
                        {
                            Ok(r) => r,
                            Err(_) => continue,
                        };
                        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(ctx.limits.udp_queue_packets.max(32));
                        let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
                        let last_used_task = last_used.clone();
                        let reply_tx = reply_tx.clone();
                        let target_clone = target.clone();
                        let stats = ctx.stats.clone();
                        let force_task = force.clone();
                        let _ = tx.try_send(payload);
                        let task = tokio::spawn(ctx.children.track_future(async move {
                            loop {
                                tokio::select! {
                                    _ = force_task.cancelled() => break,
                                    pkt = rx.recv() => {
                                        let Some(data) = pkt else { break };
                                        if routed.send(&data).await.is_err() {
                                            break;
                                        }
                                        *last_used_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
                                    }
                                    rep = routed.recv() => {
                                        let Ok(dgram) = rep else { break };
                                        *last_used_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
                                        let payload = dgram.payload.to_vec();
                                        stats.downlink.fetch_add(payload.len() as u64, Ordering::Relaxed);
                                        if reply_tx.send((target_clone.clone(), payload)).await.is_err() {
                                            break;
                                        }
                                    }
                                    _ = tokio::time::sleep(UOT_IDLE_TIMEOUT) => {
                                        if last_used_task.lock().unwrap_or_else(std::sync::PoisonError::into_inner).elapsed() >= UOT_IDLE_TIMEOUT {
                                            break;
                                        }
                                    }
                                }
                            }
                        }));
                        sessions.insert(
                            target,
                            UotEntry {
                                tx,
                                last_used,
                                abort: task.abort_handle(),
                            },
                        );
                    }
                    Ok(None) => continue,
                    Err(_) => break,
                }
            }
        }
    }

    sessions.clear();
    drop(reply_tx);
    Ok(())
}
