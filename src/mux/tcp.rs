use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Semaphore, mpsc},
    time::{Instant, timeout, timeout_at},
};

use super::{Chunk, Event};
use crate::{
    forward::{Context, PayloadSniff},
    session::Target,
};

/// 单次 TCP 上行写入/下行读取的缓冲大小。
const BRIDGE_BUFFER: usize = 16 * 1024;

/// 在拨号前收集子流首包；返回路由目标、拨号目标与必须回放的前缀。
///
/// 只在该入站启用嗅探时等待，期限与流式入站一致。Mux 会话数据已经按序
/// 到达，累积的字节全部来自同一子流，因此可以直接作为前缀回放。
async fn sniff_prefix(
    ctx: &Context,
    inbound: &str,
    target: &Target,
    incoming: &mut mpsc::Receiver<Chunk>,
) -> (Target, Target, Vec<u8>) {
    let Some(timeout) = ctx.sniff_timeout(inbound) else {
        return (target.clone(), target.clone(), Vec::new());
    };
    let deadline = Instant::now() + timeout;
    let mut buffer = Vec::new();
    loop {
        if !buffer.is_empty() {
            match ctx.sniff_payload(inbound, target, &buffer) {
                PayloadSniff::NeedMore => {}
                PayloadSniff::Detected { route, dial } => return (route, dial, buffer),
                PayloadSniff::Disabled | PayloadSniff::Invalid => {
                    return (target.clone(), target.clone(), buffer);
                }
            }
        }
        match timeout_at(deadline, incoming.recv()).await {
            Ok(Some(chunk)) => buffer.extend_from_slice(&chunk.payload),
            _ => break,
        }
    }
    (target.clone(), target.clone(), buffer)
}

/// 单个 TCP 会话：拨号成功后双向桥接，EOF/错误通过事件回报主循环。
// 参数是 Mux 会话的固定身份与句柄集合；合并成结构体只会把同一组值挪个位置。
#[allow(clippy::too_many_arguments)]
pub(super) async fn tcp_session(
    id: u16,
    generation: u64,
    target: Target,
    mut incoming: mpsc::Receiver<Chunk>,
    events: mpsc::Sender<Event>,
    ctx: Arc<Context>,
    inbound: String,
    budget: Arc<Semaphore>,
    user: Option<Arc<crate::telemetry::UserCounters>>,
) {
    // 子流首包在拨号前嗅探；已消费的前缀必须原样写回上游。
    let (route, dial, prefix) = sniff_prefix(&ctx, &inbound, &target, &mut incoming).await;
    let upstream = match ctx.connect_routed(&inbound, &route, &dial).await {
        Ok(upstream) => upstream,
        Err(_) => {
            let _ = events
                .send(Event::TcpEnd {
                    id,
                    generation,
                    error: true,
                })
                .await;
            return;
        }
    };
    // `connect` 现在可能返回 TLS 装箱流，因此统一用可分离的通用读写半部。
    let (mut read, mut write) = tokio::io::split(upstream);
    let deadline = Duration::from_millis(ctx.limits.dial_timeout_ms);
    if !prefix.is_empty() {
        let written = timeout(deadline, write.write_all(&prefix)).await;
        if !written.is_ok_and(|result| result.is_ok()) {
            let _ = events
                .send(Event::TcpEnd {
                    id,
                    generation,
                    error: true,
                })
                .await;
            return;
        }
        ctx.stats
            .uplink
            .fetch_add(prefix.len() as u64, Ordering::Relaxed);
    }
    let mut buffer = vec![0u8; BRIDGE_BUFFER];
    let mut uplink_open = true;
    loop {
        tokio::select! {
            chunk = incoming.recv(), if uplink_open => {
                match chunk {
                    Some(chunk) => {
                        let written = timeout(deadline, write.write_all(&chunk.payload)).await;
                        if !written.is_ok_and(|result| result.is_ok()) {
                            let _ = events.send(Event::TcpEnd { id, generation, error: true }).await;
                            return;
                        }
                        ctx.stats.uplink
                            .fetch_add(chunk.payload.len() as u64, Ordering::Relaxed);
                        if let Some(counter) = &user {
                            counter.add(true, chunk.payload.len());
                        }
                    }
                    None => {
                        let _ = write.shutdown().await;
                        uplink_open = false;
                    }
                }
            }
            result = read.read(&mut buffer) => {
                match result {
                    Ok(0) => {
                        let _ = events.send(Event::TcpEnd { id, generation, error: false }).await;
                        return;
                    }
                    Ok(count) => {
                        let permit = match budget
                            .clone()
                            .acquire_many_owned(count.max(1) as u32)
                            .await
                        {
                            Ok(permit) => permit,
                            Err(_) => return,
                        };
                        let payload = buffer[..count].to_vec();
                        if events
                            .send(Event::TcpData {
                                id,
                                generation,
                                payload,
                                _budget: permit,
                            })
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    Err(_) => {
                        let _ = events.send(Event::TcpEnd { id, generation, error: true }).await;
                        return;
                    }
                }
            }
        }
    }
}
