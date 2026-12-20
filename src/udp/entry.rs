//! SOCKS5 / Trojan / VLESS 入站 UDP 会话入口。

use super::*;

#[allow(clippy::too_many_arguments)]
async fn write_socks_reply(
    packet: Packet,
    expected: &mut Option<SocketAddr>,
    socket: &UdpSocket,
    traffic: Option<&Arc<crate::telemetry::UserCounters>>,
    deadline: &mut Instant,
    idle: Duration,
    ctx: &Context,
) -> io::Result<()> {
    if let Some(peer) = *expected {
        let encoded = socks5::encode_datagram(&packet.target, &packet.payload)?;
        timeout(idle, socket.send_to(&encoded, peer))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP 写入超时"))??;
        ctx.stats
            .downlink
            .fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
        if let Some(traffic) = traffic {
            traffic.add(false, packet.payload.len());
        }
        *deadline = Instant::now() + idle;
    }
    Ok(())
}

pub async fn socks(
    mut control: TcpStream,
    target: Target,
    ctx: Arc<Context>,
    inbound: String,
    user: Option<&str>,
) -> io::Result<()> {
    let traffic = user.map(|user| ctx.stats.user_counter(&inbound, user));
    // 准入在申请关联槽与建 socket 之前：到期账户不应开新 UDP 关联。
    if !ctx.stats.admit_user(&inbound, user) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "账户配额已用尽或已到期",
        ));
    }
    let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    let prepared = async {
        let slot = ctx
            .udp_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "UDP 关联上限"))?;
        let peer = control.peer_addr()?;
        match &target.host {
            Host::Ip(ip) if ip.is_unspecified() || *ip == peer.ip() => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "UDP 客户端地址不匹配",
                ));
            }
        }
        let socket = UdpSocket::bind(SocketAddr::new(control.local_addr()?.ip(), 0)).await?;
        // 回程也需容纳配置允许的大包；只调整当前持有的 socket，不改系统参数。
        crate::util::prepare_udp_buffers(&socket)?;
        Ok::<_, io::Error>((slot, peer.ip(), socket))
    }
    .await;
    let (_slot, requested_ip, socket) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            let code = if error.kind() == io::ErrorKind::PermissionDenied {
                2
            } else {
                1
            };
            let _ = timeout(
                deadline,
                socks5::reply(&mut control, code, "0.0.0.0:0".parse().expect("固定地址")),
            )
            .await;
            return Err(error);
        }
    };
    let _gauge = ctx.stats.enter(Gauge::Udp);
    timeout(
        deadline,
        socks5::reply(&mut control, 0, socket.local_addr()?),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP 应答超时"))??;
    let mut expected = (target.port != 0).then_some(SocketAddr::new(requested_ip, target.port));
    let user_token = user.map(|name| ctx.user_sessions.token(&inbound, name));
    // 突发回包（例如 TrustTunnel `_udp2` 一次收到上千个应答）远超默认 64 包队列；
    // 入口按批次尽快回写，同时给回包通道至少 256 包的缓冲，避免瞬时打满后丢包。
    let (reply_tx, mut replies) = mpsc::channel(ctx.limits.udp_queue_packets.max(256));
    let mut assoc = Association::with_replies(ctx.clone(), inbound, reply_tx, None, None);
    assoc.traffic = traffic.clone();
    let idle = Duration::from_millis(ctx.limits.udp_idle_timeout_ms);
    let mut deadline = Instant::now() + idle;
    let mut slab = UdpRecvSlab::new(ctx.limits.max_udp_payload.saturating_add(300));
    let mut control_buffer = [0; 1];
    let result = async {
        loop {
            tokio::select! {
                biased;
                _ = async {
                    match &user_token {
                        Some(token) => token.cancelled().await,
                        None => std::future::pending().await,
                    }
                } => break,
                _ = tokio::time::sleep_until(deadline) => break,
                _ = control.read(&mut control_buffer) => break,
                received = slab.recv_from(&socket) => {
                    const MAX_UDP_BURST: usize = 16;
                    let dial_timeout = Duration::from_millis(ctx.limits.dial_timeout_ms);
                    let mut first = Some(received?);
                    let mut burst = 0usize;
                    while burst < MAX_UDP_BURST {
                        let (n, source) = match first.take() {
                            Some(item) => item,
                            None => match slab.try_recv_from(&socket) {
                                Ok(item) => item,
                                Err(_) => {
                                    slab.discard();
                                    break;
                                }
                            },
                        };
                        burst += 1;
                        if source.ip() != requested_ip || expected.is_some_and(|p| p != source) {
                            slab.discard();
                            ctx.stats.drop_packet();
                            continue;
                        }
                        let (target, header_len) = match socks5::decode_datagram_header(slab.as_slice()) {
                            Ok(packet) => packet,
                            Err(_) => {
                                slab.discard();
                                ctx.stats.drop_packet();
                                continue;
                            }
                        };
                        expected = Some(source);
                        let payload_len = n.saturating_sub(header_len);
                        let Some(permit) = u32::try_from(payload_len.max(1)).ok().and_then(|bytes| {
                            ctx.udp_bytes.clone().try_acquire_many_owned(bytes).ok()
                        }) else {
                            slab.discard();
                            ctx.stats.drop_packet();
                            continue;
                        };
                        let payload = slab.take_bytes_after(header_len);
                        let packet = Packet::with_permit(target, payload, permit);
                        if timeout(dial_timeout, assoc.send_with_flush(packet.target, &packet.payload, false))
                            .await
                            .is_ok_and(|r| r.is_ok())
                        {
                            deadline = Instant::now() + idle;
                        } else {
                            ctx.stats.drop_packet();
                        }
                    }
                    if !timeout(dial_timeout, assoc.flush_uplink())
                        .await
                        .is_ok_and(|r| r.is_ok())
                    {
                        ctx.stats.drop_packet();
                    }
                    for _ in 0..32 {
                        let Ok(packet) = replies.try_recv() else {
                            break;
                        };
                        write_socks_reply(
                            packet,
                            &mut expected,
                            &socket,
                            traffic.as_ref(),
                            &mut deadline,
                            idle,
                            &ctx,
                        )
                        .await?;
                    }
                }
                Some(packet) = replies.recv() => {
                    write_socks_reply(
                        packet,
                        &mut expected,
                        &socket,
                        traffic.as_ref(),
                        &mut deadline,
                        idle,
                        &ctx,
                    )
                    .await?;
                }
            }
        }
        Ok(())
    }.await;
    assoc.close().await;
    result
}

#[cfg(feature = "trojan")]
pub async fn trojan<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    ctx: Arc<Context>,
    inbound: String,
    user: Option<&str>,
) -> io::Result<()> {
    trojan_scoped(stream, ctx, inbound, None, user).await
}

/// gRPC等按RPC回收的上层使用；`lease`由reader/mapping共享到任务结束。
#[cfg(feature = "trojan")]
pub(crate) async fn trojan_scoped<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    ctx: Arc<Context>,
    inbound: String,
    lease: Option<Lease>,
    user: Option<&str>,
) -> io::Result<()> {
    framed(stream, ctx, inbound, Framing::Trojan, lease, user).await
}

#[cfg(feature = "vless")]
pub async fn vless<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    target: Target,
    ctx: Arc<Context>,
    inbound: String,
    user: Option<&str>,
) -> io::Result<()> {
    vless_scoped(stream, target, ctx, inbound, None, user).await
}

#[cfg(feature = "vless")]
pub(crate) async fn vless_scoped<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    target: Target,
    ctx: Arc<Context>,
    inbound: String,
    lease: Option<Lease>,
    user: Option<&str>,
) -> io::Result<()> {
    // 固定目标 UDP 也走共享关联，因此与 `Association::send` 使用同一套
    // 选路规则：SOCKS5 上游可用，HTTP 上游仍失败关闭。
    ctx.udp_selected(&inbound, &target).await?;
    framed(stream, ctx, inbound, Framing::Vless(target), lease, user).await
}
