use super::*;

/// UoT（UDP over TCP）：sing-box 在 VLESS/VMess 内的 UDP 承载。
pub(crate) const UOT_V2_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";
#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
const UOT_LEGACY_MAGIC: &str = "sp.udp-over-tcp.arpa";

#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UotVersion {
    V2,
    Legacy,
}

/// 识别 VLESS/VMess 目标是否为 UoT 魔数地址（与 sing-box 一致，精确匹配）。
#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
pub(crate) fn is_uot_domain(name: &str) -> bool {
    name == UOT_V2_MAGIC || name == UOT_LEGACY_MAGIC
}

#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
pub(crate) fn uot_version(target: &Target) -> Option<UotVersion> {
    let Host::Domain(name) = &target.host else {
        return None;
    };
    if name == UOT_V2_MAGIC {
        Some(UotVersion::V2)
    } else if name == UOT_LEGACY_MAGIC {
        Some(UotVersion::Legacy)
    } else {
        None
    }
}

/// 在已认证的 VLESS/VMess 字节流上承载 UoT；调用方负责先发送协议应答。
#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
pub(crate) async fn uot<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    ctx: Arc<Context>,
    inbound: String,
    version: UotVersion,
    user: Option<&str>,
) -> io::Result<()> {
    let framing = match version {
        UotVersion::V2 => {
            let request = timeout(
                Duration::from_millis(ctx.limits.handshake_timeout_ms),
                read_uot_request(&mut stream),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UoT 请求超时"))??;
            framing_uot(request)
        }
        UotVersion::Legacy => framing_uot(UotRequest {
            is_connect: false,
            destination: Target {
                host: Host::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                port: 0,
            },
        }),
    };
    framed(stream, ctx, inbound, framing, None, user).await
}

#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
struct UotRequest {
    is_connect: bool,
    destination: Target,
}

#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
fn framing_uot(request: UotRequest) -> Framing {
    Framing::Uot {
        is_connect: request.is_connect,
        destination: request.destination,
    }
}

/// 版本 2 的初始请求：1 字节 isConnect + SOCKS5 地址。
/// sing-box 以 Go `binary.Read` 读取 bool，仅接受 0/1；其他值不是合法请求。
#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
async fn read_uot_request<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<UotRequest> {
    let is_connect = match reader.read_u8().await? {
        0 => false,
        1 => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UoT isConnect 无效",
            ));
        }
    };
    let destination = read_socks_target(reader).await?;
    Ok(UotRequest {
        is_connect,
        destination,
    })
}

#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
async fn read_socks_target<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Target> {
    let host = match reader.read_u8().await? {
        1 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Host::Ip(Ipv4Addr::from(octets).into())
        }
        4 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Host::Ip(Ipv6Addr::from(octets).into())
        }
        3 => {
            let length = usize::from(reader.read_u8().await?);
            if length == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "UoT 目标域名无效",
                ));
            }
            let mut bytes = [0u8; 255];
            let domain = &mut bytes[..length];
            reader.read_exact(domain).await?;
            if !domain.iter().all(u8::is_ascii_graphic) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "UoT 目标域名无效",
                ));
            }
            let domain = std::str::from_utf8(domain)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "UoT 目标域名无效"))?;
            Host::Domain(domain.to_ascii_lowercase())
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UoT 目标地址类型无效",
            ));
        }
    };
    let port = reader.read_u16().await?;
    // 与 sing-box/SOCKS 地址语义一致：端口 0 是合法占位值。非 connect 模式的
    // 初始目标仅用于元数据，实际逐包目标在后续帧中给出。
    Ok(Target { host, port })
}

/// 逐包地址使用 UoT 自己的类型码：0x00 IPv4、0x01 IPv6、0x02 域名。
#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
async fn read_uot_address<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Target> {
    let host = match reader.read_u8().await? {
        0x00 => {
            let mut octets = [0u8; 4];
            reader.read_exact(&mut octets).await?;
            Host::Ip(Ipv4Addr::from(octets).into())
        }
        0x01 => {
            let mut octets = [0u8; 16];
            reader.read_exact(&mut octets).await?;
            Host::Ip(Ipv6Addr::from(octets).into())
        }
        0x02 => {
            let length = usize::from(reader.read_u8().await?);
            if length == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "UoT 域名无效"));
            }
            let mut bytes = [0u8; 255];
            let domain = &mut bytes[..length];
            reader.read_exact(domain).await?;
            if !domain.iter().all(u8::is_ascii_graphic) {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "UoT 域名无效"));
            }
            let domain = std::str::from_utf8(domain)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "UoT 域名无效"))?;
            Host::Domain(domain.to_ascii_lowercase())
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UoT 地址类型无效",
            ));
        }
    };
    let port = reader.read_u16().await?;
    Ok(Target { host, port })
}

#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
fn encode_uot_address(target: &Target) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(3 + 255 + 2);
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            out.push(0x00);
            out.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        Host::Domain(name) => {
            // 与读取侧及既有 VLESS/Trojan 地址规则一致：非空、至多 255 字节的 ASCII。
            if name.is_empty()
                || name.len() > 255
                || !name.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "UoT 域名无效"));
            }
            out.push(0x02);
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    Ok(out)
}

#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "trojan",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
#[derive(Clone)]
pub(super) enum Framing {
    #[cfg(feature = "trojan")]
    Trojan,
    #[cfg(feature = "vless")]
    Vless(Target),
    Uot {
        is_connect: bool,
        destination: Target,
    },
}
#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "trojan",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
impl Framing {
    pub(super) async fn read<R: AsyncRead + Unpin>(
        &self,
        reader: &mut R,
        max: usize,
    ) -> io::Result<Option<(Target, Vec<u8>)>> {
        // 只将帧边界干净EOF映射会话结束；原始WS截断已由承载返回错误。
        // 首字节仅回放给原codec一次，半地址/长度/载荷仍由原codec拒绝。
        let mut first = [0];
        if reader.read(&mut first).await? == 0 {
            return Ok(None);
        }
        let mut prefixed = first.as_slice().chain(reader);
        match self {
            #[cfg(feature = "trojan")]
            Self::Trojan => trojan::read_datagram(&mut prefixed, max).await.map(Some),
            #[cfg(feature = "vless")]
            Self::Vless(target) => Ok(Some((
                target.clone(),
                vless::read_datagram(&mut prefixed, max).await?,
            ))),
            Self::Uot {
                is_connect,
                destination,
            } => {
                let (target, length) = if *is_connect {
                    (destination.clone(), usize::from(prefixed.read_u16().await?))
                } else {
                    let target = read_uot_address(&mut prefixed).await?;
                    (target, usize::from(prefixed.read_u16().await?))
                };
                if length > max {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "UoT 载荷过长"));
                }
                let mut payload = vec![0u8; length];
                prefixed.read_exact(&mut payload).await?;
                Ok(Some((target, payload)))
            }
        }
    }

    pub(super) fn encode(&self, target: &Target, payload: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            #[cfg(feature = "trojan")]
            Self::Trojan => trojan::encode_datagram(target, payload),
            #[cfg(feature = "vless")]
            Self::Vless(_) => vless::encode_datagram(payload),
            Self::Uot { is_connect, .. } => {
                if payload.len() > u16::MAX as usize {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "UoT 载荷过长"));
                }
                let mut out = if *is_connect {
                    Vec::with_capacity(2 + payload.len())
                } else {
                    encode_uot_address(target)?
                };
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                out.extend_from_slice(payload);
                Ok(out)
            }
        }
    }

    fn discards_empty(&self) -> bool {
        #[cfg(feature = "vless")]
        {
            matches!(self, Self::Vless(_))
        }
        #[cfg(not(feature = "vless"))]
        {
            false
        }
    }
}

#[cfg_attr(
    not(any(
        feature = "vless",
        feature = "vmess",
        feature = "trojan",
        feature = "shadowsocks",
        feature = "anytls",
        feature = "naive"
    )),
    allow(dead_code)
)]
pub(super) async fn framed<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    #[cfg_attr(not(feature = "vless"), allow(unused_mut))] mut stream: S,
    ctx: Arc<Context>,
    inbound: String,
    framing: Framing,
    lease: Option<Lease>,
    user: Option<&str>,
) -> io::Result<()> {
    let traffic = user.map(|user| ctx.stats.user_counter(&inbound, user));
    // 准入在申请关联槽之前：到期账户不应开新 UDP 关联。
    if !ctx.stats.admit_user(&inbound, user) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "账户配额已用尽或已到期",
        ));
    }
    let _slot = ctx
        .udp_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "UDP 关联上限"))?;
    let _gauge = ctx.stats.enter(Gauge::Udp);
    #[cfg(feature = "vless")]
    if matches!(&framing, Framing::Vless(_)) {
        timeout(
            Duration::from_millis(ctx.limits.handshake_timeout_ms),
            vless::reply(&mut stream),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP 应答超时"))??;
    }
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel(ctx.limits.udp_queue_packets);
    let mut reader_tasks = JoinSet::new();
    let reader_ctx = ctx.clone();
    let reader_framing = framing.clone();
    let reader_lease = lease.clone();
    // 帧读取在独立任务中完成；select 取消其它分支时不丢失已消费的半帧。
    reader_tasks.spawn(ctx.children.track_future(async move {
        let _lease = reader_lease;
        loop {
            match reader_framing
                .read(&mut reader, reader_ctx.limits.max_udp_payload)
                .await
            {
                Ok(None) => break,
                Ok(Some((target, payload))) => {
                    if payload.is_empty() && reader_framing.discards_empty() {
                        reader_ctx.stats.drop_packet();
                        // 连续空帧不应占满一个执行线程；空帧也不延长空闲期限。
                        tokio::task::yield_now().await;
                        continue;
                    }
                    let Some(packet) = Packet::reserve(&reader_ctx, target, payload) else {
                        reader_ctx.stats.drop_packet();
                        continue;
                    };
                    if let Err(error) = tx.try_send(Ok(packet)) {
                        if matches!(error, mpsc::error::TrySendError::Closed(_)) {
                            break;
                        }
                        reader_ctx.stats.drop_packet();
                    }
                }
                Err(error) => {
                    let _ = tx.send(Err(error)).await;
                    break;
                }
            }
        }
    }));
    let (mut assoc, mut replies) = Association::with_lease(ctx.clone(), inbound, lease);
    assoc.traffic = traffic.clone();
    let idle = Duration::from_millis(ctx.limits.udp_idle_timeout_ms);
    let mut deadline = Instant::now() + idle;
    let result = async {
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break,
                item = rx.recv() => {
                    let Some(item) = item else { break; };
                    let packet = item?;
                    if timeout(Duration::from_millis(ctx.limits.dial_timeout_ms), assoc.send(packet.target, &packet.payload)).await.is_ok_and(|r| r.is_ok()) {
                        deadline = Instant::now() + idle;
                    } else { ctx.stats.drop_packet(); }
                }
                Some(packet) = replies.recv() => {
                    if packet.payload.is_empty() && framing.discards_empty() {
                        ctx.stats.drop_packet();
                        continue;
                    }
                    let frame = framing.encode(&packet.target, &packet.payload)?;
                    timeout(idle, async {
                        writer.write_all(&frame).await?;
                        writer.flush().await
                    }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP 写入超时"))??;
                    ctx.stats.downlink.fetch_add(packet.payload.len() as u64, Ordering::Relaxed);
                    if let Some(traffic) = &traffic {
                        traffic.add(false, packet.payload.len());
                    }
                    deadline = Instant::now() + idle;
                }
            }
        }
        Ok(())
    }.await;
    reader_tasks.abort_all();
    while reader_tasks.join_next().await.is_some() {}
    assoc.close().await;
    result
}
