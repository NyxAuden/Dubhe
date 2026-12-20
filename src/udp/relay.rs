//! `Association` 各代理出站协议的 UDP 中继建连与逐目标隧道管理。

use super::*;

impl Association {
    pub(super) fn establish_relay(
        &mut self,
        proxy: Arc<ProxyOutbound>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + '_>> {
        // 多协议拨号状态机只在建立关联时分配，避免嵌入每个 UDP 数据面的 future。
        Box::pin(self.establish_relay_impl(proxy))
    }

    async fn establish_relay_impl(&mut self, proxy: Arc<ProxyOutbound>) -> io::Result<()> {
        let uplink = match proxy.kind {
            crate::config::OutboundKind::Socks5 => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let connection = crate::forward::dial_udp_relay(&self.ctx, &proxy).await?;
                let socket = connection.socket;
                let read = socket.clone();
                let (tx, session, native, ctx) = self.reader_params();
                let mut tasks = JoinSet::new();
                let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
                let last_received = last_used.clone();
                let tracker = ctx.children.clone();
                let lease = self.lease.clone();
                let failure = self.failure_guard();
                tasks.spawn(tracker.track_future(async move {
                    let _lease = lease;
                    let _failure = failure;
                    let mut slab = UdpRecvSlab::new(ctx.limits.max_udp_payload.saturating_add(300));
                    while let Ok(n) = slab.recv(&read).await {
                        let Some((target, header_len, payload_len)) =
                            crate::outbound::socks5_udp_parse(slab.as_slice()).map(
                                |(target, payload)| (target, n - payload.len(), payload.len()),
                            )
                        else {
                            slab.discard();
                            ctx.stats.drop_packet();
                            continue;
                        };
                        if payload_len > ctx.limits.max_udp_payload {
                            slab.discard();
                            ctx.stats.drop_packet();
                            continue;
                        }
                        let Ok(permit) = ctx
                            .udp_bytes
                            .clone()
                            .try_acquire_many_owned(payload_len.max(1) as u32)
                        else {
                            slab.discard();
                            ctx.stats.drop_packet();
                            continue;
                        };
                        let mut packet =
                            Packet::with_permit(target, slab.take_bytes_after(header_len), permit);
                        packet.session = session;
                        packet.native = native;
                        if tx.try_send(packet).is_err() {
                            ctx.stats.drop_packet();
                        } else {
                            *last_received
                                .lock()
                                .unwrap_or_else(|error| error.into_inner()) = Instant::now();
                        }
                    }
                }));
                let control = if self.fixed.is_some() {
                    let mut control = connection.control;
                    let guard = self.failure_guard();
                    tasks.spawn(tracker.track_future(async move {
                        let _failure = guard;
                        let mut byte = [0];
                        let _ = control.read(&mut byte).await; // EOF/错误都使固定请求结束。
                    }));
                    None
                } else {
                    Some(connection.control)
                };
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Socks5 {
                        socket,
                        _control: control,
                    },
                    tasks,
                    last_used,
                });
                return Ok(());
            }
            #[cfg(feature = "shadowsocks")]
            crate::config::OutboundKind::Shadowsocks => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                if proxy
                    .driver::<crate::outbound::drivers::ShadowsocksDriver>()
                    .is_some_and(|driver| driver.udp_over_tcp)
                {
                    let mut stream = self.ctx.dial_proxy_endpoint(&proxy).await?;
                    stream = crate::outbound::shadowsocks_connect(
                        stream,
                        &proxy,
                        &shadowsocks_uot_target(),
                    )?;
                    // UoT v2 请求：isConnect=false + 占位地址；逐包目标在帧内。
                    stream.write_all(&[0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    stream.flush().await?;
                    let (mut read, write) = tokio::io::split(stream);
                    let (tx, session, native, ctx) = self.reader_params();
                    let mut tasks = JoinSet::new();
                    let tracker = ctx.children.clone();
                    let lease = self.lease.clone();
                    let failure = self.failure_guard();
                    tasks.spawn(tracker.track_future(async move {
                        let _lease = lease;
                        let _failure = failure;
                        let framing = Framing::Uot {
                            is_connect: false,
                            destination: shadowsocks_uot_target(),
                        };
                        loop {
                            let (target, payload) =
                                match framing.read(&mut read, ctx.limits.max_udp_payload).await {
                                    Ok(Some(packet)) => packet,
                                    Ok(None) | Err(_) => break,
                                };
                            let Some(mut packet) = Packet::reserve(&ctx, target, payload) else {
                                ctx.stats.drop_packet();
                                continue;
                            };
                            packet.session = session;
                            packet.native = native;
                            if tx.try_send(packet).is_err() {
                                ctx.stats.drop_packet();
                            }
                        }
                    }));
                    let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
                    self.relay = Some(Relay {
                        proxy,
                        uplink: Uplink::ShadowsocksUot(write),
                        tasks,
                        last_used,
                    });
                    return Ok(());
                }
                let (context, config) = crate::outbound::shadowsocks_udp_config(&proxy)?;
                let socket = Arc::new(
                    ::shadowsocks::relay::udprelay::ProxySocket::connect(context, &config)
                        .await
                        .map_err(|error| {
                            io::Error::other(format!("Shadowsocks UDP 连接失败: {error}"))
                        })?,
                );
                let client_session = random_session_id();
                let read = socket.clone();
                let (tx, session, native, ctx) = self.reader_params();
                let mut tasks = JoinSet::new();
                let tracker = ctx.children.clone();
                let lease = self.lease.clone();
                let failure = self.failure_guard();
                tasks.spawn(tracker.track_future(async move {
                    let _lease = lease;
                    let _failure = failure;
                    let expected_session = client_session;
                    let mut buffer = vec![
                        0;
                        ctx.limits
                            .max_udp_payload
                            .saturating_add(300)
                            .clamp(2048, 65536)
                    ];
                    loop {
                        let (length, address, _, control) =
                            match read.recv_with_ctrl(&mut buffer).await {
                                Ok(value) => value,
                                Err(_) => break,
                            };
                        // 服务端回包必须属于本关联的客户端会话，避免错投。
                        if control
                            .is_some_and(|control| control.client_session_id != expected_session)
                        {
                            ctx.stats.drop_packet();
                            continue;
                        }
                        if length > ctx.limits.max_udp_payload {
                            ctx.stats.drop_packet();
                            continue;
                        }
                        let target = from_shadowsocks_address(address);
                        let Some(mut packet) =
                            Packet::reserve_slice(&ctx, target, &buffer[..length])
                        else {
                            ctx.stats.drop_packet();
                            continue;
                        };
                        packet.session = session;
                        packet.native = native;
                        if tx.try_send(packet).is_err() {
                            ctx.stats.drop_packet();
                        }
                    }
                }));
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Shadowsocks {
                        socket,
                        session: client_session,
                        packet: 0,
                    },
                    tasks,
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "trojan")]
            crate::config::OutboundKind::Trojan => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
                crate::outbound::trojan_udp_connect(&mut stream, &proxy).await?;
                let (mut read, write) = tokio::io::split(stream);
                let (tx, session, native, ctx) = self.reader_params();
                let mut tasks = JoinSet::new();
                let tracker = ctx.children.clone();
                let lease = self.lease.clone();
                let failure = self.failure_guard();
                let max = ctx.limits.max_udp_payload;
                tasks.spawn(tracker.track_future(async move {
                    let _lease = lease;
                    let _failure = failure;
                    loop {
                        let Ok((target, payload)) =
                            crate::protocol::trojan::read_datagram(&mut read, max).await
                        else {
                            break;
                        };
                        let Some(mut packet) = Packet::reserve(&ctx, target, payload) else {
                            ctx.stats.drop_packet();
                            continue;
                        };
                        packet.session = session;
                        packet.native = native;
                        if tx.try_send(packet).is_err() {
                            ctx.stats.drop_packet();
                        }
                    }
                }));
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Trojan(write),
                    tasks,
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "anytls")]
            crate::config::OutboundKind::Anytls => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                // 与TCP共用同一出站池/方案；先取空闲会话，池空才经原工厂拨号。
                let mut stream = self
                    .ctx
                    .connect_selected(Some(&proxy), &shadowsocks_uot_target())
                    .await?;
                stream.write_all(&[0, 1, 0, 0, 0, 0, 0, 0]).await?;
                stream.flush().await?;
                let (mut read, write) = tokio::io::split(stream);
                let (tx, session, native, ctx) = self.reader_params();
                let mut tasks = JoinSet::new();
                let tracker = ctx.children.clone();
                let lease = self.lease.clone();
                let failure = self.failure_guard();
                tasks.spawn(tracker.track_future(async move {
                    let _lease = lease;
                    let _failure = failure;
                    let framing = Framing::Uot {
                        is_connect: false,
                        destination: shadowsocks_uot_target(),
                    };
                    loop {
                        let (target, payload) =
                            match framing.read(&mut read, ctx.limits.max_udp_payload).await {
                                Ok(Some(packet)) => packet,
                                Ok(None) | Err(_) => break,
                            };
                        let Some(mut packet) = Packet::reserve(&ctx, target, payload) else {
                            ctx.stats.drop_packet();
                            continue;
                        };
                        packet.session = session;
                        packet.native = native;
                        if tx.try_send(packet).is_err() {
                            ctx.stats.drop_packet();
                        }
                    }
                }));
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::AnytlsUot(write),
                    tasks,
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "hysteria2")]
            crate::config::OutboundKind::Hysteria2 => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let prepared = proxy
                    .driver::<crate::outbound::drivers::Hysteria2Driver>()
                    .map(|driver| driver.prepared.clone())
                    .ok_or_else(|| io::Error::other("Hysteria2 出站未初始化"))?;
                let parts = prepared.open_udp(&self.ctx).await?;
                let keepalive = parts.keepalive();
                let crate::transport::hysteria2::UdpParts {
                    sender, receiver, ..
                } = parts;
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Hysteria2 {
                        sender,
                        _keepalive: keepalive,
                    },
                    tasks: self.spawn_udp_reader(UdpReader::Hysteria2(receiver)),
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "tuic")]
            crate::config::OutboundKind::Tuic => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let driver = proxy
                    .driver::<crate::outbound::drivers::TuicDriver>()
                    .ok_or_else(|| io::Error::other("TUIC 出站未初始化"))?;
                let parts = driver.prepared.open_udp(&self.ctx, driver.udp_mode).await?;
                let keepalive = parts.keepalive();
                let crate::transport::tuic_client::UdpParts {
                    sender, receiver, ..
                } = parts;
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::Tuic {
                        sender,
                        _keepalive: keepalive,
                    },
                    tasks: self.spawn_udp_reader(UdpReader::Tuic(receiver)),
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "trusttunnel")]
            crate::config::OutboundKind::TrustTunnel => {
                let stream =
                    crate::transport::trusttunnel::client::open_udp(&self.ctx, &proxy).await?;
                let (read, write) = tokio::io::split(stream);
                let max_payload = self.ctx.limits.max_udp_payload.min(65_535);
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::TrustTunnel(write),
                    tasks: self.spawn_udp_reader(UdpReader::TrustTunnel { read, max_payload }),
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            #[cfg(feature = "sudoku")]
            crate::config::OutboundKind::Sudoku => {
                let driver = proxy
                    .driver::<crate::protocol::sudoku::SudokuDriver>()
                    .ok_or_else(|| io::Error::other("Sudoku 出站未初始化"))?;
                let stream = driver.open_uot(&self.ctx, &proxy).await?;
                let (read, write) = tokio::io::split(stream);
                let max_payload = self.ctx.limits.max_udp_payload.min(65_535);
                self.relay = Some(Relay {
                    proxy,
                    uplink: Uplink::SudokuUot(write),
                    tasks: self.spawn_udp_reader(UdpReader::SudokuUot { read, max_payload }),
                    last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                });
                return Ok(());
            }
            crate::config::OutboundKind::Wireguard
            | crate::config::OutboundKind::Nw3Vector
            | crate::config::OutboundKind::Snell
            | crate::config::OutboundKind::Naive => {
                #[cfg(feature = "naive")]
                if proxy.kind == crate::config::OutboundKind::Naive
                    && !proxy
                        .driver::<crate::outbound::drivers::NaiveDriver>()
                        .is_some_and(|driver| driver.options.udp_over_tcp)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "Naive出站UDP未启用UoT",
                    ));
                }
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式 UDP 出站未实现",
                    ));
                }
                Uplink::Datagrams(HashMap::new())
            }
            #[cfg(feature = "vless")]
            crate::config::OutboundKind::Vless => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                Uplink::Vless(HashMap::new())
            }
            #[cfg(feature = "vmess")]
            crate::config::OutboundKind::Vmess => {
                if proxy.via.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "链式出站不支持 UDP",
                    ));
                }
                let vmess = proxy
                    .driver::<crate::outbound::drivers::VmessDriver>()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站未初始化")
                    })?;
                match vmess.packet_encoding {
                    None => Uplink::Vmess(HashMap::new()),
                    Some(crate::config::VmessPacketEncoding::PacketAddr) => {
                        let uuid = vmess.uuid.ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站缺少 uuid")
                        })?;
                        let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
                        let sentinel = Target {
                            host: Host::Domain("sp.packet-addr.v2fly.arpa".into()),
                            port: 0,
                        };
                        let state = vmess_wire::client::handshake(
                            &mut stream,
                            &uuid,
                            &sentinel,
                            vmess.cipher.unwrap_or(3),
                            2,
                        )
                        .await?;
                        let (read, write) = vmess_wire::body::split_client(
                            stream,
                            state.security,
                            state.options,
                            state.key,
                            state.iv,
                        )?;
                        self.relay = Some(Relay {
                            proxy,
                            uplink: Uplink::VmessPacketAddr(Box::new(write)),
                            tasks: self
                                .spawn_udp_reader(UdpReader::VmessPacketAddr(Box::new(read))),
                            last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                        });
                        return Ok(());
                    }
                    Some(crate::config::VmessPacketEncoding::Xudp) => {
                        let uuid = vmess.uuid.ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站缺少 uuid")
                        })?;
                        let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
                        let dummy = Target {
                            host: Host::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                            port: 0,
                        };
                        let state = vmess_wire::client::handshake(
                            &mut stream,
                            &uuid,
                            &dummy,
                            vmess.cipher.unwrap_or(3),
                            3,
                        )
                        .await?;
                        let body = vmess_wire::body::Stream::new_client(
                            stream,
                            state.security,
                            state.options,
                            state.key,
                            state.iv,
                        )?;
                        let (read, writer) = tokio::io::split(body);
                        let budget = self.ctx.udp_bytes.clone();
                        self.relay = Some(Relay {
                            proxy,
                            uplink: Uplink::VmessXudp {
                                writer: Box::new(writer),
                                started: false,
                            },
                            tasks: self.spawn_udp_reader(UdpReader::VmessXudp(Box::new(
                                VmessXudpReader {
                                    read,
                                    budget,
                                    last_target: None,
                                },
                            ))),
                            last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
                        });
                        return Ok(());
                    }
                }
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "该上游出站不支持 UDP",
                ));
            }
        };
        self.relay = Some(Relay {
            proxy,
            uplink,
            tasks: JoinSet::new(),
            last_used: Arc::new(std::sync::Mutex::new(Instant::now())),
        });
        Ok(())
    }

    /// 为 IP 隧道/NW3 建立一个固定目标 UDP 会话。任务拥有会话和有界发送队列，
    /// 不共享可串目标的读游标；取消发送后结束该 Flow，不能继续使用部分帧。
    pub(super) fn open_datagram_target<'a>(
        &'a mut self,
        target: &'a Target,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>> {
        Box::pin(self.open_datagram_target_impl(target))
    }

    async fn open_datagram_target_impl(&mut self, target: &Target) -> io::Result<()> {
        let proxy = self
            .relay
            .as_ref()
            .ok_or_else(|| io::Error::other("UDP 中继缺失"))?
            .proxy
            .clone();
        let count = match &self.relay.as_ref().expect("已检查").uplink {
            Uplink::Datagrams(targets) => targets.len(),
            _ => return Err(io::Error::other("不是逐目标 UDP 中继")),
        };
        if count >= self.ctx.limits.max_udp_targets {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "UDP 目标会话上限",
            ));
        }
        let mut session = proxy
            .driver
            .open_datagram_target(&self.ctx, &proxy, target)
            .await?;
        let (sender, mut requests) =
            mpsc::channel::<DatagramRequest>(self.ctx.limits.udp_queue_packets);
        let (tx, session_id, native, ctx) = self.reader_params();
        let origin = target.clone();
        let idle = Duration::from_millis(ctx.limits.udp_idle_timeout_ms);
        let write_timeout = Duration::from_millis(ctx.limits.dial_timeout_ms);
        let last_used = Arc::new(std::sync::Mutex::new(Instant::now()));
        let activity = last_used.clone();
        let tracker = ctx.children.clone();
        let lease = self.lease.clone();
        let failure = self.failure_guard();
        let fixed = self.fixed.is_some();
        let relay = self.relay.as_mut().expect("会话建立中中继仍存在");
        while relay.tasks.try_join_next().is_some() {}
        let task = relay.tasks.spawn(tracker.track_future(async move {
            let _lease = lease;
            let _failure = failure;
            let mut deadline = Instant::now() + idle;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline), if !fixed => break,
                    request = requests.recv() => {
                        let Some(mut request) = request else { break };
                        if request.completion.is_closed() { continue; }
                        let result = tokio::select! {
                            biased;
                            _ = request.completion.closed() => break,
                            result = timeout(write_timeout, session.send(&request.payload)) =>
                                result.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "隧道 UDP 发送超时"))),
                        };
                        let fatal = result.as_ref().is_err_and(|error| !matches!(error.kind(),
                            io::ErrorKind::InvalidInput | io::ErrorKind::WouldBlock));
                        if result.is_ok() {
                            deadline = Instant::now() + idle;
                            *activity.lock().unwrap_or_else(|error| error.into_inner()) = Instant::now();
                        }
                        let _ = request.completion.send(result);
                        if fatal { break; }
                    }
                    response = session.recv() => {
                        let payload = match response { Ok(payload) => payload, Err(_) => break };
                        if payload.len() > ctx.limits.max_udp_payload { ctx.stats.drop_packet(); continue; }
                        let Some(mut packet) = Packet::reserve(&ctx, origin.clone(), payload) else {
                            ctx.stats.drop_packet(); continue;
                        };
                        packet.session = session_id;
                        packet.native = native;
                        if tx.try_send(packet).is_err() { ctx.stats.drop_packet(); }
                        deadline = Instant::now() + idle;
                        *activity.lock().unwrap_or_else(|error| error.into_inner()) = Instant::now();
                    }
                }
            }
            let _ = timeout(Duration::from_millis(500), session.close()).await;
        }));
        if let Uplink::Datagrams(targets) = &mut relay.uplink {
            targets.insert(
                target.clone(),
                TargetDatagram {
                    sender,
                    task,
                    last_used,
                },
            );
        }
        Ok(())
    }

    /// 启动多目标聚合 UDP 回包循环；接收端与连接保活随任务存活。
    #[cfg(any(
        feature = "hysteria2",
        feature = "tuic",
        feature = "vmess",
        feature = "trusttunnel",
        feature = "sudoku"
    ))]
    fn spawn_udp_reader(&self, mut receiver: UdpReader) -> JoinSet<()> {
        let (tx, session, native, ctx) = self.reader_params();
        let mut tasks = JoinSet::new();
        let tracker = ctx.children.clone();
        let lease = self.lease.clone();
        let failure = self.failure_guard();
        tasks.spawn(tracker.track_future(async move {
            let _lease = lease;
            let _failure = failure;
            loop {
                let (target, payload) = match receiver.recv().await {
                    Ok(packet) => packet,
                    Err(_) => break,
                };
                if payload.len() > ctx.limits.max_udp_payload {
                    ctx.stats.drop_packet();
                    continue;
                }
                let Some(mut packet) = Packet::reserve(&ctx, target, payload) else {
                    ctx.stats.drop_packet();
                    continue;
                };
                packet.session = session;
                packet.native = native;
                if tx.try_send(packet).is_err() {
                    ctx.stats.drop_packet();
                }
            }
        }));
        tasks
    }

    pub(super) fn reader_params(&self) -> ReaderParams {
        (self.tx.clone(), self.session, self.native, self.ctx.clone())
    }

    /// 为 VLESS UDP 建立某个目标专用的隧道并启动读取任务。
    #[cfg(feature = "vless")]
    pub(super) async fn open_vless_tunnel(&mut self, target: &Target) -> io::Result<()> {
        let Some(relay) = self.relay.as_ref() else {
            return Err(io::Error::other("UDP 中继未建立"));
        };
        if relay.proxy.via.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "链式出站不支持 UDP",
            ));
        }
        let proxy = relay.proxy.clone();
        let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
        stream = crate::outbound::wrap_vless_encryption(stream, &proxy).await?;
        if let Err(error) = crate::outbound::vless_udp_connect(&mut stream, &proxy, target).await {
            if let Some(encryption) = proxy
                .driver::<crate::outbound::drivers::VlessDriver>()
                .and_then(|d| d.encryption.as_ref())
            {
                encryption.invalidate();
            }
            return Err(error);
        }
        let (mut read, write) = tokio::io::split(stream);
        let expected = target.clone();
        let (tx, session, native, ctx) = self.reader_params();
        let tracker = ctx.children.clone();
        let lease = self.lease.clone();
        let failure = self.failure_guard();
        let relay = self
            .relay
            .as_mut()
            .ok_or_else(|| io::Error::other("UDP 中继未建立"))?;
        relay.tasks.spawn(tracker.track_future(async move {
            let _lease = lease;
            let _failure = failure;
            loop {
                let mut length = [0u8; 2];
                if read.read_exact(&mut length).await.is_err() {
                    break;
                }
                let length = usize::from(u16::from_be_bytes(length));
                if length > ctx.limits.max_udp_payload {
                    ctx.stats.drop_packet();
                    break;
                }
                let mut payload = vec![0u8; length];
                if read.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let Some(mut packet) = Packet::reserve(&ctx, expected.clone(), payload) else {
                    ctx.stats.drop_packet();
                    continue;
                };
                packet.session = session;
                packet.native = native;
                if tx.try_send(packet).is_err() {
                    ctx.stats.drop_packet();
                }
            }
        }));
        if let Uplink::Vless(tunnels) = &mut relay.uplink {
            tunnels.insert(target.clone(), write);
        }
        *relay
            .last_used
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
        Ok(())
    }

    /// 为 VMess UDP 建立某个目标专用的命令 2 隧道并启动读取任务。
    #[cfg(feature = "vmess")]
    pub(super) async fn open_vmess_tunnel(&mut self, target: &Target) -> io::Result<()> {
        let Some(relay) = self.relay.as_ref() else {
            return Err(io::Error::other("UDP 中继未建立"));
        };
        if relay.proxy.via.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "链式出站不支持 UDP",
            ));
        }
        let proxy = relay.proxy.clone();
        let vmess = proxy
            .driver::<crate::outbound::drivers::VmessDriver>()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站未初始化"))?;
        let uuid = vmess
            .uuid
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VMess 出站缺少 uuid"))?;
        let mut stream = self.ctx.dial_proxy_transport(&proxy, true).await?;
        let state =
            vmess_wire::client::handshake(&mut stream, &uuid, target, vmess.cipher.unwrap_or(3), 2)
                .await?;
        let (mut read, write) = vmess_wire::body::split_client(
            stream,
            state.security,
            state.options,
            state.key,
            state.iv,
        )?;
        let expected = target.clone();
        let (tx, session, native, ctx) = self.reader_params();
        let tracker = ctx.children.clone();
        let lease = self.lease.clone();
        let failure = self.failure_guard();
        let relay = self
            .relay
            .as_mut()
            .ok_or_else(|| io::Error::other("UDP 中继未建立"))?;
        relay.tasks.spawn(tracker.track_future(async move {
            let _lease = lease;
            let _failure = failure;
            loop {
                let payload = match read.packet().await {
                    Ok(Some(payload)) => payload,
                    Ok(None) => break,
                    Err(_) => break,
                };
                if payload.len() > ctx.limits.max_udp_payload {
                    ctx.stats.drop_packet();
                    continue;
                }
                let Some(mut packet) = Packet::reserve(&ctx, expected.clone(), payload) else {
                    ctx.stats.drop_packet();
                    continue;
                };
                packet.session = session;
                packet.native = native;
                if tx.try_send(packet).is_err() {
                    ctx.stats.drop_packet();
                }
            }
        }));
        if let Uplink::Vmess(tunnels) = &mut relay.uplink {
            tunnels.insert(target.clone(), write);
        }
        *relay
            .last_used
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
        Ok(())
    }
}
