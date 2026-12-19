//! 单目标路由适配 `RoutedUdp` 与 `RoutedDatagram`。

use super::*;

/// 单目标 UDP 代理适配；复用现有 Association 的路由、字节预算与上游中继。
/// 用于 WireGuard 等并非 VLESS/Trojan 帧的入口，不另建直连旁路。
#[cfg_attr(not(feature = "snell"), allow(dead_code))]
pub(crate) struct RoutedDatagram {
    pub payload: bytes::Bytes,
    _packet: Packet,
}

#[cfg_attr(not(feature = "snell"), allow(dead_code))]
pub(crate) struct RoutedUdp {
    pub(super) association: Association,
    replies: mpsc::Receiver<Packet>,
    target: Target,
    _slot: Option<OwnedSemaphorePermit>,
    _gauge: Option<crate::telemetry::Guard>,
}

#[cfg_attr(not(feature = "snell"), allow(dead_code))]
impl RoutedUdp {
    pub(crate) async fn new(
        ctx: Arc<Context>,
        inbound: String,
        target: Target,
    ) -> io::Result<Self> {
        ctx.udp_selected(&inbound, &target).await?;
        let slot = ctx
            .udp_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "UDP 关联上限"))?;
        let gauge = ctx.stats.enter(Gauge::Udp);
        let (association, replies) = Association::new(ctx, inbound);
        Ok(Self {
            association,
            replies,
            target,
            _slot: Some(slot),
            _gauge: Some(gauge),
        })
    }

    /// 在外层 UDP 会话已持有 `udp_slots` 与 `Gauge::Udp` 时创建子关联，
    /// 避免重复占用关联槽位与统计计数。
    pub(crate) async fn new_child(
        ctx: Arc<Context>,
        inbound: String,
        target: Target,
    ) -> io::Result<Self> {
        ctx.udp_selected(&inbound, &target).await?;
        let (association, replies) = Association::new(ctx, inbound);
        Ok(Self {
            association,
            replies,
            target,
            _slot: None,
            _gauge: None,
        })
    }

    /// 固定HTTP请求：原域名先选路，成功应答前解析/准备，不发送探测空包。
    ///
    /// DNS 返回多个地址时按顺序尝试准备，保留各出站已有的地址族选择能力
    /// （例如只有 IPv4 内层地址的 WireGuard 可在 IPv6 候选失败后换用
    /// IPv4）；成功的候选固定为请求目标，后续发送不再解析。
    #[cfg(test)]
    pub(crate) fn prepared(
        ctx: Arc<Context>,
        inbound: String,
        target: Target,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<Self>> + Send>> {
        Box::pin(async move {
            let selected = ctx.udp_selected(&inbound, &target).await?;
            let slot = ctx
                .udp_slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "UDP 关联上限"))?;
            let gauge = ctx.stats.enter(Gauge::Udp);
            let addresses = ctx.direct_addresses(&selected, &target).await?;
            if addresses.is_empty() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "UDP目标无可用地址"));
            }
            let deadline = Instant::now() + Duration::from_millis(ctx.limits.dial_timeout_ms);
            let mut last_error = None;
            for address in addresses {
                let target = Target::from(address);
                let mut selected = selected.clone();
                selected.resolved = Some(vec![address]);
                let (mut association, replies) = Association::new(ctx.clone(), inbound.clone());
                association.fixed = Some(Fixed {
                    selected: selected.clone(),
                    target: target.clone(),
                    failed: CancellationToken::new(),
                });
                let prepared = tokio::time::timeout_at(
                    deadline,
                    association.prepare_selected(selected.clone(), &target),
                )
                .await;
                match prepared {
                    Ok(Ok(())) => {
                        return Ok(Self {
                            association,
                            replies,
                            target,
                            _slot: Some(slot),
                            _gauge: Some(gauge),
                        });
                    }
                    Ok(Err(error)) => last_error = Some(error),
                    Err(_) => {
                        last_error =
                            Some(io::Error::new(io::ErrorKind::TimedOut, "UDP资源准备超时"));
                    }
                }
            }
            Err(last_error
                .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "UDP目标无可用地址")))
        })
    }

    pub(crate) async fn send(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > self.association.ctx.limits.max_udp_payload {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP 载荷过长"));
        }
        // 先领额度再复制：预算不足时不再白做一次 `to_vec`。
        let packet = Packet::reserve_slice(&self.association.ctx, self.target.clone(), payload)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "UDP 字节预算耗尽"))?;
        let result = timeout(
            Duration::from_millis(self.association.ctx.limits.dial_timeout_ms),
            self.association.send(packet.target, &packet.payload),
        )
        .await
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "UDP 出站拨号超时")));
        if result.as_ref().is_err_and(|error| {
            !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::InvalidInput
            )
        }) && let Some(fixed) = &self.association.fixed
        {
            fixed.failed.cancel();
        }
        result
    }

    /// 发送已完成字节额度预约的排队包，避免对 `udp_bytes` 二次扣额与拷贝。
    pub(crate) async fn send_queued(&mut self, packet: QueuedUplink) -> io::Result<()> {
        if packet.payload.len() > self.association.ctx.limits.max_udp_payload {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP 载荷过长"));
        }
        let result = timeout(
            Duration::from_millis(self.association.ctx.limits.dial_timeout_ms),
            self.association.send(self.target.clone(), &packet.payload),
        )
        .await
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "UDP 出站拨号超时")));
        if result.as_ref().is_err_and(|error| {
            !matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::InvalidInput
            )
        }) && let Some(fixed) = &self.association.fixed
        {
            fixed.failed.cancel();
        }
        result
    }

    pub(crate) async fn recv(&mut self) -> io::Result<RoutedDatagram> {
        let mut filtered = 0usize;
        loop {
            let mut packet = if let Some(fixed) = &self.association.fixed {
                tokio::select! { biased;
                    _ = fixed.failed.cancelled() => return Err(io::Error::new(io::ErrorKind::BrokenPipe, "固定UDP请求资源已失效")),
                    packet = self.replies.recv() => packet,
                }
            } else { self.replies.recv().await }
                .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "UDP 关联已关闭"))?;
            // 固定请求只接受已准备目标；SOCKS/UoT 等上游携带的来源地址不能
            // 把其它目标的回程注入该请求。非固定关联保持原有逐目标语义。
            if self
                .association
                .fixed
                .as_ref()
                .is_some_and(|fixed| packet.target != fixed.target)
            {
                self.association.ctx.stats.drop_packet();
                filtered += 1;
                if filtered.is_multiple_of(32) {
                    tokio::task::yield_now().await;
                }
                continue;
            }
            return Ok(RoutedDatagram {
                payload: std::mem::take(&mut packet.payload),
                _packet: packet,
            });
        }
    }

    #[cfg(feature = "wireguard")]
    pub(crate) fn received(&self, count: usize) {
        self.association
            .ctx
            .stats
            .downlink
            .fetch_add(count as u64, Ordering::Relaxed);
    }
}

impl Drop for RoutedUdp {
    fn drop(&mut self) {
        self.association.tasks.abort_all();
        for mapping in self.association.mappings.values() {
            mapping.task.abort();
        }
        if let Some(relay) = &mut self.association.relay {
            relay.tasks.abort_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[tokio::test]
    async fn new_child_and_send_queued_do_not_double_charge_budgets() {
        let value = serde_json::json!({
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"},
            "limits": {"udp_queue_bytes": 5, "udp_queue_packets": 4, "max_udp_associations": 1}
        });
        let ctx = Arc::new(Context::new(&Config::from_json(&value.to_string()).unwrap()).unwrap());
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = Target::from(peer.local_addr().unwrap());

        // 模拟外层会话已独占唯一的 udp_slots 与 Gauge::Udp。
        let _outer_slot = ctx.udp_slots.clone().try_acquire_owned().unwrap();
        let _outer_gauge = ctx.stats.enter(Gauge::Udp);
        assert_eq!(ctx.udp_slots.available_permits(), 0);
        assert_eq!(ctx.stats.snapshot().udp_associations, 1);

        let mut child = RoutedUdp::new_child(ctx.clone(), "socks".into(), target)
            .await
            .expect("new_child 不应重复申请 udp_slots");
        assert_eq!(ctx.udp_slots.available_permits(), 0);
        assert_eq!(ctx.stats.snapshot().udp_associations, 1);

        // 总预算刚好容纳一个 5 字节包；若 send_queued 再次扣额，这里会失败或耗尽额度。
        let permit = ctx.udp_bytes.clone().try_acquire_many_owned(5).unwrap();
        assert_eq!(ctx.udp_bytes.available_permits(), 0);
        let queued = QueuedUplink::from_reserved(b"hello".to_vec(), permit);
        child
            .send_queued(queued)
            .await
            .expect("send_queued 应直接复用已有字节额度");
        assert_eq!(
            ctx.udp_bytes.available_permits(),
            5,
            "发送完成释放 queued 后字节额度必须完整归还"
        );

        let mut buf = [0u8; 16];
        let (n, _) = timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello");

        drop(child);
        assert_eq!(ctx.stats.snapshot().udp_associations, 1);
    }
}
