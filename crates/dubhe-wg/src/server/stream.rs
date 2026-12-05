//! WireGuard 用户态隧道 TCP 流封装。

use super::*;

pub(super) struct TunnelTcpStream {
    pub(super) server: Arc<WireguardServer>,
    pub(super) key: FlowKey,
    pub(super) cancel: CancellationToken,
    pub(super) read_closed: bool,
    pub(super) write_closed: bool,
}

impl TunnelTcpStream {
    fn wait(&self, context: &mut TaskContext<'_>, write: bool) -> Poll<io::Result<()>> {
        let spawns = {
            let mut inner = self.server.inner.lock().unwrap_or_else(poisoned);
            if inner.closed || self.cancel.is_cancelled() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "WireGuard 服务端已关闭",
                )));
            }
            let Some(entry) = inner.flows.get(&self.key) else {
                return Poll::Ready(Ok(()));
            };
            let handle = entry.handle;
            let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
            let ready = if write {
                socket.can_send() || !socket.may_send()
            } else {
                socket.can_recv() || !socket.may_recv()
            };
            if ready {
                Some(self.server.pump_stack(&mut inner))
            } else {
                let waker = context.waker();
                if !inner
                    .wakers
                    .iter()
                    .any(|existing| existing.will_wake(waker))
                {
                    inner.wakers.push(waker.clone());
                }
                None
            }
        };
        if let Some(spawns) = spawns {
            self.server.spawn_tcp_relays(spawns);
            return Poll::Ready(Ok(()));
        }
        // 驱动 tick/收包会唤醒等待者；不能在 Pending 路径自唤醒造成忙轮询。
        Poll::Pending
    }
}

impl AsyncRead for TunnelTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_closed || buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match this.wait(context, false) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let mut inner = this.server.inner.lock().unwrap_or_else(poisoned);
                let Some(entry) = inner.flows.get(&this.key) else {
                    this.read_closed = true;
                    return Poll::Ready(Ok(()));
                };
                let handle = entry.handle;
                let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
                if socket.can_recv() {
                    let length =
                        socket
                            .recv_slice(buffer.initialize_unfilled())
                            .map_err(|error| {
                                io::Error::other(format!("WireGuard 服务端读取失败: {error:?}"))
                            })?;
                    buffer.advance(length);
                    if let Some(entry) = inner.flows.get_mut(&this.key) {
                        entry.last_activity = Instant::now();
                    }
                } else {
                    this.read_closed = true;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for TunnelTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WireGuard 服务端 TCP 已关闭",
            )));
        }
        match this.wait(context, true) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let mut inner = this.server.inner.lock().unwrap_or_else(poisoned);
                let Some(entry) = inner.flows.get(&this.key) else {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WireGuard 服务端 TCP 已移除",
                    )));
                };
                let handle = entry.handle;
                let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
                if !socket.may_send() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WireGuard 隧道 TCP 写方向已关闭",
                    )));
                }
                match socket.send_slice(buffer) {
                    Ok(length) => {
                        if let Some(entry) = inner.flows.get_mut(&this.key) {
                            entry.last_activity = Instant::now();
                        }
                        let spawns = this.server.pump_stack(&mut inner);
                        let pending = length == 0 && !buffer.is_empty();
                        if pending {
                            let waker = context.waker();
                            if !inner
                                .wakers
                                .iter()
                                .any(|existing| existing.will_wake(waker))
                            {
                                inner.wakers.push(waker.clone());
                            }
                        }
                        drop(inner);
                        this.server.spawn_tcp_relays(spawns);
                        if pending {
                            Poll::Pending
                        } else {
                            Poll::Ready(Ok(length))
                        }
                    }
                    Err(_) => {
                        // 缓冲区满：先推进协议栈腾出缓冲，再在注册 waker 后返回 Pending。
                        let spawns = this.server.pump_stack(&mut inner);
                        let waker = context.waker();
                        if !inner
                            .wakers
                            .iter()
                            .any(|existing| existing.will_wake(waker))
                        {
                            inner.wakers.push(waker.clone());
                        }
                        drop(inner);
                        this.server.spawn_tcp_relays(spawns);
                        Poll::Pending
                    }
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.server.pump();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_closed {
            this.write_closed = true;
            let spawns = {
                let mut inner = this.server.inner.lock().unwrap_or_else(poisoned);
                if !this.cancel.is_cancelled()
                    && let Some(entry) = inner.flows.get(&this.key)
                {
                    let handle = entry.handle;
                    inner.sockets.get_mut::<tcp::Socket>(handle).close();
                }
                this.server.pump_stack(&mut inner)
            };
            this.server.spawn_tcp_relays(spawns);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for TunnelTcpStream {
    fn drop(&mut self) {
        // 同五元组可能已被重新分配；旧任务析构不能关闭新的关联。
        if !self.cancel.is_cancelled() {
            self.server.release_flow(&self.key);
        }
    }
}

impl WireguardServer {
    /// 推动一次协议栈（重传定时器、smoltcp、加密）。测试与 relay 内部使用。
    fn pump(self: &Arc<Self>) {
        let spawns = {
            let mut inner = self.inner.lock().unwrap_or_else(poisoned);
            self.pump_stack(&mut inner)
        };
        self.spawn_tcp_relays(spawns);
    }
}
