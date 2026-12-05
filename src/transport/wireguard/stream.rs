use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::stack::{Inner, Stack};

/// 一条经 WireGuard 隧道承载的 TCP 流。
pub(super) struct WireguardStream {
    pub(super) stack: Arc<Stack>,
    pub(super) handle: SocketHandle,
    pub(super) closed: bool,
}

impl WireguardStream {
    fn poll_stack(&self, context: &mut TaskContext<'_>, write: bool) -> Poll<io::Result<()>> {
        let mut inner = self.inner();
        let closed = inner.closed;
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        let state = socket.state();
        let ready = if write {
            socket.can_send()
                || matches!(
                    state,
                    tcp::State::Closed
                        | tcp::State::TimeWait
                        | tcp::State::Closing
                        | tcp::State::FinWait1
                        | tcp::State::FinWait2
                        | tcp::State::LastAck
                )
        } else {
            socket.can_recv()
                || matches!(
                    state,
                    tcp::State::Closed
                        | tcp::State::TimeWait
                        | tcp::State::CloseWait
                        | tcp::State::LastAck
                        | tcp::State::Closing
                )
        };
        if ready {
            return Poll::Ready(Ok(()));
        }
        if closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WireGuard 隧道已关闭",
            )));
        }
        let waker = context.waker();
        if !inner
            .wakers
            .iter()
            .any(|existing| existing.will_wake(waker))
        {
            inner.wakers.push(waker.clone());
        }
        // 绝不在注册 waker 后立即调用 pump()，否则 pump 会立刻唤醒自己导致 100% CPU 空转。
        Poll::Pending
    }

    fn inner(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.stack
            .inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

impl AsyncRead for WireguardStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed || buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match this.poll_stack(context, false) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let (received, ended) =
                    {
                        let mut inner = this.inner();
                        let socket = inner.sockets.get_mut::<tcp::Socket>(this.handle);
                        if socket.can_recv() {
                            let length = socket.recv_slice(buffer.initialize_unfilled()).map_err(
                                |error| io::Error::other(format!("wireguard 读取失败: {error:?}")),
                            )?;
                            buffer.advance(length);
                            (length > 0, false)
                        } else {
                            (
                                false,
                                !socket.may_recv()
                                    || matches!(
                                        socket.state(),
                                        tcp::State::Closed | tcp::State::TimeWait
                                    ),
                            )
                        }
                    };
                if received {
                    this.stack.pump();
                }
                if ended {
                    this.closed = true;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for WireguardStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wireguard TCP 已关闭",
            )));
        }
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match this.poll_stack(context, true) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let length = {
                    let mut inner = this.inner();
                    let closed = inner.closed;
                    let socket = inner.sockets.get_mut::<tcp::Socket>(this.handle);
                    if !socket.may_send() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "wireguard TCP 写方向已关闭",
                        )));
                    }
                    match socket.send_slice(buffer) {
                        Ok(0) => {
                            if closed {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "WireGuard 隧道已关闭",
                                )));
                            }
                            let waker = context.waker();
                            if !inner
                                .wakers
                                .iter()
                                .any(|existing| existing.will_wake(waker))
                            {
                                inner.wakers.push(waker.clone());
                            }
                            return Poll::Pending;
                        }
                        Ok(length) => length,
                        Err(_) => {
                            if closed {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::BrokenPipe,
                                    "WireGuard 隧道已关闭",
                                )));
                            }
                            let waker = context.waker();
                            if !inner
                                .wakers
                                .iter()
                                .any(|existing| existing.will_wake(waker))
                            {
                                inner.wakers.push(waker.clone());
                            }
                            return Poll::Pending;
                        }
                    }
                };
                this.stack.pump();
                Poll::Ready(Ok(length))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.stack.pump();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.closed {
            this.closed = true;
            {
                let mut inner = this.inner();
                inner.sockets.get_mut::<tcp::Socket>(this.handle).close();
            }
            this.stack.pump();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for WireguardStream {
    fn drop(&mut self) {
        let mut inner = self.inner();
        // 直接移除会中止连接（RST 语义）；FIN 由显式 `close` 承担。
        inner.sockets.remove(self.handle);
    }
}
