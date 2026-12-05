use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};
use tokio_util::sync::PollSender;

use super::carrier::ClientInner;
use crate::{mux, session::Target};

/// Portal 侧的 Mux UDP 发送端；目标随每个数据报携带。
pub(crate) struct UdpSender {
    pub(super) id: u16,
    pub(super) client: Arc<ClientInner>,
}

impl UdpSender {
    pub(crate) async fn send(&self, target: &Target, payload: &[u8]) -> io::Result<()> {
        let frame = mux::encode_data(self.id, Some(target), payload)?;
        self.client
            .writer
            .send(frame)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "反向隧道已关闭"))
    }
}

impl Drop for UdpSender {
    fn drop(&mut self) {
        self.client.remove_udp(self.id);
        let _ = self.client.writer.try_send(mux::encode_end(self.id, true));
    }
}

pub(crate) struct UdpReceiver {
    pub(super) incoming: mpsc::Receiver<(Target, Vec<u8>)>,
}

impl UdpReceiver {
    pub(crate) async fn recv(&mut self) -> Option<(Target, Vec<u8>)> {
        self.incoming.recv().await
    }
}

pub(super) struct SessionStream {
    pub(super) id: u16,
    pub(super) client: Arc<ClientInner>,
    pub(super) incoming: mpsc::Receiver<Vec<u8>>,
    pub(super) outgoing: Option<PollSender<Vec<u8>>>,
    pub(super) buffer: Vec<u8>,
    pub(super) offset: usize,
    pub(super) shutdown: bool,
    /// 会话被异常终止（背压丢弃/载体断开）时为真。
    pub(super) failed: Arc<AtomicBool>,
    pub(super) queue_timeout_ms: u64,
    pub(super) shutdown_since: Option<std::time::Instant>,
}

impl SessionStream {
    fn sender(&mut self) -> &mut PollSender<Vec<u8>> {
        if self.outgoing.is_none() {
            self.outgoing = Some(PollSender::new(self.client.writer.clone()));
        }
        self.outgoing.as_mut().expect("发送端已初始化")
    }

    fn release(&self) {
        self.client
            .sessions
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.id);
    }
}

impl Drop for SessionStream {
    fn drop(&mut self) {
        self.release();
        if !self.shutdown {
            let _ = self.client.writer.try_send(mux::encode_end(self.id, false));
        }
    }
}

impl AsyncRead for SessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if this.offset < this.buffer.len() {
                let count = buf.remaining().min(this.buffer.len() - this.offset);
                buf.put_slice(&this.buffer[this.offset..this.offset + count]);
                this.offset += count;
                return Poll::Ready(Ok(()));
            }
            this.buffer.clear();
            this.offset = 0;
            match this.incoming.poll_recv(cx) {
                Poll::Ready(Some(payload)) => this.buffer = payload,
                Poll::Ready(None) if this.failed.load(Ordering::Acquire) => {
                    // 已交付的字节先给出，再报错：对端看到的是「连接被终止」，
                    // 不是一段被静默截断的完整数据。
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "反向会话因背压或载体断开被终止",
                    )));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SessionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.as_mut().get_mut();
        let frame = mux::encode_data(this.id, None, buf)?;
        let sender = this.sender();
        match sender.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                if sender.send_item(frame).is_err() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "反向隧道已关闭",
                    )));
                }
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "反向隧道已关闭",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.shutdown {
            return Poll::Ready(Ok(()));
        }
        // End 帧必须排进写队列后才算关闭；队列满时等待，超过
        // queue_timeout_ms 仍发不出去就返回 BrokenPipe（Portal 会一直留着
        // 对端连接，不能假装已经通知）。
        let since = *this
            .shutdown_since
            .get_or_insert_with(std::time::Instant::now);
        let deadline = Duration::from_millis(this.queue_timeout_ms);
        let delivered = {
            let id = this.id;
            let sender = this.sender();
            match sender.poll_reserve(cx) {
                Poll::Ready(Ok(())) => sender.send_item(mux::encode_end(id, false)).is_ok(),
                Poll::Ready(Err(_)) => false,
                Poll::Pending if since.elapsed() >= deadline => false,
                Poll::Pending => return Poll::Pending,
            }
        };
        this.shutdown = true;
        if !delivered {
            this.failed.store(true, Ordering::Release);
        }
        this.release();
        if delivered {
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "反向隧道无法发送结束帧",
            )))
        }
    }
}
