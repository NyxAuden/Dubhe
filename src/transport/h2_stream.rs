//! 通用 HTTP/2 `RecvStream` / `SendStream` 异步字节流适配器。
//!
//! 供标准 HTTP/2 CONNECT 入站与 XHTTP 传输共享，避免 `standard` 核心耦合 `transport-http`。

use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const STREAM_CHUNK: usize = 16 * 1024;

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "HTTP/2 流已关闭")
}

pub(crate) struct Tunnel<R, W> {
    reader: R,
    writer: W,
}

impl<R, W> Tunnel<R, W> {
    pub(crate) fn new(reader: R, writer: W) -> Self {
        Self { reader, writer }
    }
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for Tunnel<R, W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for Tunnel<R, W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

pub(crate) struct H2Reader {
    body: h2::RecvStream,
    current: Bytes,
    offset: usize,
}

impl H2Reader {
    pub(crate) fn new(body: h2::RecvStream) -> Self {
        Self {
            body,
            current: Bytes::new(),
            offset: 0,
        }
    }
}

impl AsyncRead for H2Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.offset < self.current.len() {
                let take = buf.remaining().min(self.current.len() - self.offset);
                buf.put_slice(&self.current[self.offset..self.offset + take]);
                self.offset += take;
                self.body
                    .flow_control()
                    .release_capacity(take)
                    .map_err(io::Error::other)?;
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(self.body.poll_data(cx)) {
                Some(Ok(next)) => {
                    self.current = next;
                    self.offset = 0;
                }
                Some(Err(error)) => return Poll::Ready(Err(io::Error::other(error))),
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

pub(crate) struct H2Writer {
    pub(crate) send: h2::SendStream<Bytes>,
    pending: Vec<u8>,
    offset: usize,
    pub(crate) finished: bool,
}

impl H2Writer {
    pub(crate) fn new(send: h2::SendStream<Bytes>) -> Self {
        Self {
            send,
            pending: Vec::new(),
            offset: 0,
            finished: false,
        }
    }
}

impl AsyncWrite for H2Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.finished {
            return Poll::Ready(Err(closed()));
        }
        while this.offset < this.pending.len() {
            if this.send.capacity() == 0 {
                this.send.reserve_capacity(this.pending.len() - this.offset);
                match this.send.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(Some(Err(error))) => {
                        return Poll::Ready(Err(io::Error::other(error)));
                    }
                    Poll::Ready(None) => return Poll::Ready(Err(closed())),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let take = this
                .send
                .capacity()
                .min(this.pending.len() - this.offset)
                .min(STREAM_CHUNK);
            if take == 0 {
                break;
            }
            this.send
                .send_data(
                    Bytes::copy_from_slice(&this.pending[this.offset..this.offset + take]),
                    false,
                )
                .map_err(io::Error::other)?;
            this.offset += take;
        }
        if this.offset == this.pending.len() {
            this.pending.clear();
            this.offset = 0;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut accepted = 0usize;
        while accepted < buf.len() {
            if this.send.capacity() == 0 {
                this.send.reserve_capacity(buf.len() - accepted);
                match this.send.poll_capacity(cx) {
                    Poll::Ready(Some(Ok(_))) => {}
                    Poll::Ready(Some(Err(error))) => {
                        return if accepted > 0 {
                            Poll::Ready(Ok(accepted))
                        } else {
                            Poll::Ready(Err(io::Error::other(error)))
                        };
                    }
                    Poll::Ready(None) => {
                        return if accepted > 0 {
                            Poll::Ready(Ok(accepted))
                        } else {
                            Poll::Ready(Err(closed()))
                        };
                    }
                    Poll::Pending => break,
                }
            }
            let take = this
                .send
                .capacity()
                .min(buf.len() - accepted)
                .min(STREAM_CHUNK);
            if take == 0 {
                break;
            }
            this.send
                .send_data(
                    Bytes::copy_from_slice(&buf[accepted..accepted + take]),
                    false,
                )
                .map_err(io::Error::other)?;
            accepted += take;
        }
        if accepted > 0 {
            Poll::Ready(Ok(accepted))
        } else {
            Poll::Pending
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.finished {
            this.finished = true;
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}
