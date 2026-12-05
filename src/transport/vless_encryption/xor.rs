use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::crypto::{Ctr, skip_header_len};
use super::{MAX_PLAINTEXT, MAX_RECORD, RECORD_HEADER};

/// 记录层之下的可选 XOR 混淆。
#[allow(clippy::large_enum_variant)] // 每个连接构造一次，热路径只匹配。
pub(super) enum Inner<S> {
    Plain(S),
    Xor(XorStream<S>),
}

impl<S: AsyncRead + Unpin> AsyncRead for Inner<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Xor(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Inner<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Xor(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Xor(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Xor(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// 与上游 `XorConn` 相同：只用 CTR 混淆 5 字节记录头，并按头部长度跳过密文。
pub(super) struct XorStream<S> {
    inner: S,
    out: Ctr,
    peer: Ctr,
    out_skip: usize,
    out_header: [u8; RECORD_HEADER],
    out_header_len: usize,
    in_skip: usize,
    in_header: [u8; RECORD_HEADER],
    in_header_len: usize,
    pending: Vec<u8>,
    pending_pos: usize,
    read_buffer: Vec<u8>,
    read_len: usize,
    read_pos: usize,
}

impl<S> XorStream<S> {
    pub(super) fn new(inner: S, out: Ctr, peer: Ctr, out_skip: usize, in_skip: usize) -> Self {
        Self {
            inner,
            out,
            peer,
            out_skip,
            out_header: [0u8; RECORD_HEADER],
            out_header_len: 0,
            in_skip,
            in_header: [0u8; RECORD_HEADER],
            in_header_len: 0,
            pending: Vec::new(),
            pending_pos: 0,
            read_buffer: vec![0u8; MAX_RECORD],
            read_len: 0,
            read_pos: 0,
        }
    }
}

impl<S: AsyncWrite + Unpin> XorStream<S> {
    /// 把已缓冲的混淆后字节尽量写出；返回是否全部写完。
    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(written)) => self.pending_pos += written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            }
        }
        self.pending.clear();
        self.pending_pos = 0;
        Poll::Ready(Ok(()))
    }
}

/// 与上游 `XorConn` 的逐段混淆逻辑一致：只混淆记录头，按头部声明跳过密文。
///
/// `outgoing` 表示 `data` 在调用时是明文（写路径）还是密文（读路径）。跳过
/// 长度必须取自明文头，因此写路径要在 XOR 前组合头部，读路径在 XOR 后组合。
fn xor_apply(
    ctr: &mut Ctr,
    skip: &mut usize,
    header: &mut [u8; RECORD_HEADER],
    header_len: &mut usize,
    data: &mut [u8],
    outgoing: bool,
) {
    let mut position = 0usize;
    while position < data.len() {
        let remaining = data.len() - position;
        if remaining <= *skip {
            *skip -= remaining;
            break;
        }
        position += *skip;
        *skip = 0;
        let need = RECORD_HEADER - *header_len;
        if data.len() - position < need {
            let tail = &mut data[position..];
            if outgoing {
                header[*header_len..*header_len + tail.len()].copy_from_slice(tail);
            }
            ctr.apply(tail);
            if !outgoing {
                header[*header_len..*header_len + tail.len()].copy_from_slice(tail);
            }
            *header_len += tail.len();
            break;
        }
        let mut combined = [0u8; RECORD_HEADER];
        if outgoing {
            combined[..*header_len].copy_from_slice(&header[..*header_len]);
            combined[*header_len..].copy_from_slice(&data[position..position + need]);
        }
        ctr.apply(&mut data[position..position + need]);
        if !outgoing {
            combined[..*header_len].copy_from_slice(&header[..*header_len]);
            combined[*header_len..].copy_from_slice(&data[position..position + need]);
        }
        *skip = skip_header_len(&combined);
        *header_len = 0;
        position += need;
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for XorStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_len {
                let available = this.read_len - this.read_pos;
                let take = available.min(buf.remaining());
                buf.put_slice(&this.read_buffer[this.read_pos..this.read_pos + take]);
                this.read_pos += take;
                return Poll::Ready(Ok(()));
            }
            let mut staged = ReadBuf::new(&mut this.read_buffer);
            match Pin::new(&mut this.inner).poll_read(cx, &mut staged) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let filled = staged.filled().len();
                    if filled == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    xor_apply(
                        &mut this.peer,
                        &mut this.in_skip,
                        &mut this.in_header,
                        &mut this.in_header_len,
                        &mut this.read_buffer[..filled],
                        false,
                    );
                    this.read_len = filled;
                    this.read_pos = 0;
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for XorStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.pending_pos < this.pending.len() {
            match this.flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }
        let take = buf.len().min(MAX_PLAINTEXT);
        this.pending.extend_from_slice(&buf[..take]);
        xor_apply(
            &mut this.out,
            &mut this.out_skip,
            &mut this.out_header,
            &mut this.out_header_len,
            &mut this.pending,
            true,
        );
        match this.flush_pending(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            // 已接受混淆后的字节；未写完的部分留到下一次写或 flush。
            _ => Poll::Ready(Ok(take)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
        }
    }
}
