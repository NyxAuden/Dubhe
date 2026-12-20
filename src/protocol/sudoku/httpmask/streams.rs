//! HTTPMask 流适配器：`PreBufferedStream`、`WsByteStream`、`ChunkedBodyStream`。

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use futures_util::{SinkExt, Stream};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, BufReader, ReadBuf};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message};

use super::parse_chunk_size_line;

/// 预读前缀 + 底层流的组合适配器。
pub(crate) struct PreBufferedStream<S> {
    pub(crate) inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PreBufferedStream<S> {
    pub(crate) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PreBufferedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let take = buf.remaining().min(this.prefix.len() - this.pos);
            buf.put_slice(&this.prefix[this.pos..this.pos + take]);
            this.pos += take;
            if this.pos >= this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PreBufferedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 将 `WebSocketStream` 封装为承载二进制消息的 `AsyncRead + AsyncWrite`。
pub(crate) struct WsByteStream<S> {
    ws: WebSocketStream<S>,
    read_buf: Vec<u8>,
    read_pos: usize,
    flushing_write: bool,
    closed: bool,
}

impl<S> WsByteStream<S> {
    pub(crate) fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: Vec::new(),
            read_pos: 0,
            flushing_write: false,
            closed: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let take = buf.remaining().min(this.read_buf.len() - this.read_pos);
                buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + take]);
                this.read_pos += take;
                if this.read_pos >= this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.closed {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.ws).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if !data.is_empty() {
                        this.read_buf = data.to_vec();
                        this.read_pos = 0;
                    }
                }
                Poll::Ready(Some(Ok(Message::Text(text)))) => {
                    if !text.is_empty() {
                        this.read_buf = text.as_bytes().to_vec();
                        this.read_pos = 0;
                    }
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) | Poll::Ready(None) => {
                    this.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)))) => {
                    continue;
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, e)));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.flushing_write {
            match Pin::new(&mut this.ws).poll_ready_unpin(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
                }
                Poll::Pending => return Poll::Pending,
            }
            if let Err(e) =
                Pin::new(&mut this.ws).start_send_unpin(Message::Binary(buf.to_vec().into()))
            {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
            }
            this.flushing_write = true;
        }
        match Pin::new(&mut this.ws).poll_flush_unpin(cx) {
            Poll::Ready(Ok(())) => {
                this.flushing_write = false;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(e)) => {
                this.flushing_write = false;
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.ws).poll_flush_unpin(cx) {
            Poll::Ready(Ok(())) => {
                this.flushing_write = false;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                this.flushing_write = false;
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().ws)
            .poll_close_unpin(cx)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }
}

/// 将单 POST Chunked HTTP/1.1 流包装为全双工 `AsyncRead + AsyncWrite`。
pub(super) struct ChunkedBodyStream<S> {
    reader: BufReader<PreBufferedStream<S>>,
    chunked_req: bool,
    remaining_req: Option<u64>,
    read_chunk_rem: usize,
    read_skip_crlf: u8,
    read_chunk_line: Vec<u8>,
    read_eof: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    write_plain_len: usize,
    shutdown_queued: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> ChunkedBodyStream<S> {
    pub(super) fn new(
        reader: BufReader<PreBufferedStream<S>>,
        chunked_req: bool,
        content_length: Option<u64>,
    ) -> Self {
        Self {
            reader,
            chunked_req,
            remaining_req: content_length,
            read_chunk_rem: 0,
            read_skip_crlf: 0,
            read_chunk_line: Vec::new(),
            read_eof: false,
            write_buf: Vec::new(),
            write_pos: 0,
            write_plain_len: 0,
            shutdown_queued: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ChunkedBodyStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.chunked_req {
            if let Some(rem) = this.remaining_req {
                if rem == 0 {
                    this.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                let take = (buf.remaining() as u64).min(rem) as usize;
                let mut sub = ReadBuf::new(buf.initialize_unfilled_to(take));
                std::task::ready!(Pin::new(&mut this.reader).poll_read(cx, &mut sub))?;
                let got = sub.filled().len();
                buf.advance(got);
                if got == 0 {
                    this.read_eof = true;
                } else {
                    this.remaining_req = Some(rem - got as u64);
                }
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.reader).poll_read(cx, buf);
        }

        // Chunked request decoding (Poll::Pending-safe across arbitrary TCP fragmentation)
        loop {
            while this.read_skip_crlf > 0 {
                let mut tmp = [0u8; 2];
                let need = this.read_skip_crlf as usize;
                let mut cb = ReadBuf::new(&mut tmp[..need]);
                std::task::ready!(Pin::new(&mut this.reader).poll_read(cx, &mut cb))?;
                let got = cb.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "chunk trailing crlf eof",
                    )));
                }
                this.read_skip_crlf -= got as u8;
            }
            if this.read_chunk_rem > 0 {
                let take = buf.remaining().min(this.read_chunk_rem);
                let mut sub = ReadBuf::new(buf.initialize_unfilled_to(take));
                std::task::ready!(Pin::new(&mut this.reader).poll_read(cx, &mut sub))?;
                let got = sub.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "chunk body eof",
                    )));
                }
                buf.advance(got);
                this.read_chunk_rem -= got;
                if this.read_chunk_rem == 0 {
                    this.read_skip_crlf = 2;
                }
                return Poll::Ready(Ok(()));
            }
            loop {
                match Pin::new(&mut this.reader).poll_fill_buf(cx) {
                    Poll::Ready(Ok(avail)) => {
                        if avail.is_empty() {
                            this.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                            this.read_chunk_line.extend_from_slice(&avail[..=pos]);
                            Pin::new(&mut this.reader).consume(pos + 1);
                            break;
                        } else {
                            let len = avail.len();
                            this.read_chunk_line.extend_from_slice(avail);
                            Pin::new(&mut this.reader).consume(len);
                            if this.read_chunk_line.len() > 256 {
                                this.read_chunk_line.clear();
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "chunk size line too long",
                                )));
                            }
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let line = std::mem::take(&mut this.read_chunk_line);
            let Some(size) = parse_chunk_size_line(&line)? else {
                continue;
            };
            if size == 0 {
                this.read_eof = true;
                return Poll::Ready(Ok(()));
            }
            this.read_chunk_rem = size;
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ChunkedBodyStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_pos >= this.write_buf.len() {
            let hdr = format!("{:x}\r\n", buf.len());
            this.write_buf.clear();
            this.write_buf.reserve(hdr.len() + buf.len() + 2);
            this.write_buf.extend_from_slice(hdr.as_bytes());
            this.write_buf.extend_from_slice(buf);
            this.write_buf.extend_from_slice(b"\r\n");
            this.write_pos = 0;
            this.write_plain_len = buf.len();
        }
        while this.write_pos < this.write_buf.len() {
            let n = std::task::ready!(
                Pin::new(this.reader.get_mut()).poll_write(cx, &this.write_buf[this.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "chunked write zero",
                )));
            }
            this.write_pos += n;
        }
        this.write_buf.clear();
        this.write_pos = 0;
        let done = this.write_plain_len;
        this.write_plain_len = 0;
        Poll::Ready(Ok(done))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.get_mut().reader.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_queued {
            this.write_buf.extend_from_slice(b"0\r\n\r\n");
            this.shutdown_queued = true;
        }
        while this.write_pos < this.write_buf.len() {
            let n = std::task::ready!(
                Pin::new(this.reader.get_mut()).poll_write(cx, &this.write_buf[this.write_pos..])
            )?;
            if n == 0 {
                break;
            }
            this.write_pos += n;
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Pin::new(this.reader.get_mut()).poll_shutdown(cx)
    }
}
