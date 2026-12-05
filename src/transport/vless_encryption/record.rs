use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::crypto::{Aead, decode_header, record_header};
use super::xor::Inner;
use super::{MAX_PLAINTEXT, RECORD_HEADER, TAG_LEN};

#[derive(Clone, Copy)]
enum ReadState {
    Header { filled: usize },
    Body { filled: usize },
    Ready,
}

struct RecordReader {
    cipher: Aead,
    header: [u8; RECORD_HEADER],
    state: ReadState,
    body: Vec<u8>,
    body_len: usize,
    body_pos: usize,
}

impl RecordReader {
    fn new(cipher: Aead) -> Self {
        Self {
            cipher,
            header: [0u8; RECORD_HEADER],
            state: ReadState::Header { filled: 0 },
            body: Vec::new(),
            body_len: 0,
            body_pos: 0,
        }
    }
}

struct RecordWriter {
    cipher: Aead,
    pre_write: Option<Vec<u8>>,
    pending: Vec<u8>,
    pending_pos: usize,
}

impl RecordWriter {
    fn new(cipher: Aead, pre_write: Option<Vec<u8>>) -> Self {
        Self {
            cipher,
            pre_write,
            pending: Vec::new(),
            pending_pos: 0,
        }
    }

    fn build(&mut self, plaintext: &[u8]) -> io::Result<()> {
        let mut record = Vec::with_capacity(RECORD_HEADER + plaintext.len() + TAG_LEN + 16);
        if let Some(pre_write) = self.pre_write.take() {
            record.extend_from_slice(&pre_write);
        }
        let start = record.len();
        let header = record_header(plaintext.len() + TAG_LEN);
        record.extend_from_slice(&header);
        record.extend_from_slice(plaintext);
        let tag = {
            let body = &mut record[start + RECORD_HEADER..];
            self.cipher.seal(&header, body)?
        };
        record.extend_from_slice(&tag);
        self.pending = record;
        self.pending_pos = 0;
        Ok(())
    }

    /// 把待写记录尽量推给下层；返回是否全部写完。
    fn flush_pending<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut Inner<S>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.pending_pos < self.pending.len() {
            match Pin::new(&mut *inner).poll_write(cx, &self.pending[self.pending_pos..]) {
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

/// 完成 VLESS Encryption 握手后的双向流。
pub(crate) struct Encrypted<S> {
    inner: Inner<S>,
    reader: RecordReader,
    writer: RecordWriter,
}

impl<S> Encrypted<S> {
    pub(super) fn new(
        inner: Inner<S>,
        out_cipher: Aead,
        in_cipher: Aead,
        pre_write: Option<Vec<u8>>,
    ) -> Self {
        Self {
            inner,
            reader: RecordReader::new(in_cipher),
            writer: RecordWriter::new(out_cipher, pre_write),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Encrypted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // 读之前尽力把已缓冲的记录推出去，避免只写不读的调用方让数据滞留；
        // `Pending` 只注册唤醒，不阻塞读。
        if this.writer.pending_pos < this.writer.pending.len()
            && let Poll::Ready(Err(error)) = this.writer.flush_pending(&mut this.inner, cx)
        {
            return Poll::Ready(Err(error));
        }
        loop {
            match this.reader.state {
                ReadState::Ready => {
                    let available = this.reader.body_len - this.reader.body_pos;
                    if available == 0 {
                        this.reader.state = ReadState::Header { filled: 0 };
                        continue;
                    }
                    let take = available.min(buf.remaining());
                    let start = this.reader.body_pos;
                    buf.put_slice(&this.reader.body[start..start + take]);
                    this.reader.body_pos += take;
                    return Poll::Ready(Ok(()));
                }
                ReadState::Header { filled } => {
                    let mut staged = ReadBuf::new(&mut this.reader.header[filled..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut staged) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {
                            let read = staged.filled().len();
                            if read == 0 {
                                return if filled == 0 {
                                    Poll::Ready(Ok(()))
                                } else {
                                    Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)))
                                };
                            }
                            let filled = filled + read;
                            if filled < RECORD_HEADER {
                                this.reader.state = ReadState::Header { filled };
                                continue;
                            }
                            let length = decode_header(&this.reader.header)?;
                            this.reader.body.resize(length, 0);
                            this.reader.body_len = length;
                            this.reader.body_pos = 0;
                            this.reader.state = ReadState::Body { filled: 0 };
                        }
                    }
                }
                ReadState::Body { filled } => {
                    let mut staged = ReadBuf::new(&mut this.reader.body[filled..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut staged) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => {
                            let read = staged.filled().len();
                            if read == 0 {
                                return Poll::Ready(Err(io::Error::from(
                                    io::ErrorKind::UnexpectedEof,
                                )));
                            }
                            let filled = filled + read;
                            this.reader.state = ReadState::Body { filled };
                            if filled < this.reader.body_len {
                                continue;
                            }
                            let header = this.reader.header;
                            let length = this.reader.body_len;
                            let (body, tag) = this.reader.body.split_at_mut(length - TAG_LEN);
                            let tag: [u8; TAG_LEN] = tag.try_into().expect("标签长度已校验");
                            this.reader.cipher.open(&header, body, &tag)?;
                            this.reader.body_len = length - TAG_LEN;
                            this.reader.body_pos = 0;
                            this.reader.state = ReadState::Ready;
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Encrypted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.writer.pending_pos < this.writer.pending.len() {
            match this.writer.flush_pending(&mut this.inner, cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(MAX_PLAINTEXT);
        if let Err(error) = this.writer.build(&buf[..take]) {
            return Poll::Ready(Err(error));
        }
        match this.writer.flush_pending(&mut this.inner, cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            // 已加密并接受，未写完的部分留到下一次写或 flush。
            _ => Poll::Ready(Ok(take)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.writer.flush_pending(&mut this.inner, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.writer.flush_pending(&mut this.inner, cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
        }
    }
}
