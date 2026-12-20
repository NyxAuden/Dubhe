//! Sudoku AEAD 记录层（对齐 `crypto/record_conn.go`）。

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use aws_lc_rs::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    hmac, rand as aws_rand,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const RECORD_HEADER_SIZE: usize = 12; // epoch(u32 BE) || seq(u64 BE) — 同时作 nonce 与 AAD
const MAX_FRAME_BODY_SIZE: usize = 65_535;
const AEAD_TAG_LEN: usize = 16;
const MAX_EPOCH_JUMP: u32 = 8;
const KEY_UPDATE_AFTER_BYTES: u64 = 32 << 20; // 32 MiB

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AeadMethod {
    ChaCha20Poly1305,
    Aes128Gcm,
    None,
}

impl AeadMethod {
    pub(crate) fn parse(raw: &str) -> io::Result<Self> {
        match raw.trim() {
            "" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "none" => Ok(Self::None),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unsupported sudoku aead-method: {other}"),
            )),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::None => "none",
        }
    }
}

fn derive_epoch_key(base: &[u8; 32], epoch: u32, method: AeadMethod) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, base);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"sudoku-record:");
    ctx.update(method.as_str().as_bytes());
    ctx.update(&epoch.to_be_bytes());
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn build_aead_key(base: &[u8; 32], epoch: u32, method: AeadMethod) -> io::Result<LessSafeKey> {
    let raw = derive_epoch_key(base, epoch, method);
    let unbound = match method {
        AeadMethod::Aes128Gcm => UnboundKey::new(&aead::AES_128_GCM, &raw[..16]),
        AeadMethod::ChaCha20Poly1305 => UnboundKey::new(&aead::CHACHA20_POLY1305, &raw[..32]),
        AeadMethod::None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "none method has no AEAD key",
            ));
        }
    }
    .map_err(|_| io::Error::other("init AEAD key failed"))?;
    Ok(LessSafeKey::new(unbound))
}

fn random_non_zero_non_max_u32() -> io::Result<u32> {
    let mut b = [0u8; 4];
    loop {
        aws_rand::fill(&mut b).map_err(|_| io::Error::other("random epoch failed"))?;
        let v = u32::from_be_bytes(b);
        if v != 0 && v != u32::MAX {
            return Ok(v);
        }
    }
}

fn random_non_zero_non_max_u64() -> io::Result<u64> {
    let mut b = [0u8; 8];
    loop {
        aws_rand::fill(&mut b).map_err(|_| io::Error::other("random seq failed"))?;
        let v = u64::from_be_bytes(b);
        if v != 0 && v != u64::MAX {
            return Ok(v);
        }
    }
}

pub(crate) struct RecordStream<S> {
    inner: S,
    method: AeadMethod,
    base_send: [u8; 32],
    base_recv: [u8; 32],

    send_key: Option<(u32, LessSafeKey)>,
    recv_key: Option<(u32, LessSafeKey)>,

    send_epoch: u32,
    send_seq: u64,
    send_bytes: u64,
    send_epoch_updates: u32,

    recv_epoch: u32,
    recv_seq: u64,
    recv_initialized: bool,

    // 读状态机：先读 2B 长度，再读 body_len 字节
    read_len_buf: [u8; 2],
    read_len_pos: usize,
    read_body_buf: Vec<u8>,
    read_body_target: usize,
    read_plain: Vec<u8>,
    read_plain_pos: usize,

    // 写状态机：保存尚未完全写出的帧和已消耗的明文字节数
    write_buf: Vec<u8>,
    write_pos: usize,
    write_plain_len: usize,
}

impl<S> RecordStream<S> {
    pub(crate) fn new(
        inner: S,
        method: AeadMethod,
        base_send: [u8; 32],
        base_recv: [u8; 32],
    ) -> io::Result<Self> {
        let send_epoch = random_non_zero_non_max_u32()?;
        let send_seq = random_non_zero_non_max_u64()?;
        Ok(Self {
            inner,
            method,
            base_send,
            base_recv,
            send_key: None,
            recv_key: None,
            send_epoch,
            send_seq,
            send_bytes: 0,
            send_epoch_updates: 0,
            recv_epoch: 0,
            recv_seq: 0,
            recv_initialized: false,
            read_len_buf: [0; 2],
            read_len_pos: 0,
            read_body_buf: Vec::new(),
            read_body_target: 0,
            read_plain: Vec::new(),
            read_plain_pos: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_plain_len: 0,
        })
    }

    pub(crate) fn rekey(&mut self, base_send: [u8; 32], base_recv: [u8; 32]) -> io::Result<()> {
        self.base_send = base_send;
        self.base_recv = base_recv;
        self.send_epoch = random_non_zero_non_max_u32()?;
        self.send_seq = random_non_zero_non_max_u64()?;
        self.send_bytes = 0;
        self.send_epoch_updates = 0;
        self.recv_epoch = 0;
        self.recv_seq = 0;
        self.recv_initialized = false;
        self.send_key = None;
        self.recv_key = None;
        self.read_len_pos = 0;
        self.read_body_buf.clear();
        self.read_body_target = 0;
        self.read_plain.clear();
        self.read_plain_pos = 0;
        Ok(())
    }

    pub(crate) fn inner(&self) -> &S {
        &self.inner
    }

    pub(crate) fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    pub(crate) fn into_inner(self) -> S {
        self.inner
    }

    fn validate_recv_position(&self, epoch: u32, seq: u64) -> io::Result<()> {
        if !self.recv_initialized {
            return Ok(());
        }
        if epoch < self.recv_epoch {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("replayed epoch: got {epoch} want >= {}", self.recv_epoch),
            ));
        }
        if epoch == self.recv_epoch && seq != self.recv_seq {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "out of order: epoch={epoch} got={seq} want={}",
                    self.recv_seq
                ),
            ));
        }
        if epoch > self.recv_epoch && epoch - self.recv_epoch > MAX_EPOCH_JUMP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "epoch jump too large",
            ));
        }
        Ok(())
    }

    fn maybe_bump_send_epoch(&mut self, added_plain: usize) -> io::Result<()> {
        if self.method == AeadMethod::None {
            return Ok(());
        }
        self.send_bytes = self.send_bytes.saturating_add(added_plain as u64);
        let threshold = KEY_UPDATE_AFTER_BYTES.saturating_mul((self.send_epoch_updates + 1) as u64);
        if self.send_bytes >= threshold {
            self.send_epoch = self.send_epoch.wrapping_add(1);
            self.send_epoch_updates = self.send_epoch_updates.saturating_add(1);
            self.send_seq = random_non_zero_non_max_u64()?;
        }
        Ok(())
    }

    fn seal_frame(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        let max_plain = MAX_FRAME_BODY_SIZE - RECORD_HEADER_SIZE - AEAD_TAG_LEN;
        let chunk = &plain[..plain.len().min(max_plain)];
        let epoch = self.send_epoch;
        let seq = self.send_seq;
        self.send_seq = self.send_seq.wrapping_add(1);

        if self.send_key.as_ref().is_none_or(|(e, _)| *e != epoch) {
            let key = build_aead_key(&self.base_send, epoch, self.method)?;
            self.send_key = Some((epoch, key));
        }
        let key = &self.send_key.as_ref().expect("send key set").1;

        let mut header = [0u8; RECORD_HEADER_SIZE];
        header[..4].copy_from_slice(&epoch.to_be_bytes());
        header[4..].copy_from_slice(&seq.to_be_bytes());

        let body_len = RECORD_HEADER_SIZE + chunk.len() + AEAD_TAG_LEN;
        let mut frame = Vec::with_capacity(2 + body_len);
        frame.extend_from_slice(&(body_len as u16).to_be_bytes());
        frame.extend_from_slice(&header);
        let start = frame.len();
        frame.extend_from_slice(chunk);

        let nonce = Nonce::assume_unique_for_key(header);
        let tag = key
            .seal_in_place_separate_tag(nonce, Aad::from(header), &mut frame[start..])
            .map_err(|_| io::Error::other("AEAD seal failed"))?;
        frame.extend_from_slice(tag.as_ref());

        self.maybe_bump_send_epoch(chunk.len())?;
        Ok(frame)
    }

    fn open_body(&mut self) -> io::Result<()> {
        if self.read_body_buf.len() < RECORD_HEADER_SIZE + AEAD_TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "record body too short",
            ));
        }
        let mut header = [0u8; RECORD_HEADER_SIZE];
        header.copy_from_slice(&self.read_body_buf[..RECORD_HEADER_SIZE]);
        let epoch = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let seq = u64::from_be_bytes([
            header[4], header[5], header[6], header[7], header[8], header[9], header[10],
            header[11],
        ]);
        self.validate_recv_position(epoch, seq)?;

        if self.recv_key.as_ref().is_none_or(|(e, _)| *e != epoch) {
            let key = build_aead_key(&self.base_recv, epoch, self.method)?;
            self.recv_key = Some((epoch, key));
        }
        let key = &self.recv_key.as_ref().expect("recv key set").1;
        let nonce = Nonce::assume_unique_for_key(header);
        let plaintext = key
            .open_in_place(
                nonce,
                Aad::from(header),
                &mut self.read_body_buf[RECORD_HEADER_SIZE..],
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("decryption failed: epoch={epoch} seq={seq}"),
                )
            })?;
        self.recv_epoch = epoch;
        self.recv_seq = seq.wrapping_add(1);
        self.recv_initialized = true;
        self.read_plain.clear();
        self.read_plain.extend_from_slice(plaintext);
        self.read_plain_pos = 0;
        self.read_body_buf.clear();
        self.read_body_target = 0;
        self.read_len_pos = 0;
        Ok(())
    }

    fn flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_pos < self.write_buf.len() {
            let n = std::task::ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..])
            )?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "record stream write zero",
                )));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.method == AeadMethod::None {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        loop {
            if this.read_plain_pos < this.read_plain.len() {
                let take = buf
                    .remaining()
                    .min(this.read_plain.len() - this.read_plain_pos);
                buf.put_slice(&this.read_plain[this.read_plain_pos..this.read_plain_pos + take]);
                this.read_plain_pos += take;
                if this.read_plain_pos >= this.read_plain.len() {
                    this.read_plain.clear();
                    this.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.read_len_pos < 2 {
                let mut lb = ReadBuf::new(&mut this.read_len_buf[this.read_len_pos..]);
                std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut lb))?;
                let got = lb.filled().len();
                if got == 0 {
                    if this.read_len_pos == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "record length truncated",
                    )));
                }
                this.read_len_pos += got;
                if this.read_len_pos < 2 {
                    continue;
                }
                let body_len = u16::from_be_bytes(this.read_len_buf) as usize;
                if body_len < RECORD_HEADER_SIZE {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "frame too short",
                    )));
                }
                this.read_body_target = body_len;
                this.read_body_buf.clear();
                this.read_body_buf.reserve(body_len);
            }

            let remaining = this.read_body_target - this.read_body_buf.len();
            if remaining > 0 {
                let mut tmp = vec![0u8; remaining.min(16 * 1024)];
                let mut rb = ReadBuf::new(&mut tmp);
                std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                let filled = rb.filled();
                if filled.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "record body truncated",
                    )));
                }
                this.read_body_buf.extend_from_slice(filled);
                if this.read_body_buf.len() < this.read_body_target {
                    continue;
                }
            }

            this.open_body()?;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.method == AeadMethod::None {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_pos < this.write_buf.len() {
            std::task::ready!(this.flush_write_buf(cx))?;
            let done = this.write_plain_len;
            this.write_plain_len = 0;
            return Poll::Ready(Ok(done));
        }
        let max_plain = MAX_FRAME_BODY_SIZE - RECORD_HEADER_SIZE - AEAD_TAG_LEN;
        let plain_len = buf.len().min(max_plain);
        this.write_buf = this.seal_frame(&buf[..plain_len])?;
        this.write_pos = 0;
        this.write_plain_len = plain_len;
        match this.flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {
                let done = this.write_plain_len;
                this.write_plain_len = 0;
                Poll::Ready(Ok(done))
            }
            Poll::Ready(Err(e)) => {
                this.write_buf.clear();
                this.write_pos = 0;
                this.write_plain_len = 0;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.flush_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.flush_write_buf(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn roundtrip_tamper_replay_and_rekey() {
        for method in [
            AeadMethod::ChaCha20Poly1305,
            AeadMethod::Aes128Gcm,
            AeadMethod::None,
        ] {
            let (c, s) = tokio::io::duplex(64 * 1024);
            let k1 = [0x11u8; 32];
            let k2 = [0x22u8; 32];
            let mut client = RecordStream::new(c, method, k1, k2).unwrap();
            let mut server = RecordStream::new(s, method, k2, k1).unwrap();

            client.write_all(b"hello record").await.unwrap();
            let mut buf = [0u8; 32];
            let n = server.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello record");

            // Rekey
            let nk1 = [0x33u8; 32];
            let nk2 = [0x44u8; 32];
            client.rekey(nk1, nk2).unwrap();
            server.rekey(nk2, nk1).unwrap();

            server.write_all(b"after rekey").await.unwrap();
            let n = client.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"after rekey");
        }

        // Tamper & replay rejection
        let k1 = [0x55u8; 32];
        let k2 = [0x66u8; 32];
        let (a, b) = tokio::io::duplex(4096);
        let mut sender = RecordStream::new(a, AeadMethod::ChaCha20Poly1305, k1, k2).unwrap();
        let frame = sender.seal_frame(b"secret").unwrap();
        drop(b);

        // Tampered ciphertext rejected
        let mut bad = frame.clone();
        *bad.last_mut().unwrap() ^= 1;
        let (c1, s1) = tokio::io::duplex(4096);
        let mut c1 = c1;
        c1.write_all(&bad).await.unwrap();
        drop(c1);
        let mut recv1 = RecordStream::new(s1, AeadMethod::ChaCha20Poly1305, k2, k1).unwrap();
        let mut out = [0u8; 32];
        assert!(recv1.read(&mut out).await.is_err());

        // Replayed frame rejected
        let (c2, s2) = tokio::io::duplex(4096);
        let mut c2 = c2;
        c2.write_all(&frame).await.unwrap();
        c2.write_all(&frame).await.unwrap();
        drop(c2);
        let mut recv2 = RecordStream::new(s2, AeadMethod::ChaCha20Poly1305, k2, k1).unwrap();
        let n = recv2.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"secret");
        assert!(recv2.read(&mut out).await.is_err());
    }
}
