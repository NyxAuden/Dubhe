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

/// 无状态解包首帧记录（复用 `build_aead_key` 派生 epoch 密钥并校验 AEAD Tag）。
/// - `AeadMethod::None` 直接返回 `Ok(Some(wire.to_vec()))`；
/// - `wire` 不足完整帧时返回 `Ok(None)` 供多表探测继续读更多字节。
pub(crate) fn open_first_record_frame(
    method: AeadMethod,
    base_recv: &[u8; 32],
    wire: &[u8],
) -> io::Result<Option<Vec<u8>>> {
    if method == AeadMethod::None {
        return Ok(Some(wire.to_vec()));
    }
    if wire.len() < 2 {
        return Ok(None);
    }
    let body_len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
    if !(RECORD_HEADER_SIZE + AEAD_TAG_LEN..=MAX_FRAME_BODY_SIZE).contains(&body_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid record frame length",
        ));
    }
    if wire.len() < 2 + body_len {
        return Ok(None);
    }
    let body = &wire[2..2 + body_len];
    let mut header = [0u8; RECORD_HEADER_SIZE];
    header.copy_from_slice(&body[..RECORD_HEADER_SIZE]);
    let epoch = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let key = build_aead_key(base_recv, epoch, method)?;
    let mut buf = body[RECORD_HEADER_SIZE..].to_vec();
    let plain_len = key
        .open_in_place(
            Nonce::assume_unique_for_key(header),
            Aad::from(header),
            &mut buf,
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad tag"))?
        .len();
    buf.truncate(plain_len);
    Ok(Some(buf))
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

struct KeyBytes([u8; 32]);

impl Drop for KeyBytes {
    fn drop(&mut self) {
        super::ed25519::zeroize_bytes(&mut self.0);
    }
}

pub(crate) struct RecordStream<S> {
    inner: S,
    method: AeadMethod,
    base_send: KeyBytes,
    base_recv: KeyBytes,

    send_key: Option<(u32, LessSafeKey)>,
    recv_key: Option<(u32, LessSafeKey)>,

    send_epoch: u32,
    send_seq: u64,
    send_bytes: u64,
    send_epoch_updates: u32,

    recv_epoch: u32,
    recv_seq: u64,
    recv_initialized: bool,

    // 读状态机：先读 2B 长度，再直接读入 read_body_buf，就地解密后按切片区间消费
    read_len_buf: [u8; 2],
    read_len_pos: usize,
    read_body_buf: Vec<u8>,
    read_body_filled: usize,
    read_body_target: usize,
    read_plain_pos: usize,
    read_plain_end: usize,

    // 写状态机：保存尚未完全写出的帧和已消耗的明文字节数（复用 Vec 容量）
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
            base_send: KeyBytes(base_send),
            base_recv: KeyBytes(base_recv),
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
            read_body_filled: 0,
            read_body_target: 0,
            read_plain_pos: 0,
            read_plain_end: 0,
            write_buf: Vec::new(),
            write_pos: 0,
            write_plain_len: 0,
        })
    }

    pub(crate) fn rekey(&mut self, base_send: [u8; 32], base_recv: [u8; 32]) -> io::Result<()> {
        self.base_send = KeyBytes(base_send);
        self.base_recv = KeyBytes(base_recv);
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
        self.read_body_filled = 0;
        self.read_body_target = 0;
        self.read_plain_pos = 0;
        self.read_plain_end = 0;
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
        let threshold =
            KEY_UPDATE_AFTER_BYTES.saturating_mul(self.send_epoch_updates.saturating_add(1) as u64);
        if self.send_bytes >= threshold {
            let next_epoch = self.send_epoch.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "record send epoch exhausted")
            })?;
            self.send_epoch = next_epoch;
            self.send_epoch_updates = self.send_epoch_updates.saturating_add(1);
            self.send_seq = random_non_zero_non_max_u64()?;
        }
        Ok(())
    }

    fn seal_frame_into(&mut self, plain: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let max_plain = MAX_FRAME_BODY_SIZE - RECORD_HEADER_SIZE - AEAD_TAG_LEN;
        let chunk = &plain[..plain.len().min(max_plain)];
        let epoch = self.send_epoch;
        let seq = self.send_seq;
        let next_seq = seq.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "record send seq exhausted")
        })?;

        if self.send_key.as_ref().is_none_or(|(e, _)| *e != epoch) {
            let key = build_aead_key(&self.base_send.0, epoch, self.method)?;
            self.send_key = Some((epoch, key));
        }
        let key = &self.send_key.as_ref().expect("send key set").1;

        let mut header = [0u8; RECORD_HEADER_SIZE];
        header[..4].copy_from_slice(&epoch.to_be_bytes());
        header[4..].copy_from_slice(&seq.to_be_bytes());

        let body_len = RECORD_HEADER_SIZE + chunk.len() + AEAD_TAG_LEN;
        out.clear();
        out.reserve(2 + body_len);
        out.extend_from_slice(&(body_len as u16).to_be_bytes());
        out.extend_from_slice(&header);
        let start = out.len();
        out.extend_from_slice(chunk);

        let nonce = Nonce::assume_unique_for_key(header);
        let tag = key
            .seal_in_place_separate_tag(nonce, Aad::from(header), &mut out[start..])
            .map_err(|_| io::Error::other("AEAD seal failed"))?;
        out.extend_from_slice(tag.as_ref());

        self.send_seq = next_seq;
        self.maybe_bump_send_epoch(chunk.len())?;
        Ok(())
    }

    #[cfg(test)]
    fn seal_frame(&mut self, plain: &[u8]) -> io::Result<Vec<u8>> {
        let mut frame = Vec::new();
        self.seal_frame_into(plain, &mut frame)?;
        Ok(frame)
    }

    fn open_body(&mut self) -> io::Result<()> {
        if self.read_body_target < RECORD_HEADER_SIZE + AEAD_TAG_LEN {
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
        let next_recv_seq = seq.checked_add(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "record recv seq exhausted")
        })?;

        if self.recv_key.as_ref().is_none_or(|(e, _)| *e != epoch) {
            let key = build_aead_key(&self.base_recv.0, epoch, self.method)?;
            self.recv_key = Some((epoch, key));
        }
        let key = &self.recv_key.as_ref().expect("recv key set").1;
        let nonce = Nonce::assume_unique_for_key(header);
        let body_target = self.read_body_target;
        let plain_len = key
            .open_in_place(
                nonce,
                Aad::from(header),
                &mut self.read_body_buf[RECORD_HEADER_SIZE..body_target],
            )
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("decryption failed: epoch={epoch} seq={seq}"),
                )
            })?
            .len();
        self.recv_epoch = epoch;
        self.recv_seq = next_recv_seq;
        self.recv_initialized = true;
        self.read_plain_pos = RECORD_HEADER_SIZE;
        self.read_plain_end = RECORD_HEADER_SIZE + plain_len;
        self.read_body_filled = 0;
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
            if this.read_plain_pos < this.read_plain_end {
                let take = buf
                    .remaining()
                    .min(this.read_plain_end - this.read_plain_pos);
                buf.put_slice(&this.read_body_buf[this.read_plain_pos..this.read_plain_pos + take]);
                this.read_plain_pos += take;
                if this.read_plain_pos >= this.read_plain_end {
                    this.read_plain_pos = 0;
                    this.read_plain_end = 0;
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
                if body_len < RECORD_HEADER_SIZE + AEAD_TAG_LEN {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "frame too short",
                    )));
                }
                this.read_body_target = body_len;
                this.read_body_filled = 0;
                if this.read_body_buf.len() < body_len {
                    this.read_body_buf.resize(body_len, 0);
                }
            }

            if this.read_body_filled < this.read_body_target {
                let mut rb = ReadBuf::new(
                    &mut this.read_body_buf[this.read_body_filled..this.read_body_target],
                );
                std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                let got = rb.filled().len();
                if got == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "record body truncated",
                    )));
                }
                this.read_body_filled += got;
                if this.read_body_filled < this.read_body_target {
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
        let mut out = std::mem::take(&mut this.write_buf);
        let res = this.seal_frame_into(&buf[..plain_len], &mut out);
        this.write_buf = out;
        res?;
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

    #[tokio::test]
    async fn epoch_and_seq_exhaustion_refuse_wraparound() {
        let (a, _b) = tokio::io::duplex(4096);
        let mut rs =
            RecordStream::new(a, AeadMethod::ChaCha20Poly1305, [0x77; 32], [0x88; 32]).unwrap();
        rs.send_epoch = u32::MAX;
        rs.send_bytes = KEY_UPDATE_AFTER_BYTES;
        let err = rs.seal_frame(b"bump").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(rs.send_epoch, u32::MAX);

        rs.send_epoch = 1;
        rs.send_bytes = 0;
        rs.send_seq = u64::MAX;
        let err = rs.seal_frame(b"seq-wrap").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert_eq!(rs.send_seq, u64::MAX);
    }

    #[tokio::test]
    async fn reused_buffers_preserve_multi_frame_and_partial_reads() {
        let (c, s) = tokio::io::duplex(64 * 1024);
        let mut client =
            RecordStream::new(c, AeadMethod::Aes128Gcm, [0x12; 32], [0x34; 32]).unwrap();
        let mut server =
            RecordStream::new(s, AeadMethod::Aes128Gcm, [0x34; 32], [0x12; 32]).unwrap();

        let frames: Vec<Vec<u8>> = (0..16)
            .map(|i| vec![(i * 13 + 7) as u8; 10 + i * 317])
            .collect();
        let expected: Vec<u8> = frames.iter().flatten().copied().collect();

        let writer = tokio::spawn(async move {
            for frame in frames {
                client.write_all(&frame).await.unwrap();
            }
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
        });

        let mut received = Vec::new();
        let mut tiny = [0u8; 73];
        loop {
            let n = server.read(&mut tiny).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&tiny[..n]);
        }
        writer.await.unwrap();
        assert_eq!(received, expected);

        // Short body (< header + tag) rejected immediately
        let (mut bad_tx, bad_rx) = tokio::io::duplex(64);
        bad_tx.write_all(&(12u16).to_be_bytes()).await.unwrap();
        drop(bad_tx);
        let mut bad_rs =
            RecordStream::new(bad_rx, AeadMethod::ChaCha20Poly1305, [0x34; 32], [0x12; 32])
                .unwrap();
        let mut buf = [0u8; 16];
        assert!(bad_rs.read(&mut buf).await.is_err());
    }
}
