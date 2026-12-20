//! Sudoku 纯模式 / PackedDownlink 编解码器与异步方向组合流。

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use aws_lc_rs::rand as aws_rand;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::table::{SingleTable, Table};

const PROB_ONE: u64 = 1u64 << 32;
const PACKED_PROTECTED_PREFIX_BYTES: usize = 14;
const MAX_RECORDED_BYTES: usize = 64 * 1024;
const MAX_PLAIN_WRITE_CHUNK: usize = 16 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct WyRand {
    state: u64,
}

impl WyRand {
    pub(crate) fn seeded() -> Self {
        let mut bytes = [0u8; 8];
        let _ = aws_rand::fill(&mut bytes);
        Self {
            state: u64::from_be_bytes(bytes),
        }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0xa076_1d64_78bd_642f);
        let prod = (self.state as u128) * ((self.state ^ 0xe703_7ed1_a0b4_28db) as u128);
        ((prod >> 64) as u64) ^ (prod as u64)
    }

    pub(crate) fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    pub(crate) fn intn(&mut self, n: usize) -> usize {
        if n <= 1 {
            return 0;
        }
        (((self.next_u32() as u64) * (n as u64)) >> 32) as usize
    }
}

pub(crate) fn pick_padding_threshold(rng: &mut WyRand, p_min: u8, p_max: u8) -> u64 {
    let p_min = p_min.min(100) as u64;
    let p_max = (p_max.min(100) as u64).max(p_min);
    let min = p_min * PROB_ONE / 100;
    let max = p_max * PROB_ONE / 100;
    if max <= min {
        return min;
    }
    let u = rng.next_u32() as u64;
    min + ((u * (max - min)) >> 32)
}

const PERM_SHIFTS: [[u8; 4]; 24] = build_perm_shifts();

const fn build_perm_shifts() -> [[u8; 4]; 24] {
    let mut shifts = [[0u8; 4]; 24];
    let mut n = 0usize;
    let mut a = 0u8;
    while a < 4 {
        let mut b = 0u8;
        while b < 4 {
            let mut c = 0u8;
            while c < 4 {
                let mut d = 0u8;
                while d < 4 {
                    if a != b && a != c && a != d && b != c && b != d && c != d {
                        shifts[n] = [8 * a, 8 * b, 8 * c, 8 * d];
                        n += 1;
                    }
                    d += 1;
                }
                c += 1;
            }
            b += 1;
        }
        a += 1;
    }
    shifts
}

#[inline]
fn pick_puzzle(table: &SingleTable, b: u8, draw: u64) -> [u8; 4] {
    let puzzles = &table.encode_table[b as usize];
    let p_idx = (((draw >> 32) * (puzzles.len() as u64)) >> 32) as usize;
    let puzzle = u32::from_le_bytes(puzzles[p_idx]);
    let perm_idx = (((draw & 0xffff_ffff) * 24) >> 32) as usize;
    let s = &PERM_SHIFTS[perm_idx];
    [
        ((puzzle >> s[0]) & 0xff) as u8,
        ((puzzle >> s[1]) & 0xff) as u8,
        ((puzzle >> s[2]) & 0xff) as u8,
        ((puzzle >> s[3]) & 0xff) as u8,
    ]
}

pub(crate) struct PureEncoder {
    table: Arc<SingleTable>,
    rng: WyRand,
    threshold: u64,
}

impl PureEncoder {
    pub(crate) fn new(table: Arc<SingleTable>, p_min: u8, p_max: u8) -> Self {
        let mut rng = WyRand::seeded();
        let threshold = pick_padding_threshold(&mut rng, p_min, p_max);
        Self {
            table,
            rng,
            threshold,
        }
    }

    #[cfg(test)]
    pub(crate) fn encode(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() * 9 + 1);
        self.encode_into(input, &mut out);
        out
    }

    pub(crate) fn encode_into(&mut self, input: &[u8], out: &mut Vec<u8>) {
        out.clear();
        if input.is_empty() {
            return;
        }
        out.reserve(input.len() * 9 + 1);
        for &b in input {
            let draw = self.rng.next_u64();
            let hints = pick_puzzle(&self.table, b, draw);
            if self.threshold != 0 {
                self.maybe_pad(out);
                self.maybe_pad(out);
                out.push(hints[0]);
                self.maybe_pad(out);
                out.push(hints[1]);
                self.maybe_pad(out);
                out.push(hints[2]);
                self.maybe_pad(out);
                out.push(hints[3]);
            } else {
                out.extend_from_slice(&hints);
            }
        }
        if self.threshold != 0 {
            self.maybe_pad(out);
        }
    }

    #[inline]
    fn maybe_pad(&mut self, out: &mut Vec<u8>) {
        let pool = &self.table.padding_pool;
        let draw = self.rng.next_u64();
        if (draw & 0xffff_ffff) < self.threshold {
            let idx = (((draw >> 32) * (pool.len() as u64)) >> 32) as usize;
            out.push(pool[idx]);
        }
    }
}

pub(crate) struct PureDecoder {
    table: Arc<SingleTable>,
    hint_buf: [u8; 3],
    hint_count: usize,
}

impl PureDecoder {
    pub(crate) fn new(table: Arc<SingleTable>) -> Self {
        Self {
            table,
            hint_buf: [0; 3],
            hint_count: 0,
        }
    }

    /// 从 `chunk` 最多解码 `out.len()` 字节，返回 `(out_written, wire_consumed)`。
    pub(crate) fn decode_into(
        &mut self,
        chunk: &[u8],
        out: &mut [u8],
    ) -> io::Result<(usize, usize)> {
        let hint_idx = &self.table.layout.hint_idx;
        let mut out_n = 0usize;
        let mut consumed = 0usize;
        let mut hints = [0u8; 512];

        while consumed < chunk.len() && out_n < out.len() {
            let max_win = (chunk.len() - consumed)
                .min(256)
                .min(4 * (out.len() - out_n) + 3 - self.hint_count);
            let mut k = self.hint_count;
            hints[..k].copy_from_slice(&self.hint_buf[..k]);
            for &b in &chunk[consumed..consumed + max_win] {
                let idx = hint_idx[b as usize];
                hints[k & 511] = idx;
                k += ((idx >> 7) ^ 1) as usize;
            }
            consumed += max_win;

            let groups = k / 4;
            for i in 0..groups {
                let base = 4 * i;
                let Some(val) = self.table.decode_hints(
                    hints[base],
                    hints[base + 1],
                    hints[base + 2],
                    hints[base + 3],
                ) else {
                    self.hint_count = 0;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "INVALID_SUDOKU_MAP_MISS",
                    ));
                };
                out[out_n] = val;
                out_n += 1;
            }
            let rem = k - 4 * groups;
            self.hint_buf[..rem].copy_from_slice(&hints[4 * groups..k]);
            self.hint_count = rem;
        }
        Ok((out_n, consumed))
    }

    #[cfg(test)]
    pub(crate) fn decode_all(&mut self, wire: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut tmp = [0u8; 1024];
        while pos < wire.len() {
            let (n, c) = self.decode_into(&wire[pos..], &mut tmp)?;
            out.extend_from_slice(&tmp[..n]);
            pos += c;
            if c == 0 {
                break;
            }
        }
        Ok(out)
    }
}

pub(crate) struct PackedCodec {
    table: Arc<SingleTable>,
    rng: WyRand,
    threshold: u64,
    pad_marker: u8,
    pad_pool: Vec<u8>,
    bit_buf: u64,
    bit_count: usize,
    read_bit_buf: u64,
    read_bits: usize,
}

impl PackedCodec {
    pub(crate) fn new(table: Arc<SingleTable>, p_min: u8, p_max: u8) -> Self {
        let mut rng = WyRand::seeded();
        let threshold = pick_padding_threshold(&mut rng, p_min, p_max);
        let pad_marker = table.layout.pad_marker;
        let mut pad_pool: Vec<u8> = table
            .padding_pool
            .iter()
            .copied()
            .filter(|&b| b != pad_marker)
            .collect();
        if pad_pool.is_empty() {
            pad_pool.push(pad_marker);
        }
        Self {
            table,
            rng,
            threshold,
            pad_marker,
            pad_pool,
            bit_buf: 0,
            bit_count: 0,
            read_bit_buf: 0,
            read_bits: 0,
        }
    }

    #[inline]
    fn forced_pad(&mut self, out: &mut Vec<u8>) {
        let idx = self.rng.intn(self.pad_pool.len());
        out.push(self.pad_pool[idx]);
    }

    #[inline]
    fn maybe_pad(&mut self, out: &mut Vec<u8>) {
        if self.threshold != 0 && (self.rng.next_u32() as u64) < self.threshold {
            self.forced_pad(out);
        }
    }

    #[inline]
    fn push_byte(&mut self, out: &mut Vec<u8>, b: u8) {
        self.bit_buf = (self.bit_buf << 8) | (b as u64);
        self.bit_count += 8;
        while self.bit_count >= 6 {
            self.bit_count -= 6;
            let group = ((self.bit_buf >> self.bit_count) & 0x3f) as u8;
            self.bit_buf &= (1u64 << self.bit_count) - 1;
            self.maybe_pad(out);
            out.push(self.table.layout.encode_group[group as usize]);
        }
    }

    #[cfg(test)]
    pub(crate) fn encode(&mut self, p: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(p, &mut out);
        out
    }

    pub(crate) fn encode_into(&mut self, p: &[u8], out: &mut Vec<u8>) {
        out.clear();
        if p.is_empty() {
            return;
        }
        let threshold = self.threshold;
        if threshold == 0 {
            out.reserve(p.len() * 4 / 3 + 64);
        } else {
            out.reserve(p.len() * 2 + 64);
        }
        let enc = self.table.layout.encode_group;
        let prefix_len = p.len().min(PACKED_PROTECTED_PREFIX_BYTES);
        let init_pads = 1 + self.rng.intn(2);
        for _ in 0..init_pads {
            self.forced_pad(out);
        }
        let mut gap = 1 + self.rng.intn(2);
        let mut eff = 0usize;
        for &b in &p[..prefix_len] {
            self.push_byte(out, b);
            eff += 1;
            if eff >= gap {
                self.forced_pad(out);
                eff = 0;
                gap = 1 + self.rng.intn(2);
            }
        }
        let mut idx = prefix_len;
        while self.bit_count > 0 && idx < p.len() {
            self.push_byte(out, p[idx]);
            idx += 1;
        }
        let (chunks, remainder) = p[idx..].as_chunks::<3>();
        if threshold == 0 {
            for c in chunks {
                let (b0, b1, b2) = (c[0], c[1], c[2]);
                out.extend_from_slice(&[
                    enc[(b0 >> 2) as usize],
                    enc[(((b0 & 3) << 4) | (b1 >> 4)) as usize],
                    enc[(((b1 & 15) << 2) | (b2 >> 6)) as usize],
                    enc[(b2 & 63) as usize],
                ]);
            }
        } else {
            for c in chunks {
                let (b0, b1, b2) = (c[0], c[1], c[2]);
                let groups = [
                    b0 >> 2,
                    ((b0 & 3) << 4) | (b1 >> 4),
                    ((b1 & 15) << 2) | (b2 >> 6),
                    b2 & 63,
                ];
                for g in groups {
                    self.maybe_pad(out);
                    out.push(enc[g as usize]);
                }
            }
        }
        for &b in remainder {
            self.push_byte(out, b);
        }
        if self.bit_count > 0 {
            let group = ((self.bit_buf << (6 - self.bit_count)) & 0x3f) as u8;
            self.bit_buf = 0;
            self.bit_count = 0;
            self.maybe_pad(out);
            out.push(enc[group as usize]);
            out.push(self.pad_marker);
        }
        self.maybe_pad(out);
    }

    pub(crate) fn decode_into(&mut self, chunk: &[u8], out: &mut [u8]) -> (usize, usize) {
        let mut r_buf = self.read_bit_buf;
        let mut r_bits = self.read_bits;
        let pad_marker = self.pad_marker;
        let dec = &self.table.layout.decode_group;
        let mut out_n = 0usize;
        let mut consumed = 0usize;

        while consumed < chunk.len() && out_n < out.len() {
            if r_bits == 0 && out_n + 3 <= out.len() && consumed + 4 <= chunk.len() {
                let g1 = dec[chunk[consumed] as usize];
                let g2 = dec[chunk[consumed + 1] as usize];
                let g3 = dec[chunk[consumed + 2] as usize];
                let g4 = dec[chunk[consumed + 3] as usize];
                if (g1 | g2 | g3 | g4) < 64 {
                    out[out_n] = (g1 << 2) | (g2 >> 4);
                    out[out_n + 1] = (g2 << 4) | (g3 >> 2);
                    out[out_n + 2] = (g3 << 6) | g4;
                    out_n += 3;
                    consumed += 4;
                    continue;
                }
            }
            let b = chunk[consumed];
            consumed += 1;
            let group = dec[b as usize];
            if group >= 64 {
                if b == pad_marker {
                    r_buf = 0;
                    r_bits = 0;
                }
                continue;
            }
            r_buf = (r_buf << 6) | (group as u64);
            r_bits += 6;
            if r_bits >= 8 {
                r_bits -= 8;
                out[out_n] = (r_buf >> r_bits) as u8;
                out_n += 1;
                r_buf &= (1u64 << r_bits) - 1;
            }
        }
        self.read_bit_buf = r_buf;
        self.read_bits = r_bits;
        (out_n, consumed)
    }

    pub(crate) fn reset_reader(&mut self) {
        self.read_bit_buf = 0;
        self.read_bits = 0;
    }

    #[cfg(test)]
    pub(crate) fn decode_all(&mut self, wire: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        let mut tmp = [0u8; 1024];
        while pos < wire.len() {
            let (n, c) = self.decode_into(&wire[pos..], &mut tmp);
            out.extend_from_slice(&tmp[..n]);
            pos += c;
            if c == 0 {
                break;
            }
        }
        out
    }
}

pub(crate) enum ObfsDecoder {
    Pure(PureDecoder),
    Packed(PackedCodec),
}

pub(crate) enum ObfsEncoder {
    Pure(PureEncoder),
    Packed(PackedCodec),
}

impl ObfsEncoder {
    fn encode_into(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        match self {
            Self::Pure(e) => e.encode_into(plain, out),
            Self::Packed(e) => e.encode_into(plain, out),
        }
    }

    fn max_plain_write_chunk(&self) -> usize {
        match self {
            Self::Packed(_) => 65_537,
            Self::Pure(_) => MAX_PLAIN_WRITE_CHUNK,
        }
    }
}

/// 方向组合混淆流：客户端上行 `Pure(uplink)`、下行 `Pure(downlink)` 或 `Packed(downlink)`；
/// 服务端上行 `Pure(uplink)`（可记录原始线字节以供 fallback 回放）、下行 `Pure(downlink)` 或 `Packed(downlink)`（支持握手后热切换）。
pub(crate) struct ObfsStream<S> {
    inner: S,
    decoder: ObfsDecoder,
    encoder: ObfsEncoder,
    pure_downlink: bool,
    padding_min: u8,
    padding_max: u8,

    // 读缓冲：未消费的原始线字节
    wire_buf: Vec<u8>,
    wire_pos: usize,
    read_tmp: Box<[u8; 32 * 1024]>,

    // 写缓冲：已编码但尚未写完底层流的字节
    write_buf: Vec<u8>,
    write_pos: usize,
    last_plain_len: usize,

    // 可选录制（服务端主动探测失败回放用，有界防 OOM）
    recording: bool,
    recorded: Vec<u8>,
    record_overflow: bool,
}

impl<S> ObfsStream<S> {
    pub(crate) fn new_client(
        inner: S,
        table: &Arc<Table>,
        padding_min: u8,
        padding_max: u8,
        pure_downlink: bool,
    ) -> Self {
        let decoder = if pure_downlink {
            ObfsDecoder::Pure(PureDecoder::new(table.downlink.clone()))
        } else {
            ObfsDecoder::Packed(PackedCodec::new(
                table.downlink.clone(),
                padding_min,
                padding_max,
            ))
        };
        let encoder = ObfsEncoder::Pure(PureEncoder::new(
            table.uplink.clone(),
            padding_min,
            padding_max,
        ));
        Self {
            inner,
            decoder,
            encoder,
            pure_downlink,
            padding_min,
            padding_max,
            wire_buf: Vec::new(),
            wire_pos: 0,
            read_tmp: Box::new([0u8; 32 * 1024]),
            write_buf: Vec::new(),
            write_pos: 0,
            last_plain_len: 0,
            recording: false,
            recorded: Vec::new(),
            record_overflow: false,
        }
    }

    pub(crate) fn new_server(
        inner: S,
        table: &Arc<Table>,
        padding_min: u8,
        padding_max: u8,
        pure_downlink: bool,
        record: bool,
    ) -> Self {
        let decoder = ObfsDecoder::Pure(PureDecoder::new(table.uplink.clone()));
        let encoder = if pure_downlink {
            ObfsEncoder::Pure(PureEncoder::new(
                table.downlink.clone(),
                padding_min,
                padding_max,
            ))
        } else {
            ObfsEncoder::Packed(PackedCodec::new(
                table.downlink.clone(),
                padding_min,
                padding_max,
            ))
        };
        Self {
            inner,
            decoder,
            encoder,
            pure_downlink,
            padding_min,
            padding_max,
            wire_buf: Vec::new(),
            wire_pos: 0,
            read_tmp: Box::new([0u8; 32 * 1024]),
            write_buf: Vec::new(),
            write_pos: 0,
            last_plain_len: 0,
            recording: record,
            recorded: Vec::new(),
            record_overflow: false,
        }
    }

    pub(crate) fn set_pre_read(&mut self, pre_read: Vec<u8>) {
        self.wire_buf = pre_read;
        self.wire_pos = 0;
    }

    pub(crate) fn replace_downlink(&mut self, table: &Arc<Table>) {
        self.encoder = if self.pure_downlink {
            ObfsEncoder::Pure(PureEncoder::new(
                table.downlink.clone(),
                self.padding_min,
                self.padding_max,
            ))
        } else {
            ObfsEncoder::Packed(PackedCodec::new(
                table.downlink.clone(),
                self.padding_min,
                self.padding_max,
            ))
        };
    }

    pub(crate) fn stop_recording(&mut self) {
        self.recording = false;
        self.recorded.clear();
        self.recorded.shrink_to_fit();
    }

    pub(crate) fn recorded_and_pending(&self) -> (Vec<u8>, bool) {
        let pending = &self.wire_buf[self.wire_pos..];
        let mut out = Vec::with_capacity(self.recorded.len() + pending.len());
        out.extend_from_slice(&self.recorded);
        out.extend_from_slice(pending);
        (out, self.record_overflow)
    }

    pub(crate) fn into_inner(self) -> S {
        self.inner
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
                    "sudoku obfs write zero",
                )));
            }
            self.write_pos += n;
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObfsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        loop {
            if this.wire_pos < this.wire_buf.len() {
                let chunk = &this.wire_buf[this.wire_pos..];
                let out_slice = buf.initialize_unfilled();
                let (out_n, consumed, err) = match &mut this.decoder {
                    ObfsDecoder::Pure(dec) => match dec.decode_into(chunk, out_slice) {
                        Ok((n, c)) => (n, c, None),
                        Err(e) => (0, chunk.len(), Some(e)),
                    },
                    ObfsDecoder::Packed(dec) => {
                        let (n, c) = dec.decode_into(chunk, out_slice);
                        (n, c, None)
                    }
                };
                if this.recording && !this.record_overflow {
                    let take = consumed.min(chunk.len());
                    if this.recorded.len() + take > MAX_RECORDED_BYTES {
                        this.record_overflow = true;
                    } else {
                        this.recorded.extend_from_slice(&chunk[..take]);
                    }
                }
                this.wire_pos += consumed.min(chunk.len());
                if this.wire_pos >= this.wire_buf.len() {
                    this.wire_buf.clear();
                    this.wire_pos = 0;
                }
                if let Some(e) = err {
                    return Poll::Ready(Err(e));
                }
                if out_n > 0 {
                    buf.advance(out_n);
                    return Poll::Ready(Ok(()));
                }
                continue;
            }

            let mut tmp_buf = ReadBuf::new(&mut this.read_tmp[..]);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf))?;
            let read = tmp_buf.filled();
            if read.is_empty() {
                if let ObfsDecoder::Packed(dec) = &mut this.decoder {
                    dec.reset_reader();
                }
                return Poll::Ready(Ok(()));
            }
            this.wire_buf.extend_from_slice(read);
            this.wire_pos = 0;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObfsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_pos < this.write_buf.len() {
            std::task::ready!(this.flush_write_buf(cx))?;
            let done = this.last_plain_len;
            this.last_plain_len = 0;
            return Poll::Ready(Ok(done));
        }
        let chunk = &buf[..buf.len().min(this.encoder.max_plain_write_chunk())];
        this.encoder.encode_into(chunk, &mut this.write_buf);
        this.write_pos = 0;
        this.last_plain_len = chunk.len();
        match this.flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {
                let done = this.last_plain_len;
                this.last_plain_len = 0;
                Poll::Ready(Ok(done))
            }
            Poll::Ready(Err(e)) => {
                this.write_buf.clear();
                this.write_pos = 0;
                this.last_plain_len = 0;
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
    use crate::protocol::sudoku::table::new_table_with_custom;

    fn test_table() -> Arc<SingleTable> {
        new_table_with_custom("test-key", "prefer_entropy", "")
            .unwrap()
            .downlink
            .clone()
    }

    fn seeded_codec(table: Arc<SingleTable>, p_min: u8, p_max: u8, state: u64) -> PackedCodec {
        let mut c = PackedCodec::new(table, p_min, p_max);
        c.rng = WyRand { state };
        c
    }

    fn encode_reference(c: &mut PackedCodec, p: &[u8], out: &mut Vec<u8>) {
        out.clear();
        if p.is_empty() {
            return;
        }
        let prefix_len = p.len().min(PACKED_PROTECTED_PREFIX_BYTES);
        let init_pads = 1 + c.rng.intn(2);
        for _ in 0..init_pads {
            c.forced_pad(out);
        }
        let mut gap = 1 + c.rng.intn(2);
        let mut eff = 0usize;
        for &b in &p[..prefix_len] {
            c.push_byte(out, b);
            eff += 1;
            if eff >= gap {
                c.forced_pad(out);
                eff = 0;
                gap = 1 + c.rng.intn(2);
            }
        }
        for &b in &p[prefix_len..] {
            c.push_byte(out, b);
        }
        if c.bit_count > 0 {
            let group = ((c.bit_buf << (6 - c.bit_count)) & 0x3f) as u8;
            c.bit_buf = 0;
            c.bit_count = 0;
            c.maybe_pad(out);
            out.push(c.table.layout.encode_group[group as usize]);
            out.push(c.pad_marker);
        }
        c.maybe_pad(out);
    }

    #[test]
    fn packed_roundtrip_lengths_and_padding() {
        let table = test_table();
        let lengths = [0usize, 1, 2, 3, 13, 14, 15, 16, 17, 18, 1000, 65507, 65537];
        for &(pmin, pmax) in &[(0u8, 0u8), (10, 30)] {
            for &len in &lengths {
                let input: Vec<u8> = (0..len).map(|i| (i * 131 + 17) as u8).collect();
                let mut enc = PackedCodec::new(table.clone(), pmin, pmax);
                let wire = enc.encode(&input);
                let mut dec = PackedCodec::new(table.clone(), pmin, pmax);
                let decoded = dec.decode_all(&wire);
                assert_eq!(
                    decoded, input,
                    "roundtrip failed len={len} pad={pmin}/{pmax}"
                );
            }
        }
    }

    #[test]
    fn packed_wire_matches_reference_byte_for_byte() {
        let table = test_table();
        let lengths = [0usize, 1, 2, 3, 13, 14, 15, 16, 17, 18, 1000, 65507];
        for &(pmin, pmax) in &[(0u8, 0u8), (10, 30)] {
            for &len in &lengths {
                let input: Vec<u8> = (0..len).map(|i| (i * 97 + 5) as u8).collect();
                let mut fast = seeded_codec(table.clone(), pmin, pmax, 0x1234_5678_9abc_def0);
                let threshold = fast.threshold;
                let mut reference = seeded_codec(table.clone(), pmin, pmax, 0x1234_5678_9abc_def0);
                reference.threshold = threshold;
                let mut fast_out = Vec::new();
                let mut ref_out = Vec::new();
                fast.encode_into(&input, &mut fast_out);
                encode_reference(&mut reference, &input, &mut ref_out);
                assert_eq!(
                    fast_out, ref_out,
                    "wire mismatch len={len} pad={pmin}/{pmax}"
                );
            }
        }
    }
}
