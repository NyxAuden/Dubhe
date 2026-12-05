use super::prf::*;
use super::{HEADER_CIPHER_LEN, SALT_LEN, TAG_LEN};

const MAX_EXTRA_PADDING: usize = 0x02da;

/// generator 0 的低半字节旋转表。
const BIT_ROTATE_TABLE: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
    0x03, 0x05, 0x09, 0x11, 0x21, 0x41, 0x81, 0x06, 0x0a, 0x12, 0x22, 0x42, 0x82, 0x0c, 0x18, 0x24,
    0x07, 0x0b, 0x13, 0x23, 0x43, 0x83, 0x0d, 0x19, 0x31, 0x61, 0xc1, 0x0e, 0x1c, 0x38, 0x70, 0xe0,
    0x0f, 0x17, 0x27, 0x47, 0x87, 0x1b, 0x33, 0x63, 0xc3, 0x1d, 0x39, 0x71, 0xe1, 0x3c, 0x78, 0xf0,
    0xf8, 0xf4, 0xec, 0xdc, 0xbc, 0x7c, 0xf2, 0xe6, 0xce, 0x9e, 0x3e, 0xf1, 0xe3, 0xc7, 0x8f, 0x1f,
    0xfc, 0xfa, 0xf6, 0xee, 0xde, 0xbe, 0x7e, 0xf9, 0xf5, 0xed, 0xdd, 0xbd, 0x7d, 0xf3, 0xe7, 0xdb,
    0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f, 0xfe, 0xfd, 0xfb, 0xf7, 0xef, 0xdf, 0xbf, 0x7f,
];

/// 每个 PSK 的 Snell v6 default-mode 参数。
#[derive(Clone, Debug)]
pub(crate) struct Profile {
    pub(super) namespaces: Namespaces,

    pub(super) generator: u32,
    pub(super) pad_min: usize,
    pub(super) pad_max: usize,
    pub(super) pad_count: usize,
    pub(super) pad_interval: usize,
    pub(super) small_limit: usize,
    pub(super) bit_min: u32,
    pub(super) bit_max: u32,
    pub(super) prefix_min_record: usize,
    pub(super) prefix_max_record: usize,
    pub(super) mix_mode: u32,
    pub(super) mix_rounds: u32,
    pub(super) mix_stride: usize,
    pub(super) mix_offset_base: usize,
    pub(super) mix_block: usize,
    pub(super) chunk_policy: u32,
    pub(super) chunk_initial: usize,
    pub(super) first_record_cap: usize,
    pub(super) chunk_max: usize,
    pub(super) chunk_step: usize,
    pub(super) chunk_jitter: usize,
    pub(super) idle_reset_sec: i64,
    pub(super) write_policy: u32,
    pub(super) write_first: usize,
    pub(super) chunk_buckets: [usize; 8],
    pub(super) write_buckets: [usize; 8],
    pub(super) write_seq: [usize; 8],
    pub(super) write_jitter: usize,
    pub(super) write_jitter_pct: usize,
    pub(super) g1: usize,
    pub(super) g2: usize,
    pub(super) g3: usize,
    pub(super) g4: usize,
    pub(super) g5: usize,
    pub(super) g6: usize,

    pub(super) salt_block_len: usize,
    pub(super) mix_stride_handshake: usize,
    pub(super) mix_rounds_handshake: u32,
}

impl Profile {
    /// 由 PSK 派生 default-mode profile。
    pub(crate) fn new(psk: &[u8]) -> Self {
        let secret = profile_secret(psk);
        let namespaces = Namespaces::new(&secret);

        let pad_min = pick(namespaces.prf_static(LABEL_PAD_MIN, 0), 0x18, 0xa0);
        let pad_max = (pad_min + pick(namespaces.prf_static(LABEL_PAD_MAX, 0), 0xa0, 0x3c0))
            .min(MAX_EXTRA_PADDING);

        let mut prefix_min_hs = pick(
            namespaces.prf_static(LABEL_PREFIX_MIN, HANDSHAKE_DOMAIN),
            0x10,
            0x60,
        );
        let prefix_max_hs = (prefix_min_hs
            + pick(
                namespaces.prf_static(LABEL_PREFIX_MAX, HANDSHAKE_DOMAIN),
                0x10,
                0xa0,
            ))
        .min(0x80);
        prefix_min_hs = prefix_min_hs.min(prefix_max_hs);
        let salt_prefix_len = pick(
            namespaces.prf_static(LABEL_RECORD_PREFIX, HANDSHAKE_DOMAIN),
            prefix_min_hs,
            prefix_max_hs,
        );
        let salt_block_len = SALT_LEN + salt_prefix_len;

        let mix_rounds_handshake = pick_u32(
            namespaces.prf_static(LABEL_MIX_ROUNDS, MIX_HANDSHAKE_DOMAIN),
            1,
            4,
        );
        let mix_stride_handshake = pick(
            namespaces.prf_static(LABEL_MIX_STRIDE, MIX_HANDSHAKE_DOMAIN),
            0x11,
            0xfb,
        );

        let mut prefix_min_record = pick(namespaces.prf_static(LABEL_PREFIX_MIN, 0), 0x08, 0x50);
        let prefix_max_record = (prefix_min_record
            + pick(namespaces.prf_static(LABEL_PREFIX_MAX, 0), 0x10, 0xa0))
        .min(0x80);
        prefix_min_record = prefix_min_record.min(prefix_max_record);

        let chunk_initial =
            pick(namespaces.prf_static(LABEL_CHUNK_INITIAL, 0), 0x200, 0x05b4).clamp(0x60, 0x05b4);
        let first_record_cap = pick(
            namespaces.prf_static(LABEL_CHUNK_FIRST_CAP, CHUNK_INITIAL_DOMAIN),
            0x100,
            0x300,
        )
        .min(chunk_initial.min(0x300))
        .max(0x100);
        let chunk_max =
            pick(namespaces.prf_static(LABEL_CHUNK_MAX, 0), 0x2000, 0x3fff).max(chunk_initial);

        let mut chunk_buckets = [0usize; 8];
        let mut write_buckets = [0usize; 8];
        let mut write_seq = [0usize; 8];
        for (index, ((chunk_bucket, write_bucket), write_sequence)) in chunk_buckets
            .iter_mut()
            .zip(write_buckets.iter_mut())
            .zip(write_seq.iter_mut())
            .enumerate()
        {
            let index = index as u32;
            *chunk_bucket = pick(
                namespaces.prf_static(LABEL_CHUNK_BUCKET, index),
                0x1000,
                chunk_max,
            );
            *write_bucket = pick(
                namespaces.prf_static(LABEL_WRITE_BUCKET, index),
                0x140,
                0x05b4,
            );
            *write_sequence = pick(namespaces.prf_static(LABEL_WRITE_SEQ, index), 0x168, 0x05b4);
        }

        Self {
            generator: namespaces.prf_static(LABEL_GENERATOR, 0) & 3,
            pad_min,
            pad_max,
            pad_count: pick_u32(namespaces.prf_static(LABEL_PAD_COUNT, 0), 2, 8) as usize,
            pad_interval: pick_u32(namespaces.prf_static(LABEL_PAD_INTERVAL, 0), 2, 0x0b) as usize,
            small_limit: pick(namespaces.prf_static(LABEL_SMALL_LIMIT, 0), 0x60, 0x300),
            bit_min: pick_u32(namespaces.prf_static(LABEL_BIT_MIN, 0), 0x18, 0x29),
            bit_max: pick_u32(namespaces.prf_static(LABEL_BIT_MAX, 0), 0x3a, 0x4c),
            prefix_min_record,
            prefix_max_record,
            mix_mode: namespaces.prf_static(LABEL_MIX_MODE, 0) % 3,
            mix_rounds: pick_u32(namespaces.prf_static(LABEL_MIX_ROUNDS, 0), 1, 3),
            mix_stride: pick(namespaces.prf_static(LABEL_MIX_STRIDE, 0), 2, 13),
            mix_offset_base: pick(namespaces.prf_static(LABEL_MIX_OFFSET_BASE, 0), 0, 15),
            mix_block: pick(namespaces.prf_static(LABEL_MIX_BLOCK, 0), 8, 0x40),
            chunk_policy: namespaces.prf_static(LABEL_CHUNK_POLICY, 0) % 3,
            chunk_initial,
            first_record_cap,
            chunk_max,
            chunk_step: pick(namespaces.prf_static(LABEL_CHUNK_STEP, 0), 0x400, 0x1000).min(0x0b68),
            chunk_jitter: pick(namespaces.prf_static(LABEL_CHUNK_JITTER, 0), 0x10, 0xc0).min(0x0b6),
            idle_reset_sec: pick(namespaces.prf_static(LABEL_IDLE_RESET, 0), 0x0c, 0x5a) as i64,
            write_policy: namespaces.prf_static(LABEL_WRITE_POLICY, 0) % 3,
            write_first: pick_u32(namespaces.prf_static(LABEL_WRITE_FIRST, 0), 4, 8) as usize,
            chunk_buckets,
            write_buckets,
            write_seq,
            write_jitter: pick(namespaces.prf_static(LABEL_WRITE_JITTER, 0), 0x08, 0x60),
            write_jitter_pct: pick(namespaces.prf_static(LABEL_WRITE_POLICY, 0x504c), 8, 0x30),
            g1: pick(namespaces.prf_static(LABEL_GENERATOR, 1), 0x18, 0x80),
            g2: pick(namespaces.prf_static(LABEL_GENERATOR, 2), 0x10, 0x60),
            g3: pick(namespaces.prf_static(LABEL_GENERATOR, 3), 0x10, 0x60),
            g4: pick(namespaces.prf_static(LABEL_GENERATOR, 4), 0x00, 0x09),
            g5: pick(namespaces.prf_static(LABEL_GENERATOR, 5), 0x01, 0x08),
            g6: pick(namespaces.prf_static(LABEL_GENERATOR, 6), 0x07, 0x17),
            salt_block_len,
            mix_stride_handshake,
            mix_rounds_handshake,
            namespaces,
        }
    }

    /// 首记录 salt block 的总长度（salt 本身 + 伪随机前缀）。
    pub(crate) fn salt_block_len(&self) -> usize {
        self.salt_block_len
    }

    /// 当前 record 的 prefix 长度。
    pub(crate) fn record_prefix_len(&self, seq: u32) -> usize {
        pick(
            self.namespaces.prf32(LABEL_RECORD_PREFIX, seq, 0),
            self.prefix_min_record,
            self.prefix_max_record,
        )
    }

    pub(super) fn chunk_payload_limit(&self, seq: u32, chunk_size: usize) -> usize {
        let chunk_size = if chunk_size == 0 {
            self.chunk_initial
        } else {
            chunk_size
        };
        let size = match self.chunk_policy {
            1 => {
                let index = self
                    .namespaces
                    .prf32(LABEL_CHUNK_SIZE, seq, chunk_size as u32)
                    as usize
                    % self.chunk_buckets.len();
                self.chunk_buckets[index]
            }
            2 => {
                let raw = self
                    .namespaces
                    .prf32(LABEL_CHUNK_JITTER_V, seq, chunk_size as u32);
                let span = (self.chunk_jitter as u32).wrapping_mul(2).wrapping_add(1);
                let jitter = (raw % span) as isize - self.chunk_jitter as isize;
                (chunk_size as isize + jitter).max(0) as usize
            }
            _ => chunk_size,
        };
        size.clamp(0x40, self.chunk_max)
    }

    pub(super) fn next_chunk_size(&self, chunk_size: usize) -> usize {
        if chunk_size == 0 {
            self.chunk_initial
        } else {
            (chunk_size + self.chunk_step).min(self.chunk_max)
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn padding_len(
        &self,
        seq: u32,
        payload_len: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        total_len: usize,
    ) -> usize {
        let mut padding_len = 0;
        if (seq as usize) < self.pad_count
            || (payload_len > 0 && payload_len <= self.small_limit)
            || (self.pad_interval > 0 && (seq as usize).is_multiple_of(self.pad_interval))
        {
            padding_len = pick(
                self.namespaces
                    .prf32(LABEL_PAYLOAD_PAD, seq, payload_len as u32),
                self.pad_min,
                self.pad_max,
            );
        }
        let payload_tag_len = if payload_len > 0 { TAG_LEN } else { 0 };
        let frame_len = total_len
            + prefix_len
            + HEADER_CIPHER_LEN
            + padding_len
            + payload_len
            + payload_tag_len;
        let target_len = self.write_target(seq, frame_len);
        if target_len > frame_len {
            padding_len += (target_len - frame_len).min(MAX_EXTRA_PADDING);
        }
        if total_len > 0 {
            padding_len = self.first_record_padding_len(
                padding_len,
                prefix_len,
                salt_prefix_len,
                payload_len,
            );
        }
        padding_len.min(0xffff)
    }

    fn write_target(&self, seq: u32, frame_len: usize) -> usize {
        if frame_len > 0x05b3 {
            return if frame_len <= 0xffff {
                frame_len
            } else {
                0xffff
            };
        }
        let mut target_len = if (seq as usize) < self.write_first {
            self.write_seq[seq as usize]
        } else {
            let index = self
                .namespaces
                .prf32(LABEL_WRITE_TARGET, seq, frame_len as u32) as usize
                % self.write_buckets.len();
            self.write_buckets[index]
        };
        if self.write_policy == 2 {
            let raw = self.namespaces.prf32(LABEL_WRITE_JITTER_V, seq, 0);
            let span = (self.write_jitter as u32).wrapping_mul(2).wrapping_add(1);
            let jitter = (raw % span) as isize - self.write_jitter as isize;
            target_len = (target_len as isize + jitter).max(1) as usize;
        }
        let spread = MAX_EXTRA_PADDING
            .min(((frame_len as u64) * (self.write_jitter_pct as u64) / 100) as usize);
        if self
            .namespaces
            .prf32(LABEL_WRITE_TARGET, seq, spread as u32)
            & 1
            == 0
        {
            if target_len + spread <= 0xffff {
                target_len += spread;
            } else {
                target_len = 0xffff;
            }
        } else {
            let half_spread = spread >> 1;
            if target_len > half_spread {
                target_len -= half_spread;
            }
        }
        while frame_len > target_len {
            let index = self
                .namespaces
                .prf32(LABEL_WRITE_NEXT, seq, target_len as u32) as usize
                % self.write_buckets.len();
            let mut next_len = self.write_buckets[index];
            if next_len <= target_len {
                next_len = target_len + self.pad_max;
                if next_len > 0xffff {
                    return 0xffff;
                }
            }
            target_len = next_len;
        }
        target_len
    }

    fn first_record_padding_len(
        &self,
        padding_len: usize,
        prefix_len: usize,
        salt_prefix_len: usize,
        payload_len: usize,
    ) -> usize {
        let overhead_len = salt_prefix_len + prefix_len + padding_len;
        let threshold_input = payload_len + if payload_len == 0 { 0x27 } else { 0x37 };
        let threshold = (threshold_input * 25).div_ceil(75).max(0xc0);
        if overhead_len >= threshold {
            return padding_len;
        }
        let mut target_padding_len = threshold.saturating_sub(salt_prefix_len + prefix_len);
        let max_padding_len = self.pad_max + MAX_EXTRA_PADDING;
        if max_padding_len <= target_padding_len {
            target_padding_len = max_padding_len;
        }
        if target_padding_len > 0xfffe {
            return padding_len;
        }
        target_padding_len
    }

    /// 按 generator 生成 padding/prefix/salt block 的填充字节。
    pub(super) fn fill_padding(&self, seq: u32, output: &mut [u8]) {
        if output.is_empty() {
            return;
        }
        self.namespaces.prf_bytes(LABEL_PADDING, seq, output);
        match self.generator {
            0 => {
                let bit_count = pick_u32(
                    self.namespaces.prf32(LABEL_BIT_PERCENT, seq, 0),
                    self.bit_min,
                    self.bit_max,
                );
                let mut rotate = 1usize;
                let scaled = bit_count as usize * 8;
                if scaled > 0x31 {
                    rotate = 7;
                    if scaled <= 0x02ed {
                        rotate = (scaled + 0x32) / 100;
                    }
                }
                let table_row = rotate.max(1);
                for (index, value) in output.iter_mut().enumerate() {
                    let old = *value;
                    let raw = old.wrapping_add(index as u8);
                    let table_value =
                        BIT_ROTATE_TABLE[table_row * 16 + usize::from((raw ^ old) & 0x0f)];
                    let rotation = usize::from((raw ^ (old >> 4)) & 7);
                    *value = table_value.rotate_left(rotation as u32);
                }
            }
            1 => {
                let total = self.g1 + self.g2 + self.g3;
                for (index, value) in output.iter_mut().enumerate() {
                    let bucket = usize::from(*value) % total;
                    let raw = if bucket < self.g1 {
                        (*value).wrapping_add(index as u8)
                    } else if bucket < self.g1 + self.g2 {
                        *value ^ (index as u8)
                    } else {
                        (*value).wrapping_add((index as u8).wrapping_mul(7))
                    };
                    *value = if bucket < self.g1 {
                        pick(u32::from(raw), 0x20, 0x7e) as u8
                    } else if bucket < self.g1 + self.g2 {
                        pick(u32::from(raw), 0x80, 0xbf) as u8
                    } else {
                        pick(u32::from(raw), 0xc0, 0xff) as u8
                    };
                }
            }
            2 => {
                for (index, value) in output.iter_mut().enumerate() {
                    let low = (usize::from(*value & 0x0f) + self.g4 + (index & 1)) % 10;
                    let high = (usize::from(*value) + ((index & 3) << 4) + 0x30) & 0xf0;
                    *value = (high | low) as u8;
                }
            }
            _ => {
                let mut motif = [0u8; 32];
                self.namespaces.prf_bytes(LABEL_MOTIF, seq, &mut motif);
                let motif_len = if self.g5 * 4 == 0 { 4 } else { self.g5 * 4 };
                let period = self.g6.max(5);
                let mut block_offset = 0;
                let mut motif_offset = 0;
                for (index, value) in output.iter_mut().enumerate() {
                    if block_offset < period - 3 {
                        *value =
                            ((self.g5 + 3) as u8).wrapping_mul(index as u8) ^ motif[motif_offset];
                    } else if block_offset < period - 1 {
                        *value = 0x30 | (*value % 10);
                    }
                    block_offset += 1;
                    if block_offset == period {
                        block_offset = 0;
                    }
                    motif_offset += 1;
                    if motif_offset == motif_len {
                        motif_offset = 0;
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // salt block 的置换与掩码
    // -----------------------------------------------------------------------

    fn salt_shuffle_prf(ns_salt: u64, domain: u32, index: u32) -> u32 {
        let rdx = u64::from(index).wrapping_mul(COEF_B).wrapping_add(ADD_B);
        let rdi = ns_salt ^ SALT_NS_XOR;
        let rsi = u64::from(domain).wrapping_mul(COEF_A).wrapping_add(ADD_A);
        let y = splitmix64(rdx ^ rdi ^ rsi);
        (y ^ (y >> 32)) as u32
    }

    fn shuffle_perm(ns_salt: u64, rounds: u8, length: usize) -> Vec<usize> {
        let mut out: Vec<usize> = (0..length).collect();
        if length == 0 {
            return out;
        }
        for round in 0..u32::from(rounds.max(1)) {
            let domain = MIX_HANDSHAKE_DOMAIN.wrapping_add(round);
            for index in 0..length {
                let span = (length - index) as u64;
                let raw = u64::from(Self::salt_shuffle_prf(ns_salt, domain, index as u32));
                let swap_index = index + (raw % span) as usize;
                out.swap(index, swap_index);
            }
        }
        out
    }

    fn salt_mask(ns_salt: u64, mix_stride: usize, index: u32) -> u8 {
        let prf = prf_fold(
            ns_salt,
            LABEL_MOTIF,
            u64::from(MIX_HANDSHAKE_DOMAIN),
            u64::from(index),
        );
        (index as u8).wrapping_mul(mix_stride as u8) ^ (prf as u8)
    }

    /// 从线上的 salt block 还原 16 字节 AEAD salt。
    pub(crate) fn extract_salt(&self, block: &[u8]) -> [u8; SALT_LEN] {
        let perm = Self::shuffle_perm(
            self.namespaces.salt,
            self.mix_rounds_handshake as u8,
            block.len(),
        );
        let mut salt = [0u8; SALT_LEN];
        for (index, byte) in salt.iter_mut().enumerate() {
            *byte = Self::salt_mask(
                self.namespaces.salt,
                self.mix_stride_handshake,
                index as u32,
            ) ^ block[perm[index]];
        }
        salt
    }

    /// 把 AEAD salt 写入已经预填充的 salt block。
    pub(crate) fn write_salt_block(&self, salt: &[u8; SALT_LEN], block: &mut [u8]) {
        debug_assert_eq!(block.len(), self.salt_block_len);
        let perm = Self::shuffle_perm(
            self.namespaces.salt,
            self.mix_rounds_handshake as u8,
            block.len(),
        );
        for (index, byte) in salt.iter().enumerate() {
            block[perm[index]] = Self::salt_mask(
                self.namespaces.salt,
                self.mix_stride_handshake,
                index as u32,
            ) ^ byte;
        }
    }

    // -----------------------------------------------------------------------
    // padding 与 payload 的混合
    // -----------------------------------------------------------------------

    /// writer 混合、reader 逆混合。两者使用完全相同的置换。
    pub(crate) fn mix_padding_payload(
        &self,
        seq: u32,
        padding: &mut [u8],
        payload_cipher: &mut [u8],
    ) {
        let n = padding.len().min(payload_cipher.len());
        if n == 0 {
            return;
        }
        for round in 0..self.mix_rounds {
            match self.mix_mode {
                0 => {
                    let stride = (self.mix_stride + (round % 3) as usize).max(1);
                    if stride == 1 {
                        for index in 0..n {
                            std::mem::swap(&mut padding[index], &mut payload_cipher[index]);
                        }
                    } else {
                        let mut offset = self.mix_offset_base % stride;
                        while offset < n {
                            std::mem::swap(&mut padding[offset], &mut payload_cipher[offset]);
                            offset += stride;
                        }
                    }
                }
                1 => {
                    let block = self.mix_block;
                    let mut offset = (round as usize & 1) * block;
                    while offset + block <= n {
                        for index in offset..offset + block {
                            std::mem::swap(&mut padding[index], &mut payload_cipher[index]);
                        }
                        offset += block * 2;
                    }
                }
                _ => {
                    let stride = (self.mix_stride + (round % 3) as usize).max(1);
                    if stride == 1 {
                        for index in 0..n {
                            std::mem::swap(&mut padding[index], &mut payload_cipher[index]);
                        }
                    } else {
                        let raw = self.namespaces.prf32(LABEL_MIX_OFFSET, seq, round);
                        let mut offset = ((u64::from(raw) + self.mix_offset_base as u64)
                            % stride as u64) as usize;
                        while offset < n {
                            std::mem::swap(&mut padding[offset], &mut payload_cipher[offset]);
                            offset += stride;
                        }
                    }
                }
            }
        }
    }
}
