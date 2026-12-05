use std::io;

use aes_gcm::{
    Aes128Gcm,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};

use super::profile::Profile;
use super::{
    HEADER_CIPHER_LEN, HEADER_PLAIN_LEN, HEADER_VERSION, MAX_PAYLOAD, NONCE_LEN, SALT_LEN, TAG_LEN,
};

// ---------------------------------------------------------------------------
// AEAD / nonce
// ---------------------------------------------------------------------------

const KDF_MEMORY_KIB: u32 = 8;
const KDF_ITERATIONS: u32 = 3;
const KDF_PARALLELISM: u32 = 1;
const KDF_OUTPUT_LEN: usize = 32;
const AES_KEY_LEN: usize = 16;

fn derive_key(psk: &[u8], salt: &[u8; SALT_LEN]) -> io::Result<[u8; AES_KEY_LEN]> {
    let params = Params::new(
        KDF_MEMORY_KIB,
        KDF_ITERATIONS,
        KDF_PARALLELISM,
        Some(KDF_OUTPUT_LEN),
    )
    .map_err(|_| internal_error())?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = [0u8; KDF_OUTPUT_LEN];
    argon
        .hash_password_into(psk, salt, &mut output)
        .map_err(|_| internal_error())?;
    let mut key = [0u8; AES_KEY_LEN];
    key.copy_from_slice(&output[..AES_KEY_LEN]);
    Ok(key)
}

fn new_cipher(psk: &[u8], salt: &[u8; SALT_LEN]) -> io::Result<Aes128Gcm> {
    let key = derive_key(psk, salt)?;
    Aes128Gcm::new_from_slice(&key).map_err(|_| internal_error())
}

fn increase_nonce(nonce: &mut [u8; NONCE_LEN]) -> io::Result<()> {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return Ok(());
        }
    }
    Err(io::Error::other("Snell v6 nonce 溢出"))
}

fn put_header(header: &mut [u8; HEADER_PLAIN_LEN], padding_len: usize, payload_len: usize) {
    header[0] = HEADER_VERSION;
    header[1] = 0;
    header[2] = 0;
    header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
    header[5..7].copy_from_slice(&(payload_len as u16).to_be_bytes());
}

fn parse_header(header: &[u8]) -> io::Result<(usize, usize)> {
    let header: [u8; HEADER_PLAIN_LEN] = header
        .try_into()
        .map_err(|_| invalid("Snell v6 记录头长度无效"))?;
    if header[0] != HEADER_VERSION {
        return Err(invalid("Snell v6 记录头版本无效"));
    }
    // shaped 读取端与上游一致：忽略两个保留字节。
    let padding_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let payload_len = usize::from(u16::from_be_bytes([header[5], header[6]]));
    Ok((padding_len, payload_len))
}

// ---------------------------------------------------------------------------
// 写入端
// ---------------------------------------------------------------------------

/// default-mode 记录写入端。
///
/// 记录级 API 是同步的，便于在不同运行时的异步记录层中复用：
///
/// * [`ShapedWriter::write_data_at`] 对应上游 `Write`（按 chunk 策略切分）。
/// * [`ShapedWriter::write_packet_at`] 对应 `WritePacketBuffer`（整包一个记录，
///   但仍推进 chunk 状态）。
/// * [`ShapedWriter::write_zero_chunk_at`] 对应 `WriteZeroChunk`。
pub(crate) struct ShapedWriter {
    profile: Profile,
    cipher: Aes128Gcm,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    seq: u32,
    salt_sent: bool,
    chunk_size: usize,
    last_write_unix: i64,
}

impl ShapedWriter {
    /// 使用调用方提供的 16 字节 salt 创建写入端（测试或外部 CSPRNG）。
    pub(crate) fn new(psk: &[u8], salt: [u8; SALT_LEN]) -> io::Result<Self> {
        Self::with_profile(Profile::new(psk), psk, salt)
    }

    /// 与 [`Self::new`] 相同，但复用已派生的 profile。
    pub(crate) fn with_profile(
        profile: Profile,
        psk: &[u8],
        salt: [u8; SALT_LEN],
    ) -> io::Result<Self> {
        let cipher = new_cipher(psk, &salt)?;
        Ok(Self {
            profile,
            cipher,
            salt,
            nonce: [0u8; NONCE_LEN],
            seq: 0,
            salt_sent: false,
            chunk_size: 0,
            last_write_unix: 0,
        })
    }

    /// 使用系统 CSPRNG 生成 salt。
    pub(crate) fn new_random(psk: &[u8]) -> io::Result<Self> {
        Self::new(psk, random_salt()?)
    }

    pub(crate) fn profile(&self) -> &Profile {
        &self.profile
    }

    pub(crate) fn salt(&self) -> [u8; SALT_LEN] {
        self.salt
    }

    pub(crate) fn seq(&self) -> u32 {
        self.seq
    }

    /// 当前时间（秒）写入。
    pub(crate) fn write_data(&mut self, data: &[u8]) -> io::Result<Vec<u8>> {
        self.write_data_at(data, unix_now())
    }

    /// 按上游 `Write` 的 chunk/write 策略切分并编码。
    pub(crate) fn write_data_at(&mut self, mut data: &[u8], now_unix: i64) -> io::Result<Vec<u8>> {
        let mut output = Vec::new();
        while !data.is_empty() {
            let limit = self.payload_limit_for(now_unix)?;
            let count = data.len().min(limit);
            output.extend_from_slice(&self.make_record(&data[..count])?);
            data = &data[count..];
        }
        Ok(output)
    }

    /// UDP 包模式：推进 chunk 状态后，把整包编码为单个记录。
    pub(crate) fn write_packet_at(&mut self, payload: &[u8], now_unix: i64) -> io::Result<Vec<u8>> {
        if payload.len() > MAX_PAYLOAD {
            return Err(invalid("Snell v6 payload 超过记录上限"));
        }
        if payload.is_empty() {
            return Ok(Vec::new());
        }
        self.payload_limit_for(now_unix)?;
        self.make_record(payload)
    }

    pub(crate) fn write_zero_chunk(&mut self) -> io::Result<Vec<u8>> {
        self.write_zero_chunk_at(unix_now())
    }

    /// 编码零块（逻辑流 EOF）。零块仍可携带 shaped padding。
    pub(crate) fn write_zero_chunk_at(&mut self, now_unix: i64) -> io::Result<Vec<u8>> {
        self.payload_limit_for(now_unix)?;
        self.make_record(&[])
    }

    fn payload_limit_for(&mut self, now_unix: i64) -> io::Result<usize> {
        if self.last_write_unix == 0
            || now_unix.saturating_sub(self.last_write_unix) > self.profile.idle_reset_sec
        {
            self.chunk_size = self.profile.chunk_initial;
        }
        if self.chunk_size == 0 {
            self.chunk_size = self.profile.chunk_initial;
        }
        let mut payload_limit = self.profile.chunk_payload_limit(self.seq, self.chunk_size);
        if self.seq == 0 {
            payload_limit = payload_limit.min(self.profile.first_record_cap);
        }
        self.chunk_size = self.profile.next_chunk_size(self.chunk_size);
        self.last_write_unix = now_unix;
        Ok(payload_limit.clamp(1, MAX_PAYLOAD))
    }

    /// 生成单个记录（不改变 chunk 状态，但会推进 seq/nonce/salt 状态）。
    pub(super) fn make_record(&mut self, payload: &[u8]) -> io::Result<Vec<u8>> {
        if payload.len() > MAX_PAYLOAD {
            return Err(invalid("Snell v6 payload 超过记录上限"));
        }
        let seq = self.seq;
        let prefix_len = self.profile.record_prefix_len(seq);
        let (salt_block_len, salt_prefix_len) = if self.salt_sent {
            (0, 0)
        } else {
            let salt_block_len = self.profile.salt_block_len;
            (salt_block_len, salt_block_len - SALT_LEN)
        };
        let padding_len = self.profile.padding_len(
            seq,
            payload.len(),
            prefix_len,
            salt_prefix_len,
            salt_block_len,
        );
        let payload_cipher_len = if payload.is_empty() {
            0
        } else {
            payload.len() + TAG_LEN
        };
        let mut output = Vec::with_capacity(
            salt_block_len + prefix_len + HEADER_CIPHER_LEN + padding_len + payload_cipher_len,
        );

        // 首记录：先按 sentinel seq 填充，再写入被置换/掩码的 salt。
        if salt_block_len > 0 {
            let mut block = vec![0u8; salt_block_len];
            self.profile.fill_padding(u32::MAX, &mut block);
            self.profile.write_salt_block(&self.salt, &mut block);
            output.extend_from_slice(&block);
            self.salt_sent = true;
        }

        // record prefix 同时作为加密头的 AAD。
        let mut prefix = vec![0u8; prefix_len];
        self.profile.fill_padding(seq, &mut prefix);
        output.extend_from_slice(&prefix);

        let mut header = [0u8; HEADER_PLAIN_LEN];
        put_header(&mut header, padding_len, payload.len());
        let header_cipher = self
            .cipher
            .encrypt(
                (&self.nonce).into(),
                Payload {
                    msg: &header,
                    aad: &prefix,
                },
            )
            .map_err(|_| internal_error())?;
        increase_nonce(&mut self.nonce)?;
        output.extend_from_slice(&header_cipher);

        // padding 先填充，然后作为 payload 的 AAD；最后与密文混合。
        let mut padding = vec![0u8; padding_len];
        self.profile.fill_padding(seq, &mut padding);
        if !payload.is_empty() {
            let mut payload_cipher = self
                .cipher
                .encrypt(
                    (&self.nonce).into(),
                    Payload {
                        msg: payload,
                        aad: &padding,
                    },
                )
                .map_err(|_| internal_error())?;
            increase_nonce(&mut self.nonce)?;
            self.profile
                .mix_padding_payload(seq, &mut padding, &mut payload_cipher);
            output.extend_from_slice(&padding);
            output.extend_from_slice(&payload_cipher);
        } else {
            output.extend_from_slice(&padding);
        }

        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("Snell v6 seq 溢出"))?;
        Ok(output)
    }
}

// ---------------------------------------------------------------------------
// 读取端
// ---------------------------------------------------------------------------

/// 解码结果。`Zero` 对应上游的 `io.EOF` 零块。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DecodedRecord {
    Data(Vec<u8>),
    Zero,
}

struct PendingRecord {
    padding_len: usize,
    payload_len: usize,
    seq: u32,
}

/// default-mode 增量读取端。
///
/// 调用方把 socket/缓冲区读到的字节交给 [`Self::push`]，然后反复调用
/// [`Self::next_record`]：`Ok(None)` 表示当前缓冲不足，需继续 `push`。
/// 只在完整记录到齐后才消费状态，可安全用于 `select!` 驱动的读取循环。
pub(crate) struct ShapedReader {
    profile: Profile,
    psk: Vec<u8>,
    cipher: Option<Aes128Gcm>,
    nonce: [u8; NONCE_LEN],
    seq: u32,
    buffer: Vec<u8>,
    offset: usize,
    pending: Option<PendingRecord>,
}

impl ShapedReader {
    pub(crate) fn new(psk: &[u8]) -> Self {
        Self::with_profile(Profile::new(psk), psk)
    }

    pub(crate) fn with_profile(profile: Profile, psk: &[u8]) -> Self {
        Self {
            profile,
            psk: psk.to_vec(),
            cipher: None,
            nonce: [0u8; NONCE_LEN],
            seq: 0,
            buffer: Vec::new(),
            offset: 0,
            pending: None,
        }
    }

    pub(crate) fn profile(&self) -> &Profile {
        &self.profile
    }

    pub(crate) fn push(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// 尚未消费的缓冲字节数。
    pub(crate) fn buffered(&self) -> usize {
        self.buffer.len() - self.offset
    }

    /// 尝试解码下一条记录；缓冲不足时返回 `Ok(None)`。
    pub(crate) fn next_record(&mut self) -> io::Result<Option<DecodedRecord>> {
        loop {
            if let Some(pending) = self.pending.as_ref() {
                let body_len = pending.padding_len
                    + pending.payload_len
                    + if pending.payload_len > 0 { TAG_LEN } else { 0 };
                if self.available() < body_len {
                    self.compact();
                    return Ok(None);
                }
                let padding_len = pending.padding_len;
                let payload_len = pending.payload_len;
                let seq = pending.seq;
                if payload_len == 0 {
                    let _ = self.take(padding_len);
                    self.pending = None;
                    self.compact();
                    return Ok(Some(DecodedRecord::Zero));
                }
                let mut padding = self.take(padding_len).to_vec();
                let mut payload_cipher = self.take(payload_len + TAG_LEN).to_vec();
                self.profile
                    .mix_padding_payload(seq, &mut padding, &mut payload_cipher);
                let cipher = self
                    .cipher
                    .as_ref()
                    .ok_or_else(|| io::Error::other("Snell v6 AEAD 未初始化"))?;
                let payload = cipher
                    .decrypt(
                        (&self.nonce).into(),
                        Payload {
                            msg: &payload_cipher,
                            aad: &padding,
                        },
                    )
                    .map_err(|_| auth_error())?;
                increase_nonce(&mut self.nonce)?;
                if payload.len() != payload_len {
                    return Err(auth_error());
                }
                self.pending = None;
                self.compact();
                return Ok(Some(DecodedRecord::Data(payload)));
            }

            if self.cipher.is_none() {
                let block_len = self.profile.salt_block_len;
                if self.available() < block_len {
                    self.compact();
                    return Ok(None);
                }
                let block = self.take(block_len).to_vec();
                let salt = self.profile.extract_salt(&block);
                self.cipher = Some(new_cipher(&self.psk, &salt)?);
                continue;
            }

            let prefix_len = self.profile.record_prefix_len(self.seq);
            let header_total = prefix_len + HEADER_CIPHER_LEN;
            if self.available() < header_total {
                self.compact();
                return Ok(None);
            }
            let prefix = self.take(prefix_len).to_vec();
            let header_cipher = self.take(HEADER_CIPHER_LEN).to_vec();
            let cipher = self
                .cipher
                .as_ref()
                .ok_or_else(|| io::Error::other("Snell v6 AEAD 未初始化"))?;
            let header = cipher
                .decrypt(
                    (&self.nonce).into(),
                    Payload {
                        msg: &header_cipher,
                        aad: &prefix,
                    },
                )
                .map_err(|_| auth_error())?;
            increase_nonce(&mut self.nonce)?;
            let (padding_len, payload_len) = parse_header(&header)?;
            let seq = self.seq;
            self.seq = self
                .seq
                .checked_add(1)
                .ok_or_else(|| io::Error::other("Snell v6 seq 溢出"))?;
            self.pending = Some(PendingRecord {
                padding_len,
                payload_len,
                seq,
            });
        }
    }

    fn available(&self) -> usize {
        self.buffer.len() - self.offset
    }

    fn take(&mut self, length: usize) -> &[u8] {
        let start = self.offset;
        let end = start + length;
        self.offset = end;
        &self.buffer[start..end]
    }

    fn compact(&mut self) {
        if self.offset == self.buffer.len() {
            self.buffer.clear();
            self.offset = 0;
        } else if self.offset >= 4096 {
            self.buffer.drain(..self.offset);
            self.offset = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// 随机数与工具
// ---------------------------------------------------------------------------

/// 生成首记录 salt。必须使用 CSPRNG。
pub(crate) fn random_salt() -> io::Result<[u8; SALT_LEN]> {
    let mut salt = [0u8; SALT_LEN];
    aws_lc_rs::rand::fill(&mut salt).map_err(|_| io::Error::other("Snell v6 安全随机源失败"))?;
    Ok(salt)
}

fn unix_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn auth_error() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "Snell v6 认证失败")
}

fn internal_error() -> io::Error {
    io::Error::other("Snell v6 内部错误")
}
