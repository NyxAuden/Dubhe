//! Snell AEAD / Raw / v6 Shaped 记录层与密钥派生。

use super::*;

// ---------------------------------------------------------------------------
// 记录层
// ---------------------------------------------------------------------------

/// 一条记录在解析完头部后、载荷尚未到齐时的中间状态。
#[derive(Clone, Copy)]
struct PendingRecord {
    padding_len: usize,
    payload_len: usize,
}

pub(super) struct RecordReader<R> {
    pub(super) inner: R,
    cipher: Aes128Gcm,
    nonce: [u8; NONCE_LEN],
    salt: [u8; SALT_LEN],
    /// v4/v5 允许首记录 padding；v6 unshaped 要求为零。
    allow_padding: bool,
    /// 已从底层读出、尚未消费的字节；最多一条记录。
    buffer: Vec<u8>,
    pending: Option<PendingRecord>,
}

impl<R: AsyncRead + Unpin> RecordReader<R> {
    pub(super) async fn new(mut inner: R, psk: &[u8], allow_padding: bool) -> io::Result<Self> {
        // salt 是固定 16 字节且不参与取消安全状态机；握手阶段整体受超时约束。
        let mut salt = [0u8; SALT_LEN];
        let mut filled = 0;
        while filled < SALT_LEN {
            let count = inner.read(&mut salt[filled..]).await?;
            if count == 0 {
                return Err(truncated_error());
            }
            filled += count;
        }
        let key = derive_key(psk, &salt)?;
        let cipher = Aes128Gcm::new_from_slice(&key).map_err(|_| internal_error())?;
        Ok(Self {
            inner,
            cipher,
            nonce: [0u8; NONCE_LEN],
            salt,
            allow_padding,
            buffer: Vec::new(),
            pending: None,
        })
    }

    pub(super) fn salt(&self) -> [u8; SALT_LEN] {
        self.salt
    }

    /// 读取一个记录。`Ok(None)` 表示零块（逻辑流 EOF）。
    ///
    /// 该 future 是取消安全的：所有已读字节先进入 `buffer`，头部解析结果
    /// 保存在 `pending`，被 `select!` 取消后再次调用可从断点继续。
    pub(super) async fn read_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(pending) = self.pending {
                let total = pending
                    .padding_len
                    .checked_add(pending.payload_len)
                    .and_then(|value| value.checked_add(TAG_LEN))
                    .ok_or_else(|| invalid("Snell 记录长度溢出"))?;
                if total > MAX_RECORD_WIRE {
                    return Err(invalid("Snell 记录超过上限"));
                }
                self.fill(total).await?;

                let record = self.buffer.get(..total).ok_or_else(truncated_error)?;
                let (padding_bytes, payload_bytes) = record.split_at(pending.padding_len);
                let mut padding = padding_bytes.to_vec();
                let mut payload_cipher = payload_bytes.to_vec();

                // 与写入端相同的奇数字节交换，先还原再解密。
                interleave(&mut padding, &mut payload_cipher);

                let payload = self
                    .cipher
                    .decrypt(
                        (&self.nonce).into(),
                        Payload {
                            msg: &payload_cipher,
                            aad: &[],
                        },
                    )
                    .map_err(|_| auth_error())?;
                increment_nonce(&mut self.nonce)?;
                if payload.len() != pending.payload_len {
                    return Err(auth_error());
                }
                self.buffer.drain(..total);
                self.pending = None;
                return Ok(Some(payload));
            }

            self.fill(HEADER_CIPHER_LEN).await?;
            let header_cipher = self
                .buffer
                .get(..HEADER_CIPHER_LEN)
                .ok_or_else(truncated_error)?;
            let header = self
                .cipher
                .decrypt(
                    (&self.nonce).into(),
                    Payload {
                        msg: header_cipher,
                        aad: &[],
                    },
                )
                .map_err(|_| auth_error())?;
            increment_nonce(&mut self.nonce)?;

            let header: [u8; HEADER_PLAIN_LEN] =
                header.as_slice().try_into().map_err(|_| auth_error())?;
            if header[0] != HEADER_VERSION || header[1] != 0 || header[2] != 0 {
                return Err(invalid("Snell 记录头无效"));
            }
            let padding_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
            let payload_len = usize::from(u16::from_be_bytes([header[5], header[6]]));

            let maximum = if self.allow_padding {
                MAX_PAYLOAD
            } else {
                u16::MAX as usize
            };
            if payload_len > maximum {
                return Err(invalid("Snell 记录载荷超过上限"));
            }
            if padding_len > MAX_PADDING {
                return Err(invalid("Snell 记录 padding 超过上限"));
            }
            if padding_len > 0 && !self.allow_padding {
                return Err(invalid("Snell v6 unshaped 记录不得携带 padding"));
            }

            self.buffer.drain(..HEADER_CIPHER_LEN);
            if payload_len == 0 {
                if padding_len != 0 {
                    return Err(invalid("Snell 零块携带 padding"));
                }
                return Ok(None);
            }
            // 头部已消费且 nonce 已前进；下一轮只等待载荷。
            self.pending = Some(PendingRecord {
                padding_len,
                payload_len,
            });
        }
    }

    /// 确保 `buffer` 至少有 `needed` 字节。读取量严格不超过缺口，
    /// 因此缓冲区不会超过当前记录大小。
    async fn fill(&mut self, needed: usize) -> io::Result<()> {
        if needed > MAX_RECORD_WIRE {
            return Err(invalid("Snell 记录超过上限"));
        }
        let mut chunk = [0u8; 4096];
        while self.buffer.len() < needed {
            let want = (needed - self.buffer.len()).min(chunk.len());
            let count = self.inner.read(&mut chunk[..want]).await?;
            if count == 0 {
                return Err(truncated_error());
            }
            self.buffer.extend_from_slice(&chunk[..count]);
        }
        Ok(())
    }
}

pub(super) struct RecordWriter<W> {
    pub(super) inner: W,
    cipher: Aes128Gcm,
    nonce: [u8; NONCE_LEN],
    first: bool,
    /// v4/v5 首记录 padding；v6 unshaped 固定为零。
    pad: bool,
}

impl<W: AsyncWrite + Unpin> RecordWriter<W> {
    pub(super) async fn new(mut inner: W, psk: &[u8], pad: bool) -> io::Result<Self> {
        let mut salt = [0u8; SALT_LEN];
        secure_random(&mut salt)?;
        // 先完成 KDF 再写出 salt，避免内部错误时泄漏半个握手。
        let key = derive_key(psk, &salt)?;
        let cipher = Aes128Gcm::new_from_slice(&key).map_err(|_| internal_error())?;
        inner.write_all(&salt).await?;
        Ok(Self {
            inner,
            cipher,
            nonce: [0u8; NONCE_LEN],
            first: true,
            pad,
        })
    }

    pub(super) async fn write_data(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let maximum = if self.pad {
                MAX_PAYLOAD
            } else {
                u16::MAX as usize
            };
            let count = data.len().min(maximum);
            self.write_record(&data[..count]).await?;
            data = &data[count..];
        }
        Ok(())
    }

    /// 零块只包含一个加密头：payload 与 tag 都不写出，nonce 仅前进一次。
    /// 这与 v4 `writeSliceRecordLocked(nil, 0)` 和 v5 `WriteZeroChunk` 一致。
    pub(super) async fn write_zero(&mut self) -> io::Result<()> {
        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = HEADER_VERSION;
        let header_cipher = self
            .cipher
            .encrypt(
                (&self.nonce).into(),
                Payload {
                    msg: &header,
                    aad: &[],
                },
            )
            .map_err(|_| internal_error())?;
        increment_nonce(&mut self.nonce)?;
        self.first = false;
        self.inner.write_all(&header_cipher).await
    }

    pub(super) async fn write_record(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() {
            return self.write_zero().await;
        }
        let maximum = if self.pad {
            MAX_PAYLOAD
        } else {
            u16::MAX as usize
        };
        if payload.len() > maximum {
            return Err(invalid("Snell 写出载荷超过上限"));
        }

        // 每个方向的首个非空记录带 0x100..=0x1ff 随机 padding。
        let padding_len = if self.first && self.pad && !payload.is_empty() {
            let mut random = [0u8; 1];
            secure_random(&mut random)?;
            INITIAL_PADDING_MIN + usize::from(random[0])
        } else {
            0
        };

        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = HEADER_VERSION;
        header[1] = 0;
        header[2] = 0;
        header[3..5].copy_from_slice(&(padding_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());

        let header_cipher = self
            .cipher
            .encrypt(
                (&self.nonce).into(),
                Payload {
                    msg: &header,
                    aad: &[],
                },
            )
            .map_err(|_| internal_error())?;
        increment_nonce(&mut self.nonce)?;

        let mut padding = vec![0u8; padding_len];
        if padding_len > 0 {
            secure_random(&mut padding)?;
        }
        let mut payload_cipher = self
            .cipher
            .encrypt(
                (&self.nonce).into(),
                Payload {
                    msg: payload,
                    aad: &[],
                },
            )
            .map_err(|_| internal_error())?;
        increment_nonce(&mut self.nonce)?;

        interleave(&mut padding, &mut payload_cipher);

        let mut record = Vec::with_capacity(HEADER_CIPHER_LEN + padding_len + payload_cipher.len());
        record.extend_from_slice(&header_cipher);
        record.extend_from_slice(&padding);
        record.extend_from_slice(&payload_cipher);
        self.inner.write_all(&record).await?;
        self.first = false;
        Ok(())
    }
}

/// v6 `unsafe-raw` 读取器：明文头 + 明文载荷。
pub(super) struct RawReader<R> {
    inner: R,
    buffer: Vec<u8>,
}

impl<R: AsyncRead + Unpin> RawReader<R> {
    pub(super) fn new(inner: R) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
        }
    }

    async fn fill(&mut self, needed: usize) -> io::Result<()> {
        while self.buffer.len() < needed {
            let mut data = [0u8; 4096];
            let count = (needed - self.buffer.len()).min(data.len());
            let received = self.inner.read(&mut data[..count]).await?;
            if received == 0 {
                return Err(truncated_error());
            }
            self.buffer.extend_from_slice(&data[..received]);
        }
        Ok(())
    }

    pub(super) async fn read_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.fill(HEADER_PLAIN_LEN).await?;
        let header = &self.buffer[..HEADER_PLAIN_LEN];
        if header[0] != HEADER_VERSION || header[1] != 0 || header[2] != 0 {
            return Err(invalid("Snell 记录头无效"));
        }
        let padding_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let payload_len = usize::from(u16::from_be_bytes([header[5], header[6]]));
        if padding_len != 0 {
            return Err(invalid("Snell unsafe-raw 记录无效"));
        }
        if payload_len == 0 {
            self.buffer.clear();
            return Ok(None);
        }
        // header与payload均在实例中保留，select!取消后不会丢半帧。
        self.fill(HEADER_PLAIN_LEN + payload_len).await?;
        let payload = self.buffer[HEADER_PLAIN_LEN..].to_vec();
        self.buffer.clear();
        Ok(Some(payload))
    }
}

/// v6 `unsafe-raw` 写入器：不加密、不 padding。
pub(super) struct RawWriter<W> {
    inner: W,
}

impl<W: AsyncWrite + Unpin> RawWriter<W> {
    pub(super) fn new(inner: W) -> Self {
        Self { inner }
    }

    pub(super) async fn write_record(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.len() > u16::MAX as usize {
            return Err(invalid("Snell raw记录过长"));
        }
        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = HEADER_VERSION;
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        self.inner.write_all(&header).await?;
        self.inner.write_all(payload).await
    }

    pub(super) async fn write_data(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            let count = data.len().min(u16::MAX as usize);
            self.write_record(&data[..count]).await?;
            data = &data[count..];
        }
        Ok(())
    }

    pub(super) async fn write_zero(&mut self) -> io::Result<()> {
        let mut header = [0u8; HEADER_PLAIN_LEN];
        header[0] = HEADER_VERSION;
        self.inner.write_all(&header).await
    }
}

/// v6 `default` shaped 读取器：把异步字节流喂给增量解码器。
pub(super) struct ShapedV6Reader<R> {
    inner: R,
    reader: crate::protocol::snell_v6::ShapedReader,
}

impl<R: AsyncRead + Unpin> ShapedV6Reader<R> {
    pub(super) fn new(inner: R, psk: &[u8]) -> Self {
        Self {
            inner,
            reader: crate::protocol::snell_v6::ShapedReader::new(psk),
        }
    }

    pub(super) async fn read_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.reader.next_record()? {
                Some(crate::protocol::snell_v6::DecodedRecord::Data(data)) => {
                    return Ok(Some(data));
                }
                Some(crate::protocol::snell_v6::DecodedRecord::Zero) => return Ok(None),
                None => {
                    let mut buffer = [0u8; 8192];
                    let count = self.inner.read(&mut buffer).await?;
                    if count == 0 {
                        return Err(truncated_error());
                    }
                    self.reader.push(&buffer[..count]);
                }
            }
        }
    }
}

pub(super) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}

/// 记录读取器：按实例模式选择 AEAD 或明文记录层。
#[allow(clippy::large_enum_variant)] // 连接期构造一次，热路径只匹配。
pub(super) enum Reader<R> {
    Aead(RecordReader<R>),
    ShapedV6(ShapedV6Reader<R>),
    Raw(RawReader<R>),
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub(super) async fn read_record(&mut self) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Aead(reader) => reader.read_record().await,
            Self::ShapedV6(reader) => reader.read_record().await,
            Self::Raw(reader) => reader.read_record().await,
        }
    }

    pub(super) fn salt(&self) -> Option<[u8; SALT_LEN]> {
        match self {
            Self::Aead(reader) => Some(reader.salt()),
            Self::ShapedV6(_) | Self::Raw(_) => None,
        }
    }
}

/// 记录写入器：按实例模式选择 AEAD 或明文记录层。
#[allow(clippy::large_enum_variant)] // 连接期构造一次，热路径只匹配。
pub(super) enum Writer<W> {
    Aead(RecordWriter<W>),
    ShapedV6 {
        inner: W,
        writer: crate::protocol::snell_v6::ShapedWriter,
    },
    Raw(RawWriter<W>),
}

impl<W: AsyncWrite + Unpin> Writer<W> {
    pub(super) fn max_payload(&self) -> usize {
        match self {
            Self::Aead(writer) if writer.pad => MAX_PAYLOAD,
            _ => u16::MAX as usize,
        }
    }

    pub(super) async fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Aead(writer) => writer.inner.flush().await,
            Self::ShapedV6 { inner, .. } => inner.flush().await,
            Self::Raw(writer) => writer.inner.flush().await,
        }
    }

    pub(super) async fn write_record(&mut self, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Aead(writer) => writer.write_record(payload).await,
            Self::ShapedV6 { inner, writer } => {
                let encoded = writer.write_data_at(payload, unix_now())?;
                inner.write_all(&encoded).await
            }
            Self::Raw(writer) => writer.write_record(payload).await,
        }?;
        // obfs承载可能已缓冲首头/末块，记录写完成不能留下等待下一业务写的尾部。
        self.flush().await
    }

    pub(super) async fn write_data(&mut self, data: &[u8]) -> io::Result<()> {
        match self {
            Self::Aead(writer) => writer.write_data(data).await,
            Self::ShapedV6 { inner, writer } => {
                let encoded = writer.write_data_at(data, unix_now())?;
                inner.write_all(&encoded).await
            }
            Self::Raw(writer) => writer.write_data(data).await,
        }?;
        self.flush().await
    }

    /// UDP 数据报必须保持单记录边界；v6 default 使用 packet 模式。
    pub(super) async fn write_packet(&mut self, payload: &[u8]) -> io::Result<()> {
        match self {
            Self::Aead(writer) => writer.write_record(payload).await,
            Self::ShapedV6 { inner, writer } => {
                let encoded = writer.write_packet_at(payload, unix_now())?;
                inner.write_all(&encoded).await
            }
            Self::Raw(writer) => writer.write_record(payload).await,
        }?;
        self.flush().await
    }

    pub(super) async fn write_zero(&mut self) -> io::Result<()> {
        match self {
            Self::Aead(writer) => writer.write_zero().await,
            Self::ShapedV6 { inner, writer } => {
                let encoded = writer.write_zero_chunk_at(unix_now())?;
                inner.write_all(&encoded).await
            }
            Self::Raw(writer) => writer.write_zero().await,
        }?;
        self.flush().await
    }
}

/// 隧道写方向：首次需要写数据时才生成 salt，认证失败时不会产生任何输出。
pub(super) struct TunnelIo<W> {
    pub(super) writer: Option<Writer<W>>,
    half: Option<W>,
    mode: Mode,
}

impl<W: AsyncWrite + Unpin> TunnelIo<W> {
    pub(super) fn new(half: W, mode: Mode) -> Self {
        Self {
            writer: None,
            half: Some(half),
            mode,
        }
    }

    pub(super) async fn writer(&mut self, psk: &[u8]) -> io::Result<&mut Writer<W>> {
        if self.writer.is_none() {
            let half = self
                .half
                .take()
                .ok_or_else(|| io::Error::other("Snell 写方向已初始化"))?;
            let writer = match self.mode {
                Mode::Shaped | Mode::Unshaped => {
                    Writer::Aead(RecordWriter::new(half, psk, self.mode == Mode::Shaped).await?)
                }
                Mode::Default => Writer::ShapedV6 {
                    inner: half,
                    writer: crate::protocol::snell_v6::ShapedWriter::new_random(psk)?,
                },
                Mode::UnsafeRaw => Writer::Raw(RawWriter::new(half)),
            };
            self.writer = Some(writer);
        }
        self.writer
            .as_mut()
            .ok_or_else(|| io::Error::other("Snell 写方向未初始化"))
    }
}

fn interleave(padding: &mut [u8], payload_cipher: &mut [u8]) {
    let limit = padding.len().min(payload_cipher.len());
    let mut index = 0;
    while index < limit {
        std::mem::swap(&mut padding[index], &mut payload_cipher[index]);
        index += 2;
    }
}

fn increment_nonce(nonce: &mut [u8; NONCE_LEN]) -> io::Result<()> {
    for byte in nonce.iter_mut() {
        *byte = (*byte).wrapping_add(1);
        if *byte != 0 {
            return Ok(());
        }
    }
    Err(io::Error::other("Snell nonce 溢出"))
}

pub(super) fn derive_key(psk: &[u8], salt: &[u8; SALT_LEN]) -> io::Result<[u8; AES_KEY_LEN]> {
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

pub(super) fn secure_random(bytes: &mut [u8]) -> io::Result<()> {
    aws_lc_rs::rand::fill(bytes).map_err(|_| io::Error::other("Snell 安全随机源失败"))
}
