use std::io;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce, Tag};
use chacha20poly1305::ChaCha20Poly1305;
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};

use super::{
    CTR_CONTEXT, IV_LEN, LENGTH_LEN, MAX_AEAD_OPS, MAX_NONCE, MAX_RECORD, MIN_RECORD,
    RECORD_HEADER, TAG_LEN,
};

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn random_fill(buffer: &mut [u8]) -> io::Result<()> {
    aws_lc_rs::rand::fill(buffer).map_err(|_| io::Error::other("随机数生成失败"))
}

/// 均匀随机数 `[0, bound)`；`bound <= 1` 时返回 0。
pub(super) fn random_below(bound: u32) -> io::Result<u32> {
    if bound <= 1 {
        return Ok(0);
    }
    // 拒绝采样避免取模偏差。
    let zone = u32::MAX - (u32::MAX % bound);
    let mut bytes = [0u8; 4];
    loop {
        random_fill(&mut bytes)?;
        let value = u32::from_le_bytes(bytes);
        if value < zone {
            return Ok(value % bound);
        }
    }
}

/// 与上游 `crypto.RandBetween` 相同的半开区间：`[from, to)`；`to - from <= 1` 时返回 `from`。
pub(super) fn random_between(from: u32, to: u32) -> io::Result<u32> {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let distance = to - from;
    if distance <= 1 {
        return Ok(from);
    }
    Ok(from + random_below(distance)?)
}

pub(super) fn increment_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut().rev() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            break;
        }
    }
}

pub(super) fn counter_nonce(value: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&value.to_be_bytes());
    nonce
}

pub(super) fn encode_length(length: usize) -> [u8; LENGTH_LEN] {
    (length as u16).to_be_bytes()
}

pub(super) fn decode_length(bytes: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))
}

pub(super) fn record_header(length: usize) -> [u8; RECORD_HEADER] {
    let [high, low] = (length as u16).to_be_bytes();
    [23, 3, 3, high, low]
}

/// 与上游 `DecodeHeader` 等价：魔数不符按长度 0 处理，最终统一校验范围。
pub(super) fn decode_header(header: &[u8]) -> io::Result<usize> {
    let length = if header[0] == 23 && header[1] == 3 && header[2] == 3 {
        usize::from(u16::from_be_bytes([header[3], header[4]]))
    } else {
        0
    };
    if !(MIN_RECORD..=MAX_RECORD).contains(&length) {
        return Err(invalid("VLESS Encryption 记录头长度非法"));
    }
    Ok(length)
}

/// 混淆层的宽松解析：上游忽略错误并直接使用长度值（魔数不符时为 0）。
pub(super) fn skip_header_len(header: &[u8]) -> usize {
    if header[0] == 23 && header[1] == 3 && header[2] == 3 {
        usize::from(u16::from_be_bytes([header[3], header[4]]))
    } else {
        0
    }
}

/// BLAKE3 derive-key；上下文可以是任意字节（VLESS Encryption 用随机材料做上下文）。
pub(super) fn derive_key(context: &[u8], material: &[u8]) -> [u8; 32] {
    use blake3::hazmat::HasherExt as _;
    let context_key = blake3::hazmat::hash_derive_key_context_bytes(context);
    let mut hasher = blake3::Hasher::new_from_context_key(&context_key);
    hasher.update(material);
    *hasher.finalize().as_bytes()
}

pub(super) fn derive_aead(context: &[u8], material: &[u8], use_aes: bool) -> io::Result<Cipher> {
    Cipher::new(use_aes, &derive_key(context, material))
}

// --------------------------------------------------------------------------
// 密码原语封装
// --------------------------------------------------------------------------

/// AES-256-CTR，只用于 `random` 模式混淆记录头。
pub(super) struct Ctr(Ctr128BE<aes::Aes256>);

impl Ctr {
    pub(super) fn new(material: &[u8], iv: &[u8; IV_LEN]) -> Self {
        let key = blake3::derive_key(CTR_CONTEXT, material);
        Self(Ctr128BE::new(&key.into(), &(*iv).into()))
    }

    pub(super) fn apply(&mut self, buffer: &mut [u8]) {
        self.0.apply_keystream(buffer);
    }
}

pub(super) enum Cipher {
    Aes(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

impl Cipher {
    fn new(use_aes: bool, key: &[u8; 32]) -> io::Result<Self> {
        if use_aes {
            Aes256Gcm::new_from_slice(key)
                .map(|cipher| Self::Aes(Box::new(cipher)))
                .map_err(|_| invalid("VLESS Encryption AEAD 密钥长度非法"))
        } else {
            ChaCha20Poly1305::new_from_slice(key)
                .map(|cipher| Self::ChaCha(Box::new(cipher)))
                .map_err(|_| invalid("VLESS Encryption AEAD 密钥长度非法"))
        }
    }

    fn seal(
        &self,
        nonce: &[u8; 12],
        associated_data: &[u8],
        buffer: &mut [u8],
    ) -> io::Result<[u8; TAG_LEN]> {
        let nonce: Nonce<Aes256Gcm> = (*nonce).into();
        let produced = match self {
            Self::Aes(cipher) => {
                cipher.encrypt_inout_detached(&nonce, associated_data, buffer.into())
            }
            Self::ChaCha(cipher) => {
                cipher.encrypt_inout_detached(&nonce, associated_data, buffer.into())
            }
        }
        .map_err(|_| io::Error::other("VLESS Encryption 加密失败"))?;
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&produced);
        Ok(tag)
    }

    fn open(
        &self,
        nonce: &[u8; 12],
        associated_data: &[u8],
        buffer: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> io::Result<()> {
        let nonce: Nonce<Aes256Gcm> = (*nonce).into();
        let tag: Tag<Aes256Gcm> = (*tag).into();
        match self {
            Self::Aes(cipher) => {
                cipher.decrypt_inout_detached(&nonce, associated_data, buffer.into(), &tag)
            }
            Self::ChaCha(cipher) => {
                cipher.decrypt_inout_detached(&nonce, associated_data, buffer.into(), &tag)
            }
        }
        .map_err(|_| invalid("VLESS Encryption 认证失败"))
    }
}

pub(super) fn seal_message(
    cipher: &Cipher,
    nonce: &[u8; 12],
    associated_data: &[u8],
    plaintext: &[u8],
) -> io::Result<Vec<u8>> {
    let mut buffer = plaintext.to_vec();
    let tag = cipher.seal(nonce, associated_data, &mut buffer)?;
    buffer.extend_from_slice(&tag);
    Ok(buffer)
}

/// 解密并返回明文；不修改调用方缓冲区。
pub(super) fn open_message(
    cipher: &Cipher,
    nonce: &[u8; 12],
    associated_data: &[u8],
    ciphertext: &[u8],
) -> io::Result<Vec<u8>> {
    if ciphertext.len() < TAG_LEN {
        return Err(invalid("VLESS Encryption 密文过短"));
    }
    let mut buffer = ciphertext.to_vec();
    let length = buffer.len();
    let (body, tag) = buffer.split_at_mut(length - TAG_LEN);
    let tag: [u8; TAG_LEN] = tag.try_into().expect("标签长度已校验");
    cipher.open(nonce, associated_data, body, &tag)?;
    buffer.truncate(length - TAG_LEN);
    Ok(buffer)
}

/// 记录层 AEAD：12 字节大端计数器，首次使用 1；全 0xFF 后用整条记录重密钥。
pub(super) struct Aead {
    pub(super) cipher: Cipher,
    united: [u8; 96],
    use_aes: bool,
    pub(super) nonce: [u8; 12],
    ops: u64,
}

impl Aead {
    pub(super) fn from_cipher(
        cipher: Cipher,
        united: [u8; 96],
        use_aes: bool,
        nonce: [u8; 12],
    ) -> Self {
        Self {
            cipher,
            united,
            use_aes,
            nonce,
            ops: 0,
        }
    }

    fn advance(&mut self) -> io::Result<()> {
        if self.ops >= MAX_AEAD_OPS {
            return Err(io::Error::other("VLESS Encryption 记录密钥用量超限"));
        }
        self.ops += 1;
        increment_nonce(&mut self.nonce);
        Ok(())
    }

    fn rekey(&mut self, context: &[u8]) -> io::Result<()> {
        self.cipher = derive_aead(context, &self.united, self.use_aes)?;
        self.nonce = [0u8; 12];
        Ok(())
    }

    pub(super) fn seal(
        &mut self,
        header: &[u8; RECORD_HEADER],
        body: &mut [u8],
    ) -> io::Result<[u8; TAG_LEN]> {
        let rekey = self.nonce == MAX_NONCE;
        self.advance()?;
        let tag = self.cipher.seal(&self.nonce, header, body)?;
        if rekey {
            let mut context = Vec::with_capacity(RECORD_HEADER + body.len() + TAG_LEN);
            context.extend_from_slice(header);
            context.extend_from_slice(body);
            context.extend_from_slice(&tag);
            self.rekey(&context)?;
        }
        Ok(tag)
    }

    pub(super) fn open(
        &mut self,
        header: &[u8; RECORD_HEADER],
        body: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> io::Result<()> {
        let rekey = self.nonce == MAX_NONCE;
        // 重密钥上下文使用密文，必须在解密前取走。
        let context = if rekey {
            let mut context = Vec::with_capacity(RECORD_HEADER + body.len() + TAG_LEN);
            context.extend_from_slice(header);
            context.extend_from_slice(body);
            context.extend_from_slice(tag);
            Some(context)
        } else {
            None
        };
        self.advance()?;
        self.cipher.open(&self.nonce, header, body, tag)?;
        if let Some(context) = context {
            self.rekey(&context)?;
        }
        Ok(())
    }
}
