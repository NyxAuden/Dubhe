//! WireGuard 密码原语封装：
//! - X25519 ECDH 与 ChaCha20-Poly1305 委托 `aws-lc-rs`（原生汇编加速）；
//! - BLAKE2s-256 / BLAKE2s-128 MAC / HMAC-BLAKE2s / KDF1..3 委托 `blake2`；
//! - XChaCha20-Poly1305（CookieReply）委托 `chacha20poly1305`；
//! - 常量时间比较委托 `subtle`。

use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::{
    aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    agreement::{self, PrivateKey, UnparsedPublicKey, X25519},
};
use blake2::{
    Blake2s256, Blake2sMac, Digest,
    digest::{Mac, consts::U16},
};
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead as _, KeyInit as _, Payload},
};
use subtle::ConstantTimeEq;

use super::WireGuardError;

pub(crate) const AEAD_TAG_LEN: usize = 16;
pub(crate) const MAC_LEN: usize = 16;
pub(crate) const XNONCE_LEN: usize = 24;
pub(crate) const TAI64N_LEN: usize = 12;

/// 安全清零字节切片，防止编译器死写消除。
pub(crate) fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        // SAFETY: `byte` 指向有效可写内存，单字节 volatile 写不会越界或破坏对齐。
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// 填充密码学安全随机数。
pub(crate) fn fill_random(dest: &mut [u8]) {
    getrandom::fill(dest).expect("系统 CSPRNG 不可用");
}

/// 常量时间 16 字节相等比较。
pub(crate) fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    bool::from(a.ct_eq(b))
}

/// 常量时间 32 字节相等比较。
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

/// X25519 密钥类型（对齐 WireGuard / RFC 7748 语义，Drop 自动清零私钥）。
pub mod x25519 {
    use super::*;

    /// RFC 7748 夹紧后的 32 字节 X25519 私钥。
    #[derive(Clone)]
    pub struct StaticSecret {
        bytes: [u8; 32],
    }

    impl Drop for StaticSecret {
        fn drop(&mut self) {
            zeroize_bytes(&mut self.bytes);
        }
    }

    impl From<[u8; 32]> for StaticSecret {
        fn from(mut bytes: [u8; 32]) -> Self {
            clamp_scalar(&mut bytes);
            Self { bytes }
        }
    }

    impl StaticSecret {
        pub fn random() -> Self {
            let mut bytes = [0u8; 32];
            fill_random(&mut bytes);
            Self::from(bytes)
        }

        pub fn to_bytes(&self) -> [u8; 32] {
            self.bytes
        }

        pub fn diffie_hellman(&self, peer: &PublicKey) -> Result<[u8; 32], WireGuardError> {
            let private = PrivateKey::from_private_key(&X25519, &self.bytes)
                .map_err(|_| WireGuardError::InvalidKey)?;
            let peer_key = UnparsedPublicKey::new(&X25519, peer.as_bytes());
            let shared = agreement::agree(&private, peer_key, WireGuardError::InvalidKey, |raw| {
                let mut out = [0u8; 32];
                if raw.len() != 32 {
                    return Err(WireGuardError::InvalidKey);
                }
                out.copy_from_slice(raw);
                Ok(out)
            })?;
            // WireGuard §5.4 明确要求拒绝全零共享密钥（低阶点）。
            if ct_eq_32(&shared, &[0u8; 32]) {
                return Err(WireGuardError::InvalidKey);
            }
            Ok(shared)
        }
    }

    /// 32 字节 X25519 公钥。
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    pub struct PublicKey {
        bytes: [u8; 32],
    }

    impl std::fmt::Debug for PublicKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_tuple("PublicKey").field(&"[REDACTED]").finish()
        }
    }

    impl From<[u8; 32]> for PublicKey {
        fn from(bytes: [u8; 32]) -> Self {
            Self { bytes }
        }
    }

    impl From<&StaticSecret> for PublicKey {
        fn from(secret: &StaticSecret) -> Self {
            let private = PrivateKey::from_private_key(&X25519, &secret.bytes)
                .expect("已夹紧的 32 字节 X25519 私钥合法");
            let public = private.compute_public_key().expect("X25519 公钥派生有效");
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(public.as_ref());
            Self { bytes }
        }
    }

    impl PublicKey {
        pub fn as_bytes(&self) -> &[u8; 32] {
            &self.bytes
        }

        pub fn to_bytes(&self) -> [u8; 32] {
            self.bytes
        }
    }

    #[inline]
    fn clamp_scalar(bytes: &mut [u8; 32]) {
        bytes[0] &= 248;
        bytes[31] &= 127;
        bytes[31] |= 64;
    }
}

/// WireGuard `Hash(a || b)`（BLAKE2s-256）。
pub(crate) fn blake2s_hash(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Blake2s256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// WireGuard `MAC(key, input)`（16 字节 keyed BLAKE2s-128，RFC 7693）。
pub(crate) fn blake2s_mac(key: &[u8], parts: &[&[u8]]) -> [u8; MAC_LEN] {
    let mut mac = Blake2sMac::<U16>::new_from_slice(key).expect("BLAKE2s MAC key 长度 <= 32");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// WireGuard `HMAC(key, input)`（RFC 2104 HMAC-BLAKE2s-256，块长 64 字节）。
pub(crate) fn hmac_blake2s(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block_key = [0u8; BLOCK];
    if key.len() > BLOCK {
        block_key[..32].copy_from_slice(&blake2s_hash(&[key]));
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner = Blake2s256::new();
    inner.update(ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let result = outer.finalize().into();

    zeroize_bytes(&mut block_key);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    result
}

/// WireGuard `KDF1(key, input)`。
pub(crate) fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let mut t0 = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&t0, &[&[0x01]]);
    zeroize_bytes(&mut t0);
    t1
}

/// WireGuard `KDF2(key, input)`。
pub(crate) fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&t0, &[&[0x01]]);
    let t2 = hmac_blake2s(&t0, &[&t1, &[0x02]]);
    zeroize_bytes(&mut t0);
    (t1, t2)
}

/// WireGuard `KDF3(key, input)`。
pub(crate) fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut t0 = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&t0, &[&[0x01]]);
    let t2 = hmac_blake2s(&t0, &[&t1, &[0x02]]);
    let t3 = hmac_blake2s(&t0, &[&t2, &[0x03]]);
    zeroize_bytes(&mut t0);
    (t1, t2, t3)
}

/// 构造 WireGuard 12 字节 ChaCha20-Poly1305 Nonce：`[0; 4] || counter.to_le_bytes()`。
#[inline]
pub(crate) fn aead_nonce(counter: u64) -> Nonce {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(nonce)
}

/// 构造 aws-lc-rs ChaCha20-Poly1305 密钥。
#[inline]
pub(crate) fn make_aead_key(key: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, key).expect("32 字节 ChaCha20 密钥合法"))
}

/// 一次性握手期 AEAD 加密（写入 `out`，`out.len()` 必须等于 `plaintext.len() + 16`）。
pub(crate) fn aead_seal_into(
    key: &[u8; 32],
    counter: u64,
    plaintext: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<(), WireGuardError> {
    if out.len() != plaintext.len() + AEAD_TAG_LEN {
        return Err(WireGuardError::DestinationBufferTooSmall);
    }
    let cipher = make_aead_key(key);
    let (body, tag_slot) = out.split_at_mut(plaintext.len());
    body.copy_from_slice(plaintext);
    let tag = cipher
        .seal_in_place_separate_tag(aead_nonce(counter), Aad::from(aad), body)
        .map_err(|_| WireGuardError::InvalidAeadTag)?;
    tag_slot.copy_from_slice(tag.as_ref());
    Ok(())
}

/// 一次性握手期 AEAD 解密（写入 `out`，`out.len()` 必须等于 `ciphertext.len() - 16`）。
pub(crate) fn aead_open_into(
    key: &[u8; 32],
    counter: u64,
    ciphertext: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> Result<(), WireGuardError> {
    if ciphertext.len() < AEAD_TAG_LEN || out.len() != ciphertext.len() - AEAD_TAG_LEN {
        return Err(WireGuardError::InvalidAeadTag);
    }
    let cipher = make_aead_key(key);
    let mut buf = ciphertext.to_vec();
    let plain = cipher
        .open_in_place(aead_nonce(counter), Aad::from(aad), &mut buf)
        .map_err(|_| WireGuardError::InvalidAeadTag)?;
    out.copy_from_slice(plain);
    zeroize_bytes(&mut buf);
    Ok(())
}

/// XChaCha20-Poly1305 加密（用于 CookieReply）。
pub(crate) fn xaead_seal(
    key: &[u8; 32],
    nonce: &[u8; XNONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, WireGuardError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| WireGuardError::InvalidAeadTag)
}

/// XChaCha20-Poly1305 解密（用于 CookieReply）。
pub(crate) fn xaead_open(
    key: &[u8; 32],
    nonce: &[u8; XNONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, WireGuardError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| WireGuardError::InvalidAeadTag)
}

/// WireGuard TAI64N 单调时间戳生成器（12 字节大端：8 字节秒 + 4 字节纳秒）。
///
/// 基准偏移 `2^62 + 10`（`0x4000_0000_0000_000a`），与 WireGuard 白皮书规范一致；
/// 若系统时钟回拨，自动在前次值上递增 1ns 保持单调递增，避免合法客户端握手被对端判重放。
pub(crate) struct Tai64nClock {
    last: [u8; TAI64N_LEN],
}

impl Tai64nClock {
    const EPOCH_OFFSET: u64 = 0x4000_0000_0000_000a;

    pub(crate) fn new() -> Self {
        Self {
            last: [0u8; TAI64N_LEN],
        }
    }

    pub(crate) fn now(&mut self) -> [u8; TAI64N_LEN] {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut secs = elapsed.as_secs().wrapping_add(Self::EPOCH_OFFSET);
        let mut nanos = elapsed.subsec_nanos();
        let mut candidate = encode_tai64n(secs, nanos);
        if candidate <= self.last {
            let last_secs = u64::from_be_bytes(self.last[..8].try_into().expect("8 字节"));
            let last_nanos = u32::from_be_bytes(self.last[8..12].try_into().expect("4 字节"));
            if last_nanos == 999_999_999 {
                secs = last_secs.wrapping_add(1);
                nanos = 0;
            } else {
                secs = last_secs;
                nanos = last_nanos + 1;
            }
            candidate = encode_tai64n(secs, nanos);
        }
        self.last = candidate;
        candidate
    }
}

#[inline]
fn encode_tai64n(secs: u64, nanos: u32) -> [u8; TAI64N_LEN] {
    let mut out = [0u8; TAI64N_LEN];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..12].copy_from_slice(&nanos.to_be_bytes());
    out
}
