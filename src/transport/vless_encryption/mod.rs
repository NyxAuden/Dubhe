//! VLESS Encryption（Xray `mlkem768x25519plus`）服务端记录层。
//!
//! 线格式与 Xray-core v26.10.31 `proxy/vless/encryption` 对齐：
//!
//! 1. 客户端发送 `iv(16) || relays`，其中每个认证密钥贡献 32（X25519）或 1088（ML-KEM-768）
//!    字节，非最后一个密钥后还跟随 32 字节的下一公钥 BLAKE3 摘要。
//! 2. `nfsAEAD = AEAD(ctx = iv, key = 认证密钥协商结果)`，nonce 从 1 起逐条递增；
//!    首条是 18 字节长度块，值为 32 时进入 0-RTT，否则是 PFS 公钥交换块长度。
//! 3. 服务端回 `PFS 公钥密文 || 票据密文 || padding`，其后双方使用 `unitedKey`
//!    派生的记录层 AEAD；`random` 模式额外用 AES-256-CTR 只混淆 5 字节记录头。
//!
//! 与上游一致：PFS 交换块长度允许大于 1232（未来版本可能扩展），多余的字节忽略。
//! 本模块只处理记录层，VLESS 协议解析由 `crate::protocol::vless` 完成。

mod client;
mod crypto;
mod record;
mod server;
#[cfg(test)]
mod tests;
mod xor;

pub(crate) use client::ClientPrepared;
pub(crate) use record::Encrypted;
pub(crate) use server::Prepared;

// 供同目录 `client` / `tests` 通过 `use super::*;` 访问内部类型与原语。
use crypto::{
    Aead, Cipher, Ctr, counter_nonce, decode_length, derive_aead, encode_length, invalid,
    open_message, random_fill, seal_message,
};
use ml_kem::kem::KeyExport;
use server::Padding;
use xor::{Inner, XorStream};

#[cfg(test)]
use crate::config::vless_encryption::{AuthenticationKey, Decryption, XorMode};
#[cfg(test)]
use crypto::{decode_header, derive_key, increment_nonce, record_header, skip_header_len};
#[cfg(test)]
use ml_kem::{Seed, kem::Decapsulate};

/// 伪装成 TLS 1.3 应用数据的记录头长度。
const RECORD_HEADER: usize = 5;
/// AEAD 认证标签长度。
const TAG_LEN: usize = 16;
/// 记录长度下限（与上游一致）。
const MIN_RECORD: usize = 17;
/// 记录长度上限：TLS 1.3 的 16384 + 256。
const MAX_RECORD: usize = 16640;
/// 单条记录承载的明文上限，与上游 8192 分片一致。
const MAX_PLAINTEXT: usize = 8192;
/// 初始 IV 长度。
const IV_LEN: usize = 16;
/// X25519 公钥/私钥长度。
const X25519_LEN: usize = 32;
/// ML-KEM-768 密文长度。
const MLKEM_CIPHERTEXT_LEN: usize = 1088;
/// ML-KEM-768 封装公钥长度。
const MLKEM_PUBLIC_LEN: usize = 1184;
/// PFS 公钥（ML-KEM 公钥 + X25519 公钥）。
const PFS_PUBLIC_LEN: usize = MLKEM_PUBLIC_LEN + X25519_LEN;
/// PFS 交换块密文长度（含标签）。
const PFS_BLOCK_LEN: usize = PFS_PUBLIC_LEN + TAG_LEN;
/// 服务端 PFS 密文长度（含标签）。
const SERVER_PFS_LEN: usize = MLKEM_CIPHERTEXT_LEN + X25519_LEN + TAG_LEN;
/// 票据明文长度。
const TICKET_LEN: usize = 16;
/// 票据密文长度（含标签）。
const ENCRYPTED_TICKET_LEN: usize = TICKET_LEN + TAG_LEN;
/// 长度块明文长度。
const LENGTH_LEN: usize = 2;
/// 长度块密文长度（含标签）。
const ENCRYPTED_LENGTH_LEN: usize = LENGTH_LEN + TAG_LEN;
/// 服务端首个密文段之前的明文头部长度：PFS 密文 + 票据密文。
const SERVER_HELLO_PREFIX: usize = SERVER_PFS_LEN + ENCRYPTED_TICKET_LEN;
/// padding 长度字段之外的最小 padding 总量（长度块 + 标签 + 至少 1 字节实体）。
const MIN_PADDING: usize = ENCRYPTED_LENGTH_LEN + TAG_LEN + 1;
/// 显式使用全 0xFF nonce 一次后即重密钥。
const MAX_NONCE: [u8; 12] = [0xff; 12];
/// 单条连接允许的 AEAD 次数上限；远低于 96 位 nonce 空间，超限即失败关闭。
const MAX_AEAD_OPS: u64 = 1 << 63;
/// 记录层 CTR 的派生上下文（与上游 `NewCTR` 的字面量一致）。
const CTR_CONTEXT: &str = "VLESS";
/// 票据会话数量上限，避免无认证流量导致内存膨胀（只有成功握手才会写入）。
const MAX_SESSIONS: usize = 65536;
