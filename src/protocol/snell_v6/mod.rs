//! Snell v6 默认记录模式（`default` / shaped）的核心编解码。
//!
//! 本文件按 sing-snell `snellv6` 的公开 wire 行为独立实现，不包含 Go 源码，
//! 也不依赖运行时、配置或既有 Snell v4/v5 模块。后续接入时只需把本文件
//! 声明为 `pub(crate) mod snell_v6;`，再按现有异步记录层包装 `ShapedWriter`
//! 与 `ShapedReader` 即可。
//!
//! 已实现的范围：
//!
//! * [`Profile::new`]：BLAKE2b-256 的 profile secret + SplitMix64 PRF 派生
//!   全部 default-mode 参数（padding、prefix、salt block、mixing、chunk/write
//!   策略）。
//! * [`ShapedWriter`]：首记录 salt block、record prefix、加密头、随机化
//!   padding、padding/payload mixing、nonce 递增、动态 chunk 切分。
//! * [`ShapedReader`]：增量缓冲解码，salt block 还原、prefix/header 校验、
//!   mixing 逆变换、payload 解密、零块（逻辑 EOF）识别。
//!
//! 未实现（保持与上游 `mode.go` 一致的名字，但本文件只提供 default codec）：
//! `unshaped` 与 `unsafe-raw`。它们不是 default 的替代实现，接入时应显式
//! 选择；本模块不会用空 padding 或明文冒充 default。
#![allow(dead_code)]

use std::io;

mod codec;
mod prf;
mod profile;
#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub(crate) use codec::{DecodedRecord, ShapedReader, ShapedWriter, random_salt};
#[allow(unused_imports)]
pub(crate) use profile::Profile;

// ---------------------------------------------------------------------------
// Snell v6 常量（与上游 `snell.go` / `mode.go` 一致）
// ---------------------------------------------------------------------------

/// 记录头版本。
pub(crate) const HEADER_VERSION: u8 = 0x04;
/// 明文头长度：version + 2 个保留字节 + padding 长度 + payload 长度。
pub(crate) const HEADER_PLAIN_LEN: usize = 7;
/// AEAD 认证标签长度。
pub(crate) const TAG_LEN: usize = 16;
/// 加密头长度。
pub(crate) const HEADER_CIPHER_LEN: usize = HEADER_PLAIN_LEN + TAG_LEN;
/// 每个方向首记录前的 salt 长度。
pub(crate) const SALT_LEN: usize = 16;
/// nonce 长度。
pub(crate) const NONCE_LEN: usize = 12;
/// v6 单个记录允许的最大明文 payload。
pub(crate) const MAX_PAYLOAD: usize = 0xffff;

/// v6 记录模式。仅 `Default` 在本文件实现。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// 默认 shaped 模式。
    Default,
    /// 无 padding 的 AEAD 模式（未在本文件实现）。
    Unshaped,
    /// 明文模式（未在本文件实现）。
    UnsafeRaw,
}

impl Mode {
    /// 与上游 `ParseMode` 相同的名字映射；空名字即 default。
    pub(crate) fn parse(name: &str) -> io::Result<Self> {
        match name {
            "" | "default" => Ok(Self::Default),
            "unshaped" => Ok(Self::Unshaped),
            "unsafe-raw" => Ok(Self::UnsafeRaw),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Snell v6 未知记录模式",
            )),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Unshaped => "unshaped",
            Self::UnsafeRaw => "unsafe-raw",
        }
    }

    /// 本文件是否提供该模式的 codec。
    pub(crate) fn is_implemented(self) -> bool {
        matches!(self, Self::Default)
    }
}
