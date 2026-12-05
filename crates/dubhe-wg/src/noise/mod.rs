//! 自研 WireGuard 协议核心（Noise_IKpsk2 + RFC 6479 + CookieReply + §6 定时器）。
//!
//! 完全复用 workspace 已有密码原语（`aws-lc-rs`、`blake2`、`chacha20poly1305`、`subtle`），
//! 不引入 `boringtun`、`ring` 或 `curve25519-dalek`。

mod crypto;
pub mod handshake;
pub mod rate_limiter;
mod replay;
mod session;
mod tunn;

#[cfg(test)]
mod tests;

use std::net::{Ipv4Addr, Ipv6Addr};

pub use crypto::x25519;
pub use handshake::{HalfHandshake, parse_handshake_anon};
pub use rate_limiter::RateLimiter;
pub use tunn::Tunn;

pub(crate) const MSG_HANDSHAKE_INIT: u8 = 1;
pub(crate) const MSG_HANDSHAKE_RESPONSE: u8 = 2;
pub(crate) const MSG_COOKIE_REPLY: u8 = 3;
pub(crate) const MSG_DATA: u8 = 4;

pub(crate) const HANDSHAKE_INIT_LEN: usize = 148;
pub(crate) const HANDSHAKE_RESPONSE_LEN: usize = 92;
pub(crate) const COOKIE_REPLY_LEN: usize = 64;
pub(crate) const DATA_HEADER_LEN: usize = 16;
pub(crate) const DATA_MIN_LEN: usize = 32;

pub(crate) const LABEL_MAC1: &[u8; 8] = b"mac1----";
pub(crate) const LABEL_COOKIE: &[u8; 8] = b"cookie--";

/// WireGuard 报文视图（零拷贝借用入站 UDP 缓冲区）。
#[derive(Debug)]
pub enum Packet<'a> {
    HandshakeInit(HandshakeInit<'a>),
    HandshakeResponse(HandshakeResponse<'a>),
    PacketCookieReply(PacketCookieReply<'a>),
    PacketData(PacketData<'a>),
}

#[derive(Debug)]
pub struct HandshakeInit<'a> {
    pub sender_idx: u32,
    pub unencrypted_ephemeral: &'a [u8; 32],
    pub encrypted_static: &'a [u8; 48],
    pub encrypted_timestamp: &'a [u8; 28],
    pub mac1: &'a [u8; 16],
    pub mac2: &'a [u8; 16],
}

#[derive(Debug)]
pub struct HandshakeResponse<'a> {
    pub sender_idx: u32,
    pub receiver_idx: u32,
    pub unencrypted_ephemeral: &'a [u8; 32],
    pub encrypted_nothing: &'a [u8; 16],
    pub mac1: &'a [u8; 16],
    pub mac2: &'a [u8; 16],
}

#[derive(Debug)]
pub struct PacketCookieReply<'a> {
    pub receiver_idx: u32,
    pub nonce: &'a [u8; 24],
    pub encrypted_cookie: &'a [u8; 32],
}

#[derive(Debug)]
pub struct PacketData<'a> {
    pub receiver_idx: u32,
    pub counter: u64,
    pub encrypted_encapsulated_packet: &'a [u8],
}

/// WireGuard 状态机单步输出结果。
#[derive(Debug)]
pub enum TunnResult<'a> {
    Done,
    Err(WireGuardError),
    WriteToNetwork(&'a mut [u8]),
    WriteToTunnelV4(&'a mut [u8], Ipv4Addr),
    WriteToTunnelV6(&'a mut [u8], Ipv6Addr),
}

/// WireGuard 协议层错误类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireGuardError {
    DestinationBufferTooSmall,
    InvalidPacket,
    InvalidMac,
    InvalidKey,
    InvalidAeadTag,
    InvalidCounter,
    InvalidTai64nTimestamp,
    WrongKey,
    WrongIndex,
    UnexpectedPacket,
    ConnectionExpired,
}

impl std::fmt::Display for WireGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::DestinationBufferTooSmall => "目标缓冲区不足",
            Self::InvalidPacket => "无效 WireGuard 报文",
            Self::InvalidMac => "WireGuard MAC 校验失败",
            Self::InvalidKey => "无效 X25519 密钥或低阶公钥",
            Self::InvalidAeadTag => "WireGuard AEAD 认证失败",
            Self::InvalidCounter => "WireGuard 数据报文计数器越界或重放",
            Self::InvalidTai64nTimestamp => "WireGuard TAI64N 时间戳重放或倒退",
            Self::WrongKey => "WireGuard 对端静态公钥不匹配",
            Self::WrongIndex => "WireGuard 会话接收索引不匹配",
            Self::UnexpectedPacket => "当前状态下非预期 WireGuard 报文",
            Self::ConnectionExpired => "WireGuard 握手或会话已过期",
        })
    }
}

impl std::error::Error for WireGuardError {}
