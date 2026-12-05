//! WireGuard 传输会话：ChaCha20-Poly1305 AEAD 封包/解包 + RFC 6479 抗重放窗口。

use std::time::{Duration, Instant};

use aws_lc_rs::aead::{Aad, LessSafeKey};

use super::crypto::{AEAD_TAG_LEN, aead_nonce, make_aead_key, zeroize_bytes};
use super::replay::{REJECT_AFTER_MESSAGES, REKEY_AFTER_MESSAGES, ReplayWindow};
use super::{DATA_HEADER_LEN, MSG_DATA, PacketData, WireGuardError};

/// WireGuard `REKEY_AFTER_TIME = 120s`。
pub(crate) const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
/// WireGuard `REJECT_AFTER_TIME = 180s`。
pub(crate) const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);

pub(crate) struct Session {
    receiving_index: u32,
    sending_index: u32,
    sending_key: LessSafeKey,
    receiving_key: LessSafeKey,
    sending_counter: u64,
    replay: ReplayWindow,
    created_at: Instant,
    is_initiator: bool,
    confirmed: bool,
}

impl Session {
    pub(crate) fn new(
        receiving_index: u32,
        sending_index: u32,
        sending_key: &[u8; 32],
        receiving_key: &[u8; 32],
        is_initiator: bool,
    ) -> Self {
        Self {
            receiving_index,
            sending_index,
            sending_key: make_aead_key(sending_key),
            receiving_key: make_aead_key(receiving_key),
            sending_counter: 0,
            replay: ReplayWindow::new(),
            created_at: Instant::now(),
            is_initiator,
            confirmed: is_initiator,
        }
    }

    pub(crate) fn receiving_index(&self) -> u32 {
        self.receiving_index
    }

    pub(crate) fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    pub(crate) fn is_expired(&self) -> bool {
        self.created_at.elapsed() >= REJECT_AFTER_TIME
    }

    pub(crate) fn needs_rekey(&self) -> bool {
        self.is_initiator
            && (self.sending_counter >= REKEY_AFTER_MESSAGES
                || self.created_at.elapsed() >= REKEY_AFTER_TIME)
    }

    /// 按 WireGuard §5.4.6 填充（16 字节对齐，空包为 0 字节保活）并加密写入 `dst`，返回密文总字节数。
    pub(crate) fn format_packet_data(
        &mut self,
        plaintext: &[u8],
        dst: &mut [u8],
    ) -> Result<usize, WireGuardError> {
        if self.sending_counter >= REJECT_AFTER_MESSAGES || self.is_expired() {
            return Err(WireGuardError::InvalidCounter);
        }

        let padded_len = if plaintext.is_empty() {
            0
        } else {
            plaintext
                .len()
                .checked_add(15)
                .ok_or(WireGuardError::DestinationBufferTooSmall)?
                & !15
        };
        let total_len = DATA_HEADER_LEN
            .checked_add(padded_len)
            .and_then(|v| v.checked_add(AEAD_TAG_LEN))
            .ok_or(WireGuardError::DestinationBufferTooSmall)?;
        if dst.len() < total_len {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        let counter = self.sending_counter;
        dst[0] = MSG_DATA;
        dst[1..4].fill(0);
        dst[4..8].copy_from_slice(&self.sending_index.to_le_bytes());
        dst[8..16].copy_from_slice(&counter.to_le_bytes());

        let body_end = DATA_HEADER_LEN + padded_len;
        dst[DATA_HEADER_LEN..DATA_HEADER_LEN + plaintext.len()].copy_from_slice(plaintext);
        dst[DATA_HEADER_LEN + plaintext.len()..body_end].fill(0);

        let tag = self
            .sending_key
            .seal_in_place_separate_tag(
                aead_nonce(counter),
                Aad::empty(),
                &mut dst[DATA_HEADER_LEN..body_end],
            )
            .map_err(|_| WireGuardError::InvalidAeadTag)?;
        dst[body_end..total_len].copy_from_slice(tag.as_ref());
        self.sending_counter += 1;

        Ok(total_len)
    }

    /// 校验会话有效期与 RFC 6479 窗口后解密 `PacketData`，解密成功才推进窗口并确认会话，
    /// 返回写入 `dst` 前缀的明文字节数（含末尾 WireGuard 零填充）。
    pub(crate) fn receive_packet_data(
        &mut self,
        packet: &PacketData<'_>,
        dst: &mut [u8],
    ) -> Result<usize, WireGuardError> {
        if self.is_expired() {
            return Err(WireGuardError::ConnectionExpired);
        }
        if !self.replay.check(packet.counter) {
            return Err(WireGuardError::InvalidCounter);
        }

        let ct = packet.encrypted_encapsulated_packet;
        if ct.len() < AEAD_TAG_LEN {
            return Err(WireGuardError::InvalidPacket);
        }
        let plain_len = ct.len() - AEAD_TAG_LEN;
        if dst.len() < plain_len {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        if dst.len() >= ct.len() {
            // 热路径零堆分配：直接在调用方 scratch 缓冲原地解密。
            dst[..ct.len()].copy_from_slice(ct);
            self.receiving_key
                .open_in_place(
                    aead_nonce(packet.counter),
                    Aad::empty(),
                    &mut dst[..ct.len()],
                )
                .map_err(|_| WireGuardError::InvalidAeadTag)?;
        } else {
            // 兼容调用方按纯明文长度分配紧凑 dst 的边界场景。
            let mut tmp = ct.to_vec();
            let plain = self
                .receiving_key
                .open_in_place(aead_nonce(packet.counter), Aad::empty(), &mut tmp)
                .map_err(|_| WireGuardError::InvalidAeadTag)?;
            dst[..plain_len].copy_from_slice(plain);
            zeroize_bytes(&mut tmp);
        }

        self.replay.mark(packet.counter);
        self.confirmed = true;
        Ok(plain_len)
    }
}
