//! WireGuard 隧道状态机（Noise_IKpsk2 + 多代会话槽 + §6 定时器与保活）。

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::crypto::x25519::{PublicKey, StaticSecret};
use super::handshake::Handshake;
use super::rate_limiter::{RateLimiter, verify_mac1};
use super::session::{REJECT_AFTER_TIME, Session};
use super::{
    COOKIE_REPLY_LEN, DATA_HEADER_LEN, DATA_MIN_LEN, HANDSHAKE_INIT_LEN, HANDSHAKE_RESPONSE_LEN,
    HandshakeInit, HandshakeResponse, MSG_COOKIE_REPLY, MSG_DATA, MSG_HANDSHAKE_INIT,
    MSG_HANDSHAKE_RESPONSE, Packet, PacketCookieReply, PacketData, TunnResult, WireGuardError,
};

const N_SESSIONS: usize = 8;
const MAX_PENDING_PACKETS: usize = 16;

/// WireGuard §6 定时器常量。
const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const DEAD_PEER_TIMEOUT: Duration = Duration::from_secs(15);
const SESSION_EXPIRE_TIME: Duration = Duration::from_secs(180 * 3);

/// 单个 WireGuard 对端隧道状态机。
pub struct Tunn {
    handshake: Handshake,
    rate_limiter: Option<Arc<RateLimiter>>,
    sessions: [Option<Session>; N_SESSIONS],
    current: Option<usize>,
    pending_packets: VecDeque<Vec<u8>>,
    persistent_keepalive: Option<Duration>,
    last_handshake_sent: Option<Instant>,
    handshake_started: Option<Instant>,
    last_packet_sent: Option<Instant>,
    last_packet_received: Option<Instant>,
    last_data_received: Option<Instant>,
    need_passive_keepalive: bool,
    rekey_requested: bool,
    time_session_established: Option<Instant>,
    tx_bytes: usize,
    rx_bytes: usize,
}

impl Tunn {
    /// 创建单对端 WireGuard 状态机。
    ///
    /// `index` 作为 24 位 peer 分片左移 8 位写入本地接收索引高 24 位，
    /// 与服务端 `(receiver_index >> 8)` O(1) 槽位路由契约对齐。
    pub fn new(
        static_private: StaticSecret,
        peer_static_public: PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Self {
        let persistent_keepalive = persistent_keepalive
            .filter(|secs| *secs != 0)
            .map(|secs| Duration::from_secs(u64::from(secs)));
        Self {
            handshake: Handshake::new(static_private, peer_static_public, preshared_key, index),
            rate_limiter,
            sessions: std::array::from_fn(|_| None),
            current: None,
            pending_packets: VecDeque::with_capacity(MAX_PENDING_PACKETS),
            persistent_keepalive,
            last_handshake_sent: None,
            handshake_started: None,
            last_packet_sent: None,
            last_packet_received: None,
            last_data_received: None,
            need_passive_keepalive: false,
            rekey_requested: false,
            time_session_established: None,
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }

    /// 返回当前隧道统计：`(距上次握手完成耗时, tx_bytes, rx_bytes, packet_loss, rtt_ms)`。
    pub fn stats(&self) -> (Option<Duration>, usize, usize, f32, Option<u32>) {
        let time_since_handshake = self
            .time_session_established
            .filter(|_| self.has_active_session())
            .map(|t| t.elapsed());
        (
            time_since_handshake,
            self.tx_bytes,
            self.rx_bytes,
            0.0,
            None,
        )
    }

    /// 重置静态私钥与活跃会话密钥，同时保留对端 TAI64N 高水位防止重放旧 `HandshakeInit`。
    pub fn set_static_private(
        &mut self,
        static_private: StaticSecret,
        static_public: PublicKey,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) {
        self.handshake
            .set_static_private(static_private, static_public);
        self.rate_limiter = rate_limiter;
        self.clear_sessions();
    }

    /// 按 WireGuard 报文规范严格解析入站 UDP 载荷（校验类型字节、保留零字节与长度）。
    pub fn parse_incoming_packet(src: &[u8]) -> Result<Packet<'_>, WireGuardError> {
        if src.len() < 4 || src[1..4] != [0, 0, 0] {
            return Err(WireGuardError::InvalidPacket);
        }
        match src[0] {
            MSG_HANDSHAKE_INIT => {
                if src.len() != HANDSHAKE_INIT_LEN {
                    return Err(WireGuardError::InvalidPacket);
                }
                Ok(Packet::HandshakeInit(HandshakeInit {
                    sender_idx: u32::from_le_bytes(src[4..8].try_into().expect("4 字节")),
                    unencrypted_ephemeral: src[8..40].try_into().expect("32 字节"),
                    encrypted_static: src[40..88].try_into().expect("48 字节"),
                    encrypted_timestamp: src[88..116].try_into().expect("28 字节"),
                    mac1: src[116..132].try_into().expect("16 字节"),
                    mac2: src[132..148].try_into().expect("16 字节"),
                }))
            }
            MSG_HANDSHAKE_RESPONSE => {
                if src.len() != HANDSHAKE_RESPONSE_LEN {
                    return Err(WireGuardError::InvalidPacket);
                }
                Ok(Packet::HandshakeResponse(HandshakeResponse {
                    sender_idx: u32::from_le_bytes(src[4..8].try_into().expect("4 字节")),
                    receiver_idx: u32::from_le_bytes(src[8..12].try_into().expect("4 字节")),
                    unencrypted_ephemeral: src[12..44].try_into().expect("32 字节"),
                    encrypted_nothing: src[44..60].try_into().expect("16 字节"),
                    mac1: src[60..76].try_into().expect("16 字节"),
                    mac2: src[76..92].try_into().expect("16 字节"),
                }))
            }
            MSG_COOKIE_REPLY => {
                if src.len() != COOKIE_REPLY_LEN {
                    return Err(WireGuardError::InvalidPacket);
                }
                Ok(Packet::PacketCookieReply(PacketCookieReply {
                    receiver_idx: u32::from_le_bytes(src[4..8].try_into().expect("4 字节")),
                    nonce: src[8..32].try_into().expect("24 字节"),
                    encrypted_cookie: src[32..64].try_into().expect("32 字节"),
                }))
            }
            MSG_DATA => {
                if src.len() < DATA_MIN_LEN {
                    return Err(WireGuardError::InvalidPacket);
                }
                Ok(Packet::PacketData(PacketData {
                    receiver_idx: u32::from_le_bytes(src[4..8].try_into().expect("4 字节")),
                    counter: u64::from_le_bytes(src[8..16].try_into().expect("8 字节")),
                    encrypted_encapsulated_packet: &src[DATA_HEADER_LEN..],
                }))
            }
            _ => Err(WireGuardError::InvalidPacket),
        }
    }

    /// 构造 148 字节 `HandshakeInit`；`force_resend == false` 时受 `REKEY_TIMEOUT`（5s）节流。
    pub fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
    ) -> TunnResult<'a> {
        let now = Instant::now();
        if !force_resend
            && self
                .last_handshake_sent
                .is_some_and(|sent| now.saturating_duration_since(sent) < REKEY_TIMEOUT)
        {
            return TunnResult::Done;
        }

        match self.handshake.format_initiation(dst) {
            Ok(data) => {
                self.last_handshake_sent = Some(now);
                self.handshake_started.get_or_insert(now);
                self.last_packet_sent = Some(now);
                self.rekey_requested = false;
                TunnResult::WriteToNetwork(data)
            }
            Err(error) => TunnResult::Err(error),
        }
    }

    /// 封装明文 IP 报文（或空切片保活包）为 WireGuard `PacketData`；
    /// 若尚无活跃会话则入队等待握手完成并触发 `HandshakeInit`。
    pub fn encapsulate<'a>(&mut self, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        if let Some(slot) = self.current {
            let expired = self.sessions[slot].as_ref().is_none_or(Session::is_expired);
            if expired {
                self.sessions[slot] = None;
                self.current = None;
            }
        }

        if let Some(slot) = self.current
            && let Some(session) = self.sessions[slot].as_mut()
        {
            if session.needs_rekey() {
                self.rekey_requested = true;
            }
            match session.format_packet_data(src, dst) {
                Ok(len) => {
                    self.last_packet_sent = Some(Instant::now());
                    self.need_passive_keepalive = false;
                    self.tx_bytes = self.tx_bytes.saturating_add(len);
                    return TunnResult::WriteToNetwork(&mut dst[..len]);
                }
                Err(WireGuardError::InvalidCounter) => {
                    self.sessions[slot] = None;
                    self.current = None;
                }
                Err(error) => return TunnResult::Err(error),
            }
        }

        if !src.is_empty() && self.pending_packets.len() < MAX_PENDING_PACKETS {
            self.pending_packets.push_back(src.to_vec());
        }
        self.format_handshake_initiation(dst, false)
    }

    /// 解封装入站 WireGuard UDP 报文；传入空切片 `&[]` 用于在握手/收包后排空待发送队列。
    pub fn decapsulate<'a>(
        &mut self,
        src_addr: Option<IpAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if datagram.is_empty() {
            if self.has_active_session()
                && let Some(packet) = self.pending_packets.pop_front()
            {
                return self.encapsulate(&packet, dst);
            }
            return TunnResult::Done;
        }

        let packet = match &self.rate_limiter {
            Some(limiter) => {
                let mut cookie_buf = [0u8; COOKIE_REPLY_LEN];
                match limiter.verify_packet(src_addr, datagram, &mut cookie_buf) {
                    Ok(packet) => packet,
                    Err(TunnResult::WriteToNetwork(reply)) => {
                        if dst.len() < reply.len() {
                            return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
                        }
                        dst[..reply.len()].copy_from_slice(reply);
                        return TunnResult::WriteToNetwork(&mut dst[..reply.len()]);
                    }
                    Err(TunnResult::Err(error)) => return TunnResult::Err(error),
                    Err(_) => return TunnResult::Done,
                }
            }
            None => {
                let packet = match Self::parse_incoming_packet(datagram) {
                    Ok(packet) => packet,
                    Err(error) => return TunnResult::Err(error),
                };
                if let Err(error) = verify_mac1(self.handshake.local_mac1_key(), &packet, datagram)
                {
                    return TunnResult::Err(error);
                }
                packet
            }
        };

        let now = Instant::now();
        match packet {
            Packet::HandshakeInit(init) => match self.handshake.receive_initiation(&init, dst) {
                Ok((response, session)) => {
                    let slot = session_slot(session.receiving_index());
                    if self.current == Some(slot) {
                        self.current = None;
                    }
                    self.sessions[slot] = Some(session);
                    self.last_packet_received = Some(now);
                    self.last_packet_sent = Some(now);
                    TunnResult::WriteToNetwork(response)
                }
                Err(error) => TunnResult::Err(error),
            },
            Packet::HandshakeResponse(resp) => match self.handshake.receive_response(&resp) {
                Ok(session) => {
                    let slot = session_slot(session.receiving_index());
                    self.sessions[slot] = Some(session);
                    self.current = Some(slot);
                    self.handshake_started = None;
                    self.last_handshake_sent = None;
                    self.rekey_requested = false;
                    self.last_packet_received = Some(now);
                    self.time_session_established = Some(now);

                    // 发起方立即发送首条排队业务包或空保活包，促使响应方确认切换至新会话。
                    if let Some(queued) = self.pending_packets.pop_front() {
                        self.encapsulate(&queued, dst)
                    } else {
                        self.encapsulate(&[], dst)
                    }
                }
                Err(error) => TunnResult::Err(error),
            },
            Packet::PacketCookieReply(reply) => match self.handshake.receive_cookie_reply(&reply) {
                Ok(()) => TunnResult::Done,
                Err(error) => TunnResult::Err(error),
            },
            Packet::PacketData(data) => {
                let slot = session_slot(data.receiver_idx);
                let (was_confirmed, plain_len) = {
                    let Some(session) = self.sessions[slot].as_mut() else {
                        return TunnResult::Err(WireGuardError::WrongIndex);
                    };
                    if session.receiving_index() != data.receiver_idx {
                        return TunnResult::Err(WireGuardError::WrongIndex);
                    }
                    let was_confirmed = session.is_confirmed();
                    match session.receive_packet_data(&data, dst) {
                        Ok(plain_len) => (was_confirmed, plain_len),
                        Err(error) => return TunnResult::Err(error),
                    }
                };

                if !was_confirmed {
                    self.current = Some(slot);
                    self.time_session_established = Some(now);
                }
                self.last_packet_received = Some(now);
                self.rx_bytes = self.rx_bytes.saturating_add(plain_len);

                if plain_len == 0 {
                    // 空保活包：若响应方此前有排队包则顺带发出第一条，否则返回 Done。
                    if let Some(queued) = self.pending_packets.pop_front() {
                        return self.encapsulate(&queued, dst);
                    }
                    return TunnResult::Done;
                }

                let version = dst[0] >> 4;
                match version {
                    4 => {
                        if plain_len < 20 {
                            return TunnResult::Err(WireGuardError::InvalidPacket);
                        }
                        let ip_len = u16::from_be_bytes([dst[2], dst[3]]) as usize;
                        if ip_len < 20 || ip_len > plain_len {
                            return TunnResult::Err(WireGuardError::InvalidPacket);
                        }
                        let src_ip = Ipv4Addr::new(dst[12], dst[13], dst[14], dst[15]);
                        self.last_data_received = Some(now);
                        self.need_passive_keepalive = true;
                        TunnResult::WriteToTunnelV4(&mut dst[..ip_len], src_ip)
                    }
                    6 => {
                        if plain_len < 40 {
                            return TunnResult::Err(WireGuardError::InvalidPacket);
                        }
                        let payload_len = u16::from_be_bytes([dst[4], dst[5]]) as usize;
                        let ip_len = 40 + payload_len;
                        if ip_len > plain_len {
                            return TunnResult::Err(WireGuardError::InvalidPacket);
                        }
                        let src_ip = Ipv6Addr::from(
                            <[u8; 16]>::try_from(&dst[8..24]).expect("16 字节 IPv6"),
                        );
                        self.last_data_received = Some(now);
                        self.need_passive_keepalive = true;
                        TunnResult::WriteToTunnelV6(&mut dst[..ip_len], src_ip)
                    }
                    _ => TunnResult::Err(WireGuardError::InvalidPacket),
                }
            }
        }
    }

    /// 推进 WireGuard §6 定时器（握手重试、重协商、死对端检测、被动/持久保活与过期清理）。
    pub fn update_timers<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        let now = Instant::now();

        // 1. 清理超出 REJECT_AFTER_TIME (180s) 的单个会话槽。
        for (slot_idx, slot) in self.sessions.iter_mut().enumerate() {
            if slot.as_ref().is_some_and(Session::is_expired) {
                *slot = None;
                if self.current == Some(slot_idx) {
                    self.current = None;
                }
            }
        }

        // 2. 握手尝试超时（90s）：放弃当前在途握手与排队报文，向上游上报过期。
        if self
            .handshake_started
            .is_some_and(|started| now.saturating_duration_since(started) >= REKEY_ATTEMPT_TIME)
        {
            self.handshake_started = None;
            self.last_handshake_sent = None;
            self.pending_packets.clear();
            return TunnResult::Err(WireGuardError::ConnectionExpired);
        }

        // 3. 长时无新会话建立（3 * REJECT_AFTER_TIME = 540s）：彻底清除全部会话密钥。
        if self.time_session_established.is_some_and(|established| {
            now.saturating_duration_since(established) >= SESSION_EXPIRE_TIME
        }) {
            self.clear_sessions();
            return TunnResult::Err(WireGuardError::ConnectionExpired);
        }

        // 4. 在途握手超过 REKEY_TIMEOUT (5s) 未收到响应：发起重试。
        if self.handshake_started.is_some()
            && self
                .last_handshake_sent
                .is_none_or(|sent| now.saturating_duration_since(sent) >= REKEY_TIMEOUT)
        {
            return self.format_handshake_initiation(dst, false);
        }

        // 5. 活跃会话到达 REKEY_AFTER_TIME / REKEY_AFTER_MESSAGES 或已标记重协商：发起新握手。
        if let Some(slot) = self.current
            && self.sessions[slot]
                .as_ref()
                .is_some_and(Session::needs_rekey)
        {
            self.rekey_requested = true;
        }
        if self.rekey_requested {
            return self.format_handshake_initiation(dst, false);
        }

        // 6. 死对端检测（§6.3）：已发包超过 15s 未收到任何认证回包则尝试重连。
        if self.has_active_session()
            && let (Some(sent), Some(received)) = (self.last_packet_sent, self.last_packet_received)
            && sent > received
            && now.saturating_duration_since(sent) >= DEAD_PEER_TIMEOUT
        {
            return self.format_handshake_initiation(dst, false);
        }

        // 7. 被动保活（§6.5）：收到数据 10s 内无任何下行出包则发送空保活确认。
        if self.has_active_session()
            && self.need_passive_keepalive
            && let Some(data_rx) = self.last_data_received
            && now.saturating_duration_since(data_rx) >= KEEPALIVE_TIMEOUT
            && self.last_packet_sent.is_none_or(|sent| sent < data_rx)
        {
            self.need_passive_keepalive = false;
            return self.encapsulate(&[], dst);
        }

        // 8. 持久保活（PersistentKeepalive）。
        if let Some(interval) = self.persistent_keepalive
            && self
                .last_packet_sent
                .is_none_or(|sent| now.saturating_duration_since(sent) >= interval)
        {
            if self.has_active_session() {
                return self.encapsulate(&[], dst);
            }
            return self.format_handshake_initiation(dst, false);
        }

        let _ = REJECT_AFTER_TIME;
        TunnResult::Done
    }

    fn has_active_session(&self) -> bool {
        self.current
            .and_then(|slot| self.sessions[slot].as_ref())
            .is_some_and(|session| !session.is_expired())
    }

    fn clear_sessions(&mut self) {
        for slot in &mut self.sessions {
            *slot = None;
        }
        self.current = None;
        self.pending_packets.clear();
        self.handshake_started = None;
        self.last_handshake_sent = None;
        self.last_packet_sent = None;
        self.last_packet_received = None;
        self.last_data_received = None;
        self.need_passive_keepalive = false;
        self.rekey_requested = false;
        self.time_session_established = None;
    }
}

#[inline]
fn session_slot(index: u32) -> usize {
    (index as usize) & (N_SESSIONS - 1)
}
