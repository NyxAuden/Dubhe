//! WireGuard Noise_IKpsk2 握手状态机（白皮书 §5.4）。

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::crypto::{
    MAC_LEN, TAI64N_LEN, Tai64nClock, aead_open_into, aead_seal_into, blake2s_hash, blake2s_mac,
    ct_eq_32, kdf1, kdf2, kdf3,
    x25519::{PublicKey, StaticSecret},
    xaead_open, zeroize_bytes,
};
use super::session::Session;
use super::{
    HANDSHAKE_INIT_LEN, HANDSHAKE_RESPONSE_LEN, HandshakeInit, HandshakeResponse, LABEL_COOKIE,
    LABEL_MAC1, MSG_HANDSHAKE_INIT, MSG_HANDSHAKE_RESPONSE, PacketCookieReply, WireGuardError,
};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const COOKIE_TTL: Duration = Duration::from_secs(120);

pub(crate) fn initial_chain_key() -> &'static [u8; 32] {
    static CHAIN: OnceLock<[u8; 32]> = OnceLock::new();
    CHAIN.get_or_init(|| blake2s_hash(&[CONSTRUCTION]))
}

pub(crate) fn initial_hash() -> &'static [u8; 32] {
    static HASH: OnceLock<[u8; 32]> = OnceLock::new();
    HASH.get_or_init(|| blake2s_hash(&[initial_chain_key(), IDENTIFIER]))
}

/// 匿名解析 `HandshakeInit` 后得到的对端静态公钥（供服务端 O(1) 路由至对应 peer 槽）。
pub struct HalfHandshake {
    pub peer_static_public: [u8; 32],
}

/// 在不提前知晓 peer 身份的前提下，仅用本机静态私钥解出 `HandshakeInit` 里的发起方静态公钥。
pub fn parse_handshake_anon(
    static_private: &StaticSecret,
    static_public: &PublicKey,
    packet: &HandshakeInit<'_>,
) -> Result<HalfHandshake, WireGuardError> {
    let mut c = *initial_chain_key();
    let mut h = blake2s_hash(&[initial_hash(), static_public.as_bytes()]);

    c = kdf1(&c, packet.unencrypted_ephemeral);
    h = blake2s_hash(&[&h, packet.unencrypted_ephemeral]);

    let peer_ephemeral = PublicKey::from(*packet.unencrypted_ephemeral);
    let mut dh_es = static_private.diffie_hellman(&peer_ephemeral)?;
    let (next_c, mut key) = kdf2(&c, &dh_es);
    zeroize_bytes(&mut dh_es);
    c = next_c;

    let mut peer_static_public = [0u8; 32];
    let res = aead_open_into(
        &key,
        0,
        packet.encrypted_static,
        &h,
        &mut peer_static_public,
    );
    zeroize_bytes(&mut key);
    zeroize_bytes(&mut c);
    zeroize_bytes(&mut h);
    res?;

    Ok(HalfHandshake { peer_static_public })
}

struct InitiatorState {
    local_index: u32,
    ephemeral_private: StaticSecret,
    chaining_key: [u8; 32],
    hash: [u8; 32],
}

impl Drop for InitiatorState {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.chaining_key);
        zeroize_bytes(&mut self.hash);
    }
}

pub(crate) struct Handshake {
    static_private: StaticSecret,
    static_public: PublicKey,
    peer_static_public: PublicKey,
    preshared_key: [u8; 32],
    /// 预计算的 `DH(S_local, S_peer)`；静态私钥变更时同步刷新。
    precomputed_ss: Result<[u8; 32], WireGuardError>,
    /// 本机作为接收方验证 MAC1 的密钥：`Hash(LABEL_MAC1 || S_local_pub)`。
    local_mac1_key: [u8; 32],
    /// 发送给对端时计算 MAC1 的密钥：`Hash(LABEL_MAC1 || S_peer_pub)`。
    peer_mac1_key: [u8; 32],
    /// 解密对端发来 `CookieReply` 的密钥：`Hash(LABEL_COOKIE || S_peer_pub)`。
    peer_cookie_key: [u8; 32],
    /// 进行中的发起方握手状态（仅在收到合法响应并解密成功后才清除）。
    initiator: Option<InitiatorState>,
    /// 最近一次对外发送的握手消息的 `(sender_index, mac1)`，供验证后续 `CookieReply`。
    last_sent_mac1: Option<(u32, [u8; MAC_LEN])>,
    /// 最近一次收到的有效对端 Cookie（120s TTL）。
    cookie: Option<([u8; MAC_LEN], Instant)>,
    /// 本机作为发起方发出的单调 TAI64N 时钟。
    clock: Tai64nClock,
    /// 本机作为响应方接受过的最大对端 TAI64N 时间戳（跨 `reset_static_private` 持久保留防重放）。
    last_peer_timestamp: [u8; TAI64N_LEN],
    /// 24 位外部 peer 槽位，左移 8 位后与递增 8 位会话号合成 32 位 `local_index`。
    peer_slot: u32,
    next_session_seq: u8,
}

impl Drop for Handshake {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.preshared_key);
        if let Ok(ref mut ss) = self.precomputed_ss {
            zeroize_bytes(ss);
        }
        if let Some((ref mut cookie, _)) = self.cookie {
            zeroize_bytes(cookie);
        }
    }
}

impl Handshake {
    pub(crate) fn new(
        static_private: StaticSecret,
        peer_static_public: PublicKey,
        preshared_key: Option<[u8; 32]>,
        peer_slot: u32,
    ) -> Self {
        let static_public = PublicKey::from(&static_private);
        let precomputed_ss = static_private.diffie_hellman(&peer_static_public);
        let local_mac1_key = blake2s_hash(&[LABEL_MAC1, static_public.as_bytes()]);
        let peer_mac1_key = blake2s_hash(&[LABEL_MAC1, peer_static_public.as_bytes()]);
        let peer_cookie_key = blake2s_hash(&[LABEL_COOKIE, peer_static_public.as_bytes()]);
        Self {
            static_private,
            static_public,
            peer_static_public,
            preshared_key: preshared_key.unwrap_or([0u8; 32]),
            precomputed_ss,
            local_mac1_key,
            peer_mac1_key,
            peer_cookie_key,
            initiator: None,
            last_sent_mac1: None,
            cookie: None,
            clock: Tai64nClock::new(),
            last_peer_timestamp: [0u8; TAI64N_LEN],
            peer_slot,
            next_session_seq: 0,
        }
    }

    /// 更新静态私钥并重置在途握手，但**严格保留** `last_peer_timestamp` 高水位与会话号序列。
    pub(crate) fn set_static_private(
        &mut self,
        static_private: StaticSecret,
        static_public: PublicKey,
    ) {
        self.precomputed_ss = static_private.diffie_hellman(&self.peer_static_public);
        self.local_mac1_key = blake2s_hash(&[LABEL_MAC1, static_public.as_bytes()]);
        self.static_private = static_private;
        self.static_public = static_public;
        self.initiator = None;
        self.last_sent_mac1 = None;
        self.cookie = None;
    }

    pub(crate) fn local_mac1_key(&self) -> &[u8; 32] {
        &self.local_mac1_key
    }

    fn alloc_local_index(&mut self) -> u32 {
        let seq = self.next_session_seq;
        self.next_session_seq = self.next_session_seq.wrapping_add(1);
        (self.peer_slot << 8) | u32::from(seq)
    }

    fn active_cookie(&mut self) -> Option<[u8; MAC_LEN]> {
        let (cookie, received_at) = self.cookie?;
        if received_at.elapsed() >= COOKIE_TTL {
            self.cookie = None;
            return None;
        }
        Some(cookie)
    }

    /// 构造 148 字节 `HandshakeInit` 并保存发起方状态。
    pub(crate) fn format_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        if dst.len() < HANDSHAKE_INIT_LEN {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        let ss = self.precomputed_ss?;

        let mut c = *initial_chain_key();
        let mut h = blake2s_hash(&[initial_hash(), self.peer_static_public.as_bytes()]);

        let ephemeral_private = StaticSecret::random();
        let ephemeral_public = PublicKey::from(&ephemeral_private);
        let local_index = self.alloc_local_index();

        c = kdf1(&c, ephemeral_public.as_bytes());
        h = blake2s_hash(&[&h, ephemeral_public.as_bytes()]);

        let mut dh_es = ephemeral_private.diffie_hellman(&self.peer_static_public)?;
        let (next_c, mut k1) = kdf2(&c, &dh_es);
        zeroize_bytes(&mut dh_es);
        c = next_c;

        dst[0] = MSG_HANDSHAKE_INIT;
        dst[1..4].fill(0);
        dst[4..8].copy_from_slice(&local_index.to_le_bytes());
        dst[8..40].copy_from_slice(ephemeral_public.as_bytes());
        let seal_static =
            aead_seal_into(&k1, 0, self.static_public.as_bytes(), &h, &mut dst[40..88]);
        zeroize_bytes(&mut k1);
        seal_static?;
        h = blake2s_hash(&[&h, &dst[40..88]]);

        let (next_c, mut k2) = kdf2(&c, &ss);
        c = next_c;
        let timestamp = self.clock.now();
        let seal_ts = aead_seal_into(&k2, 0, &timestamp, &h, &mut dst[88..116]);
        zeroize_bytes(&mut k2);
        seal_ts?;
        h = blake2s_hash(&[&h, &dst[88..116]]);

        let mac1 = blake2s_mac(&self.peer_mac1_key, &[&dst[..116]]);
        dst[116..132].copy_from_slice(&mac1);
        if let Some(cookie) = self.active_cookie() {
            let mac2 = blake2s_mac(&cookie, &[&dst[..132]]);
            dst[132..148].copy_from_slice(&mac2);
        } else {
            dst[132..148].fill(0);
        }

        self.last_sent_mac1 = Some((local_index, mac1));
        self.initiator = Some(InitiatorState {
            local_index,
            ephemeral_private,
            chaining_key: c,
            hash: h,
        });

        Ok(&mut dst[..HANDSHAKE_INIT_LEN])
    }

    /// 响应方接收 `HandshakeInit`，验证静态身份与 TAI64N 严格递增后，生成 92 字节
    /// `HandshakeResponse` 并派生新会话。
    pub(crate) fn receive_initiation<'a>(
        &mut self,
        init: &HandshakeInit<'_>,
        dst: &'a mut [u8],
    ) -> Result<(&'a mut [u8], Session), WireGuardError> {
        if dst.len() < HANDSHAKE_RESPONSE_LEN {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        let ss = self.precomputed_ss?;

        let mut c = *initial_chain_key();
        let mut h = blake2s_hash(&[initial_hash(), self.static_public.as_bytes()]);

        c = kdf1(&c, init.unencrypted_ephemeral);
        h = blake2s_hash(&[&h, init.unencrypted_ephemeral]);

        let peer_ephemeral = PublicKey::from(*init.unencrypted_ephemeral);
        let mut dh_es = self.static_private.diffie_hellman(&peer_ephemeral)?;
        let (next_c, mut k1) = kdf2(&c, &dh_es);
        zeroize_bytes(&mut dh_es);
        c = next_c;

        let mut peer_static = [0u8; 32];
        let open_static = aead_open_into(&k1, 0, init.encrypted_static, &h, &mut peer_static);
        zeroize_bytes(&mut k1);
        open_static?;
        if !ct_eq_32(&peer_static, self.peer_static_public.as_bytes()) {
            return Err(WireGuardError::WrongKey);
        }
        h = blake2s_hash(&[&h, init.encrypted_static]);

        let (next_c, mut k2) = kdf2(&c, &ss);
        c = next_c;

        let mut timestamp = [0u8; TAI64N_LEN];
        let open_ts = aead_open_into(&k2, 0, init.encrypted_timestamp, &h, &mut timestamp);
        zeroize_bytes(&mut k2);
        open_ts?;
        if timestamp <= self.last_peer_timestamp {
            return Err(WireGuardError::InvalidTai64nTimestamp);
        }
        h = blake2s_hash(&[&h, init.encrypted_timestamp]);

        // 通过全部密码与重放校验后才推进高水位与构造响应。
        self.last_peer_timestamp = timestamp;

        let ephemeral_private = StaticSecret::random();
        let ephemeral_public = PublicKey::from(&ephemeral_private);
        let local_index = self.alloc_local_index();

        c = kdf1(&c, ephemeral_public.as_bytes());
        h = blake2s_hash(&[&h, ephemeral_public.as_bytes()]);

        let mut dh_ee = ephemeral_private.diffie_hellman(&peer_ephemeral)?;
        c = kdf1(&c, &dh_ee);
        zeroize_bytes(&mut dh_ee);

        let mut dh_se = ephemeral_private.diffie_hellman(&self.peer_static_public)?;
        c = kdf1(&c, &dh_se);
        zeroize_bytes(&mut dh_se);

        let (next_c, mut tau, mut k3) = kdf3(&c, &self.preshared_key);
        c = next_c;
        h = blake2s_hash(&[&h, &tau]);
        zeroize_bytes(&mut tau);

        dst[0] = MSG_HANDSHAKE_RESPONSE;
        dst[1..4].fill(0);
        dst[4..8].copy_from_slice(&local_index.to_le_bytes());
        dst[8..12].copy_from_slice(&init.sender_idx.to_le_bytes());
        dst[12..44].copy_from_slice(ephemeral_public.as_bytes());
        let seal_empty = aead_seal_into(&k3, 0, &[], &h, &mut dst[44..60]);
        zeroize_bytes(&mut k3);
        seal_empty?;
        h = blake2s_hash(&[&h, &dst[44..60]]);

        let mac1 = blake2s_mac(&self.peer_mac1_key, &[&dst[..60]]);
        dst[60..76].copy_from_slice(&mac1);
        if let Some(cookie) = self.active_cookie() {
            let mac2 = blake2s_mac(&cookie, &[&dst[..76]]);
            dst[76..92].copy_from_slice(&mac2);
        } else {
            dst[76..92].fill(0);
        }
        self.last_sent_mac1 = Some((local_index, mac1));

        // §5.4.5: `(T_i^send = T_r^recv, T_i^recv = T_r^send) = KDF2(c, "")`
        let (mut recv_key, mut send_key) = kdf2(&c, &[]);
        zeroize_bytes(&mut c);
        zeroize_bytes(&mut h);
        let session = Session::new(local_index, init.sender_idx, &send_key, &recv_key, false);
        zeroize_bytes(&mut recv_key);
        zeroize_bytes(&mut send_key);

        Ok((&mut dst[..HANDSHAKE_RESPONSE_LEN], session))
    }

    /// 发起方接收 `HandshakeResponse` 并派生新会话。
    /// 认证失败时不清除在途 `initiator` 状态，防止伪造响应中断合法握手。
    pub(crate) fn receive_response(
        &mut self,
        resp: &HandshakeResponse<'_>,
    ) -> Result<Session, WireGuardError> {
        let Some(state) = &self.initiator else {
            return Err(WireGuardError::UnexpectedPacket);
        };
        if resp.receiver_idx != state.local_index {
            return Err(WireGuardError::WrongIndex);
        }

        let mut c = state.chaining_key;
        let mut h = state.hash;
        let peer_ephemeral = PublicKey::from(*resp.unencrypted_ephemeral);

        c = kdf1(&c, resp.unencrypted_ephemeral);
        h = blake2s_hash(&[&h, resp.unencrypted_ephemeral]);

        let mut dh_ee = state.ephemeral_private.diffie_hellman(&peer_ephemeral)?;
        c = kdf1(&c, &dh_ee);
        zeroize_bytes(&mut dh_ee);

        let mut dh_se = self.static_private.diffie_hellman(&peer_ephemeral)?;
        c = kdf1(&c, &dh_se);
        zeroize_bytes(&mut dh_se);

        let (next_c, mut tau, mut k) = kdf3(&c, &self.preshared_key);
        c = next_c;
        h = blake2s_hash(&[&h, &tau]);
        zeroize_bytes(&mut tau);

        let mut empty = [];
        let open_empty = aead_open_into(&k, 0, resp.encrypted_nothing, &h, &mut empty);
        zeroize_bytes(&mut k);
        open_empty?;

        let local_index = state.local_index;
        self.initiator = None;

        // §5.4.5: Initiator sending = 1st output, receiving = 2nd output
        let (mut send_key, mut recv_key) = kdf2(&c, &[]);
        zeroize_bytes(&mut c);
        zeroize_bytes(&mut h);
        let session = Session::new(local_index, resp.sender_idx, &send_key, &recv_key, true);
        zeroize_bytes(&mut send_key);
        zeroize_bytes(&mut recv_key);

        Ok(session)
    }

    /// 解密并缓存对端发来的 `CookieReply`（用于后续握手携带 MAC2）。
    pub(crate) fn receive_cookie_reply(
        &mut self,
        reply: &PacketCookieReply<'_>,
    ) -> Result<(), WireGuardError> {
        let Some((expected_idx, mac1)) = self.last_sent_mac1 else {
            return Err(WireGuardError::UnexpectedPacket);
        };
        if reply.receiver_idx != expected_idx {
            return Err(WireGuardError::WrongIndex);
        }
        let plain = xaead_open(
            &self.peer_cookie_key,
            reply.nonce,
            reply.encrypted_cookie,
            &mac1,
        )?;
        if plain.len() != MAC_LEN {
            return Err(WireGuardError::InvalidAeadTag);
        }
        let mut cookie = [0u8; MAC_LEN];
        cookie.copy_from_slice(&plain);
        self.cookie = Some((cookie, Instant::now()));
        Ok(())
    }
}
