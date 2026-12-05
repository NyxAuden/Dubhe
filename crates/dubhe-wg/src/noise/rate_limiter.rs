//! WireGuard 无状态 MAC1 校验与过载 CookieReply 限流器（§5.3 / §5.4.7）。

use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::crypto::{
    MAC_LEN, XNONCE_LEN, blake2s_hash, blake2s_mac, ct_eq_16, fill_random, x25519::PublicKey,
    xaead_seal, zeroize_bytes,
};
use super::{
    COOKIE_REPLY_LEN, HandshakeInit, HandshakeResponse, LABEL_COOKIE, LABEL_MAC1, MSG_COOKIE_REPLY,
    Packet, Tunn, TunnResult, WireGuardError,
};

const COOKIE_SECRET_TTL: Duration = Duration::from_secs(120);

struct RotatingSecret {
    secret: [u8; 32],
    rotated_at: Instant,
}

impl Drop for RotatingSecret {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

/// WireGuard 服务端共享限流器：
/// - 始终以常量时间校验握手报文的 MAC1（轻量 BLAKE2s，无 X25519 开销）；
/// - 每秒握手请求超过阈值时进入过载保护，强制校验 MAC2，未携带或无效时回发
///   64 字节无状态 `CookieReply`。
pub struct RateLimiter {
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    limit: u64,
    count: AtomicU64,
    secret: Mutex<RotatingSecret>,
}

impl RateLimiter {
    pub fn new(public_key: &PublicKey, limit: u64) -> Self {
        let mac1_key = blake2s_hash(&[LABEL_MAC1, public_key.as_bytes()]);
        let cookie_key = blake2s_hash(&[LABEL_COOKIE, public_key.as_bytes()]);
        let mut secret = [0u8; 32];
        fill_random(&mut secret);
        Self {
            mac1_key,
            cookie_key,
            limit,
            count: AtomicU64::new(0),
            secret: Mutex::new(RotatingSecret {
                secret,
                rotated_at: Instant::now(),
            }),
        }
    }

    /// 重置 1 秒滑动窗口计数器（由服务端周期定时器每秒调用一次）。
    pub fn reset_count(&self) {
        self.count.store(0, Ordering::Relaxed);
    }

    /// 校验入站 WireGuard 报文；返回解析后的报文视图，或在过载/无效时返回 `Err(TunnResult)`。
    pub fn verify_packet<'a, 'b>(
        &self,
        src_addr: Option<IpAddr>,
        src: &'a [u8],
        dst: &'b mut [u8],
    ) -> Result<Packet<'a>, TunnResult<'b>> {
        let packet = match Tunn::parse_incoming_packet(src) {
            Ok(packet) => packet,
            Err(error) => return Err(TunnResult::Err(error)),
        };

        match &packet {
            Packet::PacketData(_) | Packet::PacketCookieReply(_) => Ok(packet),
            Packet::HandshakeInit(init) => {
                self.verify_handshake(
                    src_addr,
                    init.sender_idx,
                    &src[..116],
                    init.mac1,
                    init.mac2,
                    &src[..132],
                    dst,
                )?;
                Ok(packet)
            }
            Packet::HandshakeResponse(resp) => {
                self.verify_handshake(
                    src_addr,
                    resp.sender_idx,
                    &src[..60],
                    resp.mac1,
                    resp.mac2,
                    &src[..76],
                    dst,
                )?;
                Ok(packet)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_handshake<'a>(
        &self,
        src_addr: Option<IpAddr>,
        sender_idx: u32,
        before_mac1: &[u8],
        mac1: &[u8; MAC_LEN],
        mac2: &[u8; MAC_LEN],
        before_mac2: &[u8],
        dst: &'a mut [u8],
    ) -> Result<(), TunnResult<'a>> {
        let expected_mac1 = blake2s_mac(&self.mac1_key, &[before_mac1]);
        if !ct_eq_16(&expected_mac1, mac1) {
            return Err(TunnResult::Err(WireGuardError::InvalidMac));
        }

        let current = self.count.fetch_add(1, Ordering::Relaxed) + 1;
        if current <= self.limit {
            return Ok(());
        }

        // 过载路径：必须验证 MAC2，否则回复无状态 CookieReply。
        let cookie = self.compute_cookie(src_addr);
        let expected_mac2 = blake2s_mac(&cookie, &[before_mac2]);
        if ct_eq_16(&expected_mac2, mac2) {
            return Ok(());
        }

        let reply = self.format_cookie_reply(sender_idx, &cookie, mac1, dst)?;
        Err(TunnResult::WriteToNetwork(reply))
    }

    fn compute_cookie(&self, src_addr: Option<IpAddr>) -> [u8; MAC_LEN] {
        let secret = {
            let mut guard = self
                .secret
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.rotated_at.elapsed() >= COOKIE_SECRET_TTL {
                fill_random(&mut guard.secret);
                guard.rotated_at = Instant::now();
            }
            guard.secret
        };
        match src_addr {
            Some(IpAddr::V4(v4)) => blake2s_mac(&secret, &[&v4.octets()]),
            Some(IpAddr::V6(v6)) => blake2s_mac(&secret, &[&v6.octets()]),
            None => blake2s_mac(&secret, &[&[0u8; 4]]),
        }
    }

    fn format_cookie_reply<'a>(
        &self,
        receiver_idx: u32,
        cookie: &[u8; MAC_LEN],
        mac1: &[u8; MAC_LEN],
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], TunnResult<'a>> {
        if dst.len() < COOKIE_REPLY_LEN {
            return Err(TunnResult::Err(WireGuardError::DestinationBufferTooSmall));
        }
        let mut nonce = [0u8; XNONCE_LEN];
        fill_random(&mut nonce);
        let encrypted =
            xaead_seal(&self.cookie_key, &nonce, cookie, mac1).map_err(TunnResult::Err)?;
        debug_assert_eq!(encrypted.len(), 32);

        dst[0] = MSG_COOKIE_REPLY;
        dst[1..4].fill(0);
        dst[4..8].copy_from_slice(&receiver_idx.to_le_bytes());
        dst[8..32].copy_from_slice(&nonce);
        dst[32..64].copy_from_slice(&encrypted);
        Ok(&mut dst[..COOKIE_REPLY_LEN])
    }
}

/// 辅助校验 `HandshakeInit` / `HandshakeResponse` 的 MAC1（当未挂载外部 `RateLimiter` 时）。
pub(crate) fn verify_mac1(
    mac1_key: &[u8; 32],
    packet: &Packet<'_>,
    raw: &[u8],
) -> Result<(), WireGuardError> {
    let (prefix, mac1) = match packet {
        Packet::HandshakeInit(HandshakeInit { mac1, .. }) => (&raw[..116], *mac1),
        Packet::HandshakeResponse(HandshakeResponse { mac1, .. }) => (&raw[..60], *mac1),
        _ => return Ok(()),
    };
    let expected = blake2s_mac(mac1_key, &[prefix]);
    if ct_eq_16(&expected, mac1) {
        Ok(())
    } else {
        Err(WireGuardError::InvalidMac)
    }
}
