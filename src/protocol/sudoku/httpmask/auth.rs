//! WebSocket HMAC-SHA256 反探测认证（对齐 `obfs_httpmask/ws_auth.go`）。

use aws_lc_rs::hmac;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64_URL};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{AUTH_SKEW_SECS, TUNNEL_AUTH_BEARER_PREFIX, TunnelMode};

#[derive(Clone)]
pub(crate) struct TunnelAuth {
    key: [u8; 32],
    skew_secs: i64,
}

impl TunnelAuth {
    pub(crate) fn new(seed: &str) -> Option<Self> {
        let trimmed = seed.trim();
        if trimmed.is_empty() {
            return None;
        }
        let mut h = Sha256::new();
        h.update(b"sudoku-httpmask-auth-v1:");
        h.update(trimmed.as_bytes());
        let key: [u8; 32] = h.finalize().into();
        Some(Self {
            key,
            skew_secs: AUTH_SKEW_SECS,
        })
    }

    pub(crate) fn token(&self, mode: TunnelMode, method: &str, path: &str, ts: i64) -> String {
        let sig = self.sign(mode, method, path, ts);
        let mut buf = [0u8; 24];
        buf[..8].copy_from_slice(&(ts as u64).to_be_bytes());
        buf[8..].copy_from_slice(&sig);
        B64_URL.encode(buf)
    }

    pub(crate) fn verify(
        &self,
        val: &str,
        mode: TunnelMode,
        method: &str,
        path: &str,
        now_ts: i64,
    ) -> bool {
        let mut v = val.trim();
        if v.is_empty() {
            return false;
        }
        if v.len() > TUNNEL_AUTH_BEARER_PREFIX.len()
            && v[..TUNNEL_AUTH_BEARER_PREFIX.len()].eq_ignore_ascii_case(TUNNEL_AUTH_BEARER_PREFIX)
        {
            v = v[TUNNEL_AUTH_BEARER_PREFIX.len()..].trim();
        }
        let Ok(raw) = B64_URL.decode(v) else {
            return false;
        };
        if raw.len() != 24 {
            return false;
        }
        let ts = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]) as i64;
        if now_ts.abs_diff(ts) > self.skew_secs as u64 {
            return false;
        }
        let want = self.sign(mode, method, path, ts);
        want.ct_eq(&raw[8..]).into()
    }

    fn sign(&self, mode: TunnelMode, method: &str, path: &str, ts: i64) -> [u8; 16] {
        let method = {
            let m = method.trim().to_ascii_uppercase();
            if m.is_empty() { "GET".to_owned() } else { m }
        };
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.key);
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(mode.as_str().as_bytes());
        ctx.update(&[0]);
        ctx.update(method.as_bytes());
        ctx.update(&[0]);
        ctx.update(path.trim().as_bytes());
        ctx.update(&[0]);
        ctx.update(&(ts as u64).to_be_bytes());
        let tag = ctx.sign();
        let mut out = [0u8; 16];
        out.copy_from_slice(&tag.as_ref()[..16]);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_hmac_auth_accepts_valid_and_rejects_skew_or_tamper() {
        let auth = TunnelAuth::new("test-seed").unwrap();
        let now = 1_700_000_000i64;
        let tok = auth.token(TunnelMode::Ws, "GET", "/ws", now);
        assert!(auth.verify(&tok, TunnelMode::Ws, "GET", "/ws", now));
        assert!(auth.verify(
            &format!("Bearer {tok}"),
            TunnelMode::Ws,
            "GET",
            "/ws",
            now + 60
        ));
        assert!(!auth.verify(&tok, TunnelMode::Ws, "GET", "/ws", now + 61));
        assert!(!auth.verify(&tok, TunnelMode::Ws, "GET", "/other", now));
        assert!(!auth.verify(&tok, TunnelMode::Ws, "POST", "/ws", now));
        let other = TunnelAuth::new("wrong-seed").unwrap();
        assert!(!other.verify(&tok, TunnelMode::Ws, "GET", "/ws", now));
    }
}
