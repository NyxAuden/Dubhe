//! AmneziaWG (AWG v1.0) 线格式混淆层：
//!
//! 在标准 WireGuard 4 类 UDP 报文之上施加：
//! - `Jc` / `Jmin` / `Jmax`：客户端握手前垃圾干扰包（服务端静默丢弃）；
//! - `S1` / `S2`：握手 Initiation (148B) 与 Response (92B) 前置随机填充字节；
//! - `H1` / `H2` / `H3` / `H4`：替换 4 类报文首部小端 u32 魔数（摆脱 `0x01/0x02/0x03/0x04` 固定指纹）。

use std::io;

const WG_INIT_LEN: usize = 148;
const WG_RESP_LEN: usize = 92;
const WG_COOKIE_LEN: usize = 64;
const WG_DATA_MIN_LEN: usize = 32;

const MAX_JC: u16 = 128;
const MAX_JUNK_LEN: u16 = 1280;
const MAX_S1: u16 = 1132;
const MAX_S2: u16 = 1188;

/// AmneziaWG 混淆参数（与 `amneziawg-go` 和 Mihomo `amnezia-wg-option` 字段语义一致）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmneziaWgConfig {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub h1: u32,
    pub h2: u32,
    pub h3: u32,
    pub h4: u32,
}

impl AmneziaWgConfig {
    /// 校验 AmneziaWG 参数组合合法性，防止报文类型歧义或越界。
    pub fn validate(&self) -> io::Result<()> {
        let invalid = |msg: &str| io::Error::new(io::ErrorKind::InvalidInput, msg);
        if self.jc > MAX_JC {
            return Err(invalid("AmneziaWG jc 不能超过 128"));
        }
        if self.jmax > MAX_JUNK_LEN || self.jmin > self.jmax {
            return Err(invalid("AmneziaWG jmin/jmax 必须满足 jmin <= jmax <= 1280"));
        }
        if self.s1 > MAX_S1 {
            return Err(invalid("AmneziaWG s1 不能超过 1132"));
        }
        if self.s2 > MAX_S2 {
            return Err(invalid("AmneziaWG s2 不能超过 1188"));
        }
        if WG_INIT_LEN + usize::from(self.s1) == WG_RESP_LEN + usize::from(self.s2) {
            return Err(invalid(
                "AmneziaWG 148 + s1 不得等于 92 + s2（握手包长度冲突）",
            ));
        }
        let hs = [self.h1, self.h2, self.h3, self.h4];
        if hs.contains(&0) {
            return Err(invalid("AmneziaWG h1..h4 不得为 0"));
        }
        for i in 0..hs.len() {
            for j in (i + 1)..hs.len() {
                if hs[i] == hs[j] {
                    return Err(invalid("AmneziaWG h1..h4 必须两两互不相同"));
                }
            }
        }
        Ok(())
    }

    /// 混淆待发送的标准 WireGuard UDP 报文。
    pub fn obfuscate_outgoing(&self, raw: &[u8]) -> Vec<u8> {
        if raw.len() < 4 {
            return raw.to_vec();
        }
        let kind = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        match kind {
            1 if raw.len() == WG_INIT_LEN => {
                let pad = usize::from(self.s1);
                let mut out = vec![0u8; pad + raw.len()];
                if pad > 0 {
                    let _ = getrandom::fill(&mut out[..pad]);
                }
                out[pad..pad + 4].copy_from_slice(&self.h1.to_le_bytes());
                out[pad + 4..].copy_from_slice(&raw[4..]);
                out
            }
            2 if raw.len() == WG_RESP_LEN => {
                let pad = usize::from(self.s2);
                let mut out = vec![0u8; pad + raw.len()];
                if pad > 0 {
                    let _ = getrandom::fill(&mut out[..pad]);
                }
                out[pad..pad + 4].copy_from_slice(&self.h2.to_le_bytes());
                out[pad + 4..].copy_from_slice(&raw[4..]);
                out
            }
            3 if raw.len() == WG_COOKIE_LEN => {
                let mut out = raw.to_vec();
                out[..4].copy_from_slice(&self.h3.to_le_bytes());
                out
            }
            4 if raw.len() >= WG_DATA_MIN_LEN => {
                let mut out = raw.to_vec();
                out[..4].copy_from_slice(&self.h4.to_le_bytes());
                out
            }
            _ => raw.to_vec(),
        }
    }

    /// 解混淆收到的 UDP 报文还原为标准 WireGuard 报文；不匹配（如垃圾包/探测包）返回 `None`。
    pub fn deobfuscate_incoming(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let s1 = usize::from(self.s1);
        let s2 = usize::from(self.s2);
        let h1 = self.h1.to_le_bytes();
        let h2 = self.h2.to_le_bytes();
        let h3 = self.h3.to_le_bytes();
        let h4 = self.h4.to_le_bytes();

        if wire.len() == WG_INIT_LEN + s1 && wire[s1..s1 + 4] == h1 {
            let mut out = Vec::with_capacity(WG_INIT_LEN);
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&wire[s1 + 4..]);
            return Some(out);
        }
        if wire.len() == WG_RESP_LEN + s2 && wire[s2..s2 + 4] == h2 {
            let mut out = Vec::with_capacity(WG_RESP_LEN);
            out.extend_from_slice(&2u32.to_le_bytes());
            out.extend_from_slice(&wire[s2 + 4..]);
            return Some(out);
        }
        if wire.len() == WG_COOKIE_LEN && wire[..4] == h3 {
            let mut out = Vec::with_capacity(WG_COOKIE_LEN);
            out.extend_from_slice(&3u32.to_le_bytes());
            out.extend_from_slice(&wire[4..]);
            return Some(out);
        }
        if wire.len() >= WG_DATA_MIN_LEN && wire[..4] == h4 {
            let mut out = Vec::with_capacity(wire.len());
            out.extend_from_slice(&4u32.to_le_bytes());
            out.extend_from_slice(&wire[4..]);
            return Some(out);
        }
        None
    }

    /// 生成客户端握手前发送的 `Jc` 个随机垃圾干扰包。
    pub fn generate_junk_packets(&self) -> Vec<Vec<u8>> {
        if self.jc == 0 || self.jmax == 0 {
            return Vec::new();
        }
        let span = usize::from(self.jmax - self.jmin) + 1;
        let mut packets = Vec::with_capacity(usize::from(self.jc));
        for _ in 0..self.jc {
            let mut rand_len = [0u8; 2];
            let _ = getrandom::fill(&mut rand_len);
            let len = usize::from(self.jmin) + (usize::from(u16::from_le_bytes(rand_len)) % span);
            let mut buf = vec![0u8; len.max(1)];
            let _ = getrandom::fill(&mut buf);
            // 避免随机字节意外撞上 H4 头部魔数
            if buf.len() >= 4 && buf[..4] == self.h4.to_le_bytes() {
                buf[0] ^= 0xff;
            }
            packets.push(buf);
        }
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_awg() -> AmneziaWgConfig {
        AmneziaWgConfig {
            jc: 4,
            jmin: 40,
            jmax: 70,
            s1: 30,
            s2: 50,
            h1: 100_001,
            h2: 200_002,
            h3: 300_003,
            h4: 400_004,
        }
    }

    #[test]
    fn roundtrip_all_four_wireguard_packet_types_and_drop_junk() {
        let cfg = sample_awg();
        cfg.validate().unwrap();

        let make = |kind: u32, len: usize| {
            let mut p = vec![0xab; len];
            p[..4].copy_from_slice(&kind.to_le_bytes());
            p
        };

        for (kind, len, expected_wire_len) in [
            (1u32, WG_INIT_LEN, WG_INIT_LEN + 30),
            (2u32, WG_RESP_LEN, WG_RESP_LEN + 50),
            (3u32, WG_COOKIE_LEN, WG_COOKIE_LEN),
            (4u32, 128, 128),
        ] {
            let raw = make(kind, len);
            let wire = cfg.obfuscate_outgoing(&raw);
            assert_eq!(wire.len(), expected_wire_len);
            assert_ne!(&wire[..4], &kind.to_le_bytes());
            let decoded = cfg.deobfuscate_incoming(&wire).expect("应解混淆成功");
            assert_eq!(decoded, raw);
        }

        // Standard unobfuscated WireGuard initiation must be dropped when AWG is active.
        let plain_init = make(1, WG_INIT_LEN);
        assert!(cfg.deobfuscate_incoming(&plain_init).is_none());

        // Generated junk packets must be dropped cleanly.
        let junk = cfg.generate_junk_packets();
        assert_eq!(junk.len(), 4);
        for pkt in junk {
            assert!((40..=70).contains(&pkt.len()));
            assert!(cfg.deobfuscate_incoming(&pkt).is_none());
        }
    }

    #[test]
    fn validates_s1_s2_length_collision_and_duplicate_headers() {
        let mut bad_len = sample_awg();
        bad_len.s1 = 0;
        bad_len.s2 = 56; // 148 + 0 == 92 + 56
        assert!(bad_len.validate().is_err());

        let mut dup_h = sample_awg();
        dup_h.h2 = dup_h.h1;
        assert!(dup_h.validate().is_err());

        let mut bad_j = sample_awg();
        bad_j.jmin = 80;
        bad_j.jmax = 40;
        assert!(bad_j.validate().is_err());
    }
}
