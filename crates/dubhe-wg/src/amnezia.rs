//! AmneziaWG (AWG v1.0 / v1.5 / v2.0) 线格式混淆层：
//!
//! 在标准 WireGuard 4 类 UDP 报文之上施加：
//! - `Jc` / `Jmin` / `Jmax`：客户端握手前垃圾干扰包（服务端静默丢弃）；
//! - `I1`..`I5`（AWG v1.5+）：客户端握手前仿协议诱饵包（服务端静默丢弃）；
//! - `S1` / `S2` / `S3` / `S4`（AWG v2.0）：Initiation (148B)、Response (92B)、Cookie (64B) 与
//!   Transport Data (>=32B) 前置随机填充字节；
//! - `H1` / `H2` / `H3` / `H4`：支持固定值（v1.0）或闭区间随机值 `min..=max`（v2.0），
//!   彻底消除固定 4 字节魔数指纹。

use std::io;

const WG_INIT_LEN: usize = 148;
const WG_RESP_LEN: usize = 92;
const WG_COOKIE_LEN: usize = 64;
const WG_DATA_MIN_LEN: usize = 32;

const MAX_JC: u16 = 128;
const MAX_JUNK_LEN: u16 = 1280;
const MAX_S1: u16 = 1132;
const MAX_S2: u16 = 1188;
const MAX_S3: u16 = 1216;
const MAX_S4: u16 = 64;

/// 报文首部魔数范围：v1.0 为单值（`min == max`），v2.0 为闭区间 `[min, max]`。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmneziaHeaderRange {
    pub min: u32,
    pub max: u32,
}

impl AmneziaHeaderRange {
    pub const fn exact(value: u32) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    pub const fn range(min: u32, max: u32) -> Self {
        Self { min, max }
    }

    pub const fn contains(self, value: u32) -> bool {
        value >= self.min && value <= self.max
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.min <= other.max && other.min <= self.max
    }

    /// 在 `[min, max]` 内均匀采样一个发送魔数。
    pub fn sample(self) -> u32 {
        if self.min >= self.max {
            return self.min;
        }
        let span = u64::from(self.max) - u64::from(self.min) + 1;
        let mut raw = [0u8; 8];
        let _ = getrandom::fill(&mut raw);
        let offset = u64::from_le_bytes(raw) % span;
        self.min.wrapping_add(offset as u32)
    }
}

/// AmneziaWG v1.0 / v2.0 混淆参数（与 `amneziawg-go` 和 Mihomo `amnezia-wg-option` 字段语义一致）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmneziaWgConfig {
    pub jc: u16,
    pub jmin: u16,
    pub jmax: u16,
    pub s1: u16,
    pub s2: u16,
    pub s3: u16,
    pub s4: u16,
    pub h1: AmneziaHeaderRange,
    pub h2: AmneziaHeaderRange,
    pub h3: AmneziaHeaderRange,
    pub h4: AmneziaHeaderRange,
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
        if self.s3 > MAX_S3 {
            return Err(invalid("AmneziaWG s3 不能超过 1216"));
        }
        if self.s4 > MAX_S4 {
            return Err(invalid("AmneziaWG s4 不能超过 64"));
        }
        let l1 = WG_INIT_LEN + usize::from(self.s1);
        let l2 = WG_RESP_LEN + usize::from(self.s2);
        let l3 = WG_COOKIE_LEN + usize::from(self.s3);
        if l1 == l2 || l1 == l3 || l2 == l3 {
            return Err(invalid(
                "AmneziaWG 148+s1、92+s2、64+s3 三者必须两两互不相等（防止报文长度冲突）",
            ));
        }
        let hs = [self.h1, self.h2, self.h3, self.h4];
        for h in hs {
            if h.min == 0 || h.min > h.max {
                return Err(invalid("AmneziaWG h1..h4 必须满足 1 <= min <= max"));
            }
        }
        for i in 0..hs.len() {
            for j in (i + 1)..hs.len() {
                if hs[i].overlaps(hs[j]) {
                    return Err(invalid("AmneziaWG h1..h4 魔数区间必须两两互不相交"));
                }
            }
        }
        Ok(())
    }

    fn prepend_and_rewrite(pad: usize, header: u32, raw: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; pad + raw.len()];
        if pad > 0 {
            let _ = getrandom::fill(&mut out[..pad]);
        }
        out[pad..pad + 4].copy_from_slice(&header.to_le_bytes());
        out[pad + 4..].copy_from_slice(&raw[4..]);
        out
    }

    /// 混淆待发送的标准 WireGuard UDP 报文。
    pub fn obfuscate_outgoing(&self, raw: &[u8]) -> Vec<u8> {
        if raw.len() < 4 {
            return raw.to_vec();
        }
        let kind = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        match kind {
            1 if raw.len() == WG_INIT_LEN => {
                Self::prepend_and_rewrite(usize::from(self.s1), self.h1.sample(), raw)
            }
            2 if raw.len() == WG_RESP_LEN => {
                Self::prepend_and_rewrite(usize::from(self.s2), self.h2.sample(), raw)
            }
            3 if raw.len() == WG_COOKIE_LEN => {
                Self::prepend_and_rewrite(usize::from(self.s3), self.h3.sample(), raw)
            }
            4 if raw.len() >= WG_DATA_MIN_LEN => {
                Self::prepend_and_rewrite(usize::from(self.s4), self.h4.sample(), raw)
            }
            _ => raw.to_vec(),
        }
    }

    fn read_header(wire: &[u8], offset: usize) -> Option<u32> {
        let bytes: [u8; 4] = wire.get(offset..offset + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    /// 解混淆收到的 UDP 报文还原为标准 WireGuard 报文；不匹配（垃圾包/诱饵包/探测包）返回 `None`。
    pub fn deobfuscate_incoming(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let s1 = usize::from(self.s1);
        let s2 = usize::from(self.s2);
        let s3 = usize::from(self.s3);
        let s4 = usize::from(self.s4);

        if wire.len() == WG_INIT_LEN + s1
            && Self::read_header(wire, s1).is_some_and(|h| self.h1.contains(h))
        {
            let mut out = Vec::with_capacity(WG_INIT_LEN);
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&wire[s1 + 4..]);
            return Some(out);
        }
        if wire.len() == WG_RESP_LEN + s2
            && Self::read_header(wire, s2).is_some_and(|h| self.h2.contains(h))
        {
            let mut out = Vec::with_capacity(WG_RESP_LEN);
            out.extend_from_slice(&2u32.to_le_bytes());
            out.extend_from_slice(&wire[s2 + 4..]);
            return Some(out);
        }
        if wire.len() == WG_COOKIE_LEN + s3
            && Self::read_header(wire, s3).is_some_and(|h| self.h3.contains(h))
        {
            let mut out = Vec::with_capacity(WG_COOKIE_LEN);
            out.extend_from_slice(&3u32.to_le_bytes());
            out.extend_from_slice(&wire[s3 + 4..]);
            return Some(out);
        }
        if wire.len() >= WG_DATA_MIN_LEN + s4
            && Self::read_header(wire, s4).is_some_and(|h| self.h4.contains(h))
        {
            let mut out = Vec::with_capacity(wire.len() - s4);
            out.extend_from_slice(&4u32.to_le_bytes());
            out.extend_from_slice(&wire[s4 + 4..]);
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
        let s4 = usize::from(self.s4);
        let mut packets = Vec::with_capacity(usize::from(self.jc));
        for _ in 0..self.jc {
            let mut rand_len = [0u8; 2];
            let _ = getrandom::fill(&mut rand_len);
            let len = usize::from(self.jmin) + (usize::from(u16::from_le_bytes(rand_len)) % span);
            let mut buf = vec![0u8; len.max(1)];
            let _ = getrandom::fill(&mut buf);
            // 避免随机字节意外撞上 H4 头部区间
            if let Some(h) = Self::read_header(&buf, s4)
                && self.h4.contains(h)
            {
                buf[s4] ^= 0xff;
            }
            packets.push(buf);
        }
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_awg_v2() -> AmneziaWgConfig {
        AmneziaWgConfig {
            jc: 4,
            jmin: 40,
            jmax: 70,
            s1: 30,
            s2: 50,
            s3: 20,
            s4: 16,
            h1: AmneziaHeaderRange::range(100_000, 199_999),
            h2: AmneziaHeaderRange::range(200_000, 299_999),
            h3: AmneziaHeaderRange::range(300_000, 399_999),
            h4: AmneziaHeaderRange::range(400_000, 499_999),
        }
    }

    #[test]
    fn roundtrip_all_four_wireguard_packet_types_v2_and_drop_junk() {
        let cfg = sample_awg_v2();
        cfg.validate().unwrap();

        let make = |kind: u32, len: usize| {
            let mut p = vec![0xab; len];
            p[..4].copy_from_slice(&kind.to_le_bytes());
            p
        };

        for (kind, len, expected_wire_len) in [
            (1u32, WG_INIT_LEN, WG_INIT_LEN + 30),
            (2u32, WG_RESP_LEN, WG_RESP_LEN + 50),
            (3u32, WG_COOKIE_LEN, WG_COOKIE_LEN + 20),
            (4u32, 128, 128 + 16),
        ] {
            let raw = make(kind, len);
            let wire = cfg.obfuscate_outgoing(&raw);
            assert_eq!(wire.len(), expected_wire_len);
            let decoded = cfg.deobfuscate_incoming(&wire).expect("应解混淆成功");
            assert_eq!(decoded, raw);
        }

        // Plain unobfuscated WireGuard initiation must be dropped when AWG is active.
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
    fn validates_s1_s2_s3_length_collisions_and_overlapping_header_ranges() {
        let mut bad_len = sample_awg_v2();
        bad_len.s1 = 0;
        bad_len.s2 = 56; // 148 + 0 == 92 + 56
        assert!(bad_len.validate().is_err());

        let mut bad_s3 = sample_awg_v2();
        bad_s3.s2 = 0;
        bad_s3.s3 = 28; // 92 + 0 == 64 + 28
        assert!(bad_s3.validate().is_err());

        let mut overlap = sample_awg_v2();
        overlap.h2 = AmneziaHeaderRange::range(150_000, 250_000);
        assert!(overlap.validate().is_err());

        let mut bad_s4 = sample_awg_v2();
        bad_s4.s4 = 65;
        assert!(bad_s4.validate().is_err());

        let mut bad_j = sample_awg_v2();
        bad_j.jmin = 80;
        bad_j.jmax = 40;
        assert!(bad_j.validate().is_err());
    }
}
