//! 纯 Rust 零依赖 RFC 8032 Edwards25519 与 Sudoku KIP 密钥派生原语。

use std::fmt;

use aws_lc_rs::{hmac, rand as aws_rand};
use sha2::{Digest, Sha256};

/// GF(2^255 - 19) 域元素，使用 5 个 51-bit limb 表示（小端序）。
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fe([u64; 5]);

const MASK51: u64 = (1u64 << 51) - 1;

impl fmt::Debug for Fe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fe({})", hex_encode(&self.to_bytes()))
    }
}

impl Fe {
    pub(crate) const ZERO: Fe = Fe([0, 0, 0, 0, 0]);
    pub(crate) const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Self {
        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ])
        };
        let t0 = load8(0);
        let t1 = load8(6) >> 3;
        let t2 = load8(12) >> 6;
        let t3 = load8(19) >> 1;
        let t4 = load8(24) >> 12;
        Self([
            t0 & MASK51,
            t1 & MASK51,
            t2 & MASK51,
            t3 & MASK51,
            t4 & MASK51,
        ])
    }

    pub(crate) fn to_bytes(self) -> [u8; 32] {
        let mut h = self.0;
        // 完全规约到 [0, 2^255 - 19)
        let mut q = (h[4] >> 51).wrapping_mul(19);
        for limb in &mut h {
            let v = *limb + q;
            *limb = v & MASK51;
            q = v >> 51;
        }
        h[0] += q * 19;
        for i in 0..4 {
            h[i + 1] += h[i] >> 51;
            h[i] &= MASK51;
        }

        // 计算 h + 19 以检查是否 >= p = 2^255 - 19
        let mut g = [0u64; 5];
        let mut c = 19u64;
        for i in 0..5 {
            let v = h[i] + c;
            g[i] = v & MASK51;
            c = v >> 51;
        }
        // 若 c == 1，则 h >= p，取 g
        let mask = 0u64.wrapping_sub(c);
        for i in 0..5 {
            h[i] = (h[i] & !mask) | (g[i] & mask);
        }

        let mut out = [0u8; 32];
        let write_bits = |out: &mut [u8; 32], start_bit: usize, val: u64| {
            let byte = start_bit / 8;
            let shift = start_bit % 8;
            let shifted = (val as u128) << shift;
            for i in 0..8 {
                if byte + i < 32 {
                    out[byte + i] |= (shifted >> (8 * i)) as u8;
                }
            }
        };
        write_bits(&mut out, 0, h[0]);
        write_bits(&mut out, 51, h[1]);
        write_bits(&mut out, 102, h[2]);
        write_bits(&mut out, 153, h[3]);
        write_bits(&mut out, 204, h[4]);
        out
    }

    pub(crate) fn is_zero(self) -> bool {
        let b = self.to_bytes();
        let mut acc = 0u8;
        for byte in b {
            acc |= byte;
        }
        acc == 0
    }

    pub(crate) fn is_negative(self) -> u8 {
        self.to_bytes()[0] & 1
    }

    pub(crate) fn add(self, other: Self) -> Self {
        let r = [
            self.0[0] + other.0[0],
            self.0[1] + other.0[1],
            self.0[2] + other.0[2],
            self.0[3] + other.0[3],
            self.0[4] + other.0[4],
        ];
        reduce(r)
    }

    pub(crate) fn sub(self, other: Self) -> Self {
        // 加 2*p 防止下溢
        const TWO_P0: u64 = 0x000f_ffff_ffff_ffda; // 2 * (2^51 - 19)
        const TWO_P: u64 = 0x000f_ffff_ffff_fffe; // 2 * (2^51 - 1)
        let r = [
            self.0[0] + TWO_P0 - other.0[0],
            self.0[1] + TWO_P - other.0[1],
            self.0[2] + TWO_P - other.0[2],
            self.0[3] + TWO_P - other.0[3],
            self.0[4] + TWO_P - other.0[4],
        ];
        reduce(r)
    }

    pub(crate) fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    pub(crate) fn mul(self, other: Self) -> Self {
        let a = self.0;
        let b = other.0;
        let m = |x: u64, y: u64| (x as u128) * (y as u128);
        let b1_19 = (b[1] * 19) as u128;
        let b2_19 = (b[2] * 19) as u128;
        let b3_19 = (b[3] * 19) as u128;
        let b4_19 = (b[4] * 19) as u128;

        let mut t0 = m(a[0], b[0])
            + a[1] as u128 * b4_19
            + a[2] as u128 * b3_19
            + a[3] as u128 * b2_19
            + a[4] as u128 * b1_19;
        let mut t1 = m(a[0], b[1])
            + m(a[1], b[0])
            + a[2] as u128 * b4_19
            + a[3] as u128 * b3_19
            + a[4] as u128 * b2_19;
        let mut t2 = m(a[0], b[2])
            + m(a[1], b[1])
            + m(a[2], b[0])
            + a[3] as u128 * b4_19
            + a[4] as u128 * b3_19;
        let mut t3 =
            m(a[0], b[3]) + m(a[1], b[2]) + m(a[2], b[1]) + m(a[3], b[0]) + a[4] as u128 * b4_19;
        let mut t4 = m(a[0], b[4]) + m(a[1], b[3]) + m(a[2], b[2]) + m(a[3], b[1]) + m(a[4], b[0]);

        let mask = MASK51 as u128;
        let c = t0 >> 51;
        t0 &= mask;
        t1 += c;
        let c = t1 >> 51;
        t1 &= mask;
        t2 += c;
        let c = t2 >> 51;
        t2 &= mask;
        t3 += c;
        let c = t3 >> 51;
        t3 &= mask;
        t4 += c;
        let c = t4 >> 51;
        t4 &= mask;
        t0 += c * 19;
        let c = t0 >> 51;
        t0 &= mask;
        t1 += c;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    pub(crate) fn square(self) -> Self {
        self.mul(self)
    }

    fn pow_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.square();
        }
        self
    }

    /// 计算 `self^(p-2) = self^(2^255 - 21)`（零时返回零）。
    pub(crate) fn invert(self) -> Self {
        let t0 = self.square();
        let t1 = t0.pow_n(2);
        let t1 = self.mul(t1);
        let t0 = t0.mul(t1);
        let t2 = t0.square();
        let t1 = t1.mul(t2);
        let t2 = t1.pow_n(5);
        let t1 = t2.mul(t1);
        let t2 = t1.pow_n(10);
        let t2 = t2.mul(t1);
        let t3 = t2.pow_n(20);
        let t2 = t3.mul(t2);
        let t2 = t2.pow_n(10);
        let t1 = t2.mul(t1);
        let t2 = t1.pow_n(50);
        let t2 = t2.mul(t1);
        let t3 = t2.pow_n(100);
        let t2 = t3.mul(t2);
        let t2 = t2.pow_n(50);
        let t1 = t2.mul(t1);
        let t1 = t1.pow_n(5);
        t1.mul(t0)
    }

    /// 计算 `self^((p-5)/8) = self^(2^252 - 3)`。
    fn pow22523(self) -> Self {
        let t0 = self.square();
        let t1 = t0.pow_n(2);
        let t1 = self.mul(t1);
        let t0 = t0.mul(t1);
        let t0 = t0.square();
        let t0 = t1.mul(t0);
        let t1 = t0.pow_n(5);
        let t0 = t1.mul(t0);
        let t1 = t0.pow_n(10);
        let t1 = t1.mul(t0);
        let t2 = t1.pow_n(20);
        let t1 = t2.mul(t1);
        let t1 = t1.pow_n(10);
        let t0 = t1.mul(t0);
        let t1 = t0.pow_n(50);
        let t1 = t1.mul(t0);
        let t2 = t1.pow_n(100);
        let t1 = t2.mul(t1);
        let t1 = t1.pow_n(50);
        let t0 = t1.mul(t0);
        let t0 = t0.pow_n(2);
        t0.mul(self)
    }

    pub(crate) fn eq_fe(self, other: Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

fn reduce(mut h: [u64; 5]) -> Fe {
    let c = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c;
    let c = h[1] >> 51;
    h[1] &= MASK51;
    h[2] += c;
    let c = h[2] >> 51;
    h[2] &= MASK51;
    h[3] += c;
    let c = h[3] >> 51;
    h[3] &= MASK51;
    h[4] += c;
    let c = h[4] >> 51;
    h[4] &= MASK51;
    h[0] += c * 19;
    let c = h[0] >> 51;
    h[0] &= MASK51;
    h[1] += c;
    Fe(h)
}

/// Edwards25519 参数 `d = -121665 / 121666 mod p`。
fn edwards_d() -> Fe {
    let num = Fe::ZERO.sub(Fe([121665, 0, 0, 0, 0]));
    let den = Fe([121666, 0, 0, 0, 0]);
    num.mul(den.invert())
}

/// `sqrt(-1) = 2^((p-1)/4) mod p`。
fn sqrt_m1() -> Fe {
    const SQRT_M1_BYTES: [u8; 32] = [
        0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43,
        0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24,
        0x83, 0x2b,
    ];
    Fe::from_bytes(&SQRT_M1_BYTES)
}

/// 计算 `sqrt(u / v)`（若存在），返回 `(is_square, r)`。
fn sqrt_ratio_i(u: Fe, v: Fe) -> (bool, Fe) {
    let v3 = v.square().mul(v);
    let v7 = v3.square().mul(v);
    let r = u.mul(v3).mul(u.mul(v7).pow22523());
    let check = v.mul(r.square());
    if check.eq_fe(u) {
        (true, r)
    } else if check.eq_fe(u.neg()) {
        (true, r.mul(sqrt_m1()))
    } else {
        (false, r)
    }
}

/// 群阶 `L = 2^252 + 27742317777372353535851937790883648493`（小端 4×u64）。
const L: [u64; 4] = [
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0x0000_0000_0000_0000,
    0x1000_0000_0000_0000,
];

/// 使用 volatile 写入 + 编译器屏障清零敏感内存，防止被优化消除。
#[inline]
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: b 是有效可写引用，write_volatile 保证清零写入不被 DCE 移除。
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Edwards25519 标量（模 `L`），小端 4×u64。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Scalar([u64; 4]);

impl Drop for Scalar {
    fn drop(&mut self) {
        for limb in &mut self.0 {
            // SAFETY: limb 是有效可写引用，write_volatile 保证私钥标量在释放时被清零。
            unsafe { std::ptr::write_volatile(limb, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl fmt::Debug for Scalar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scalar([REDACTED])")
    }
}

fn limbs_ge(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn limbs_sub(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 || b2) as u64;
    }
    (out, borrow != 0)
}

fn limbs_add(a: &[u64; 4], b: &[u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        out[i] = s2;
        carry = (c1 || c2) as u64;
    }
    (out, carry != 0)
}

fn reduce_once(a: [u64; 4], overflow: bool) -> [u64; 4] {
    if overflow || limbs_ge(&a, &L) {
        limbs_sub(&a, &L).0
    } else {
        a
    }
}

impl Scalar {
    pub(crate) fn from_canonical_bytes(bytes: &[u8; 32]) -> Option<Self> {
        let limbs = [
            u64::from_le_bytes(bytes[0..8].try_into().ok()?),
            u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            u64::from_le_bytes(bytes[16..24].try_into().ok()?),
            u64::from_le_bytes(bytes[24..32].try_into().ok()?),
        ];
        if limbs_ge(&limbs, &L) {
            return None;
        }
        Some(Self(limbs))
    }

    pub(crate) fn from_bytes_mod_order_wide(bytes: &[u8; 64]) -> Self {
        let mut acc = [0u64; 4];
        for &byte in bytes.iter().rev() {
            for bit in (0..8).rev() {
                let (doubled, ov) = limbs_add(&acc, &acc);
                acc = reduce_once(doubled, ov);
                if (byte >> bit) & 1 == 1 {
                    let (inc, ov2) = limbs_add(&acc, &[1, 0, 0, 0]);
                    acc = reduce_once(inc, ov2);
                }
            }
        }
        Self(acc)
    }

    pub(crate) fn add(&self, other: &Self) -> Self {
        let (sum, ov) = limbs_add(&self.0, &other.0);
        Self(reduce_once(sum, ov))
    }

    pub(crate) fn sub(&self, other: &Self) -> Self {
        let (diff, borrow) = limbs_sub(&self.0, &other.0);
        if borrow {
            Self(limbs_add(&diff, &L).0)
        } else {
            Self(diff)
        }
    }

    pub(crate) fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    #[inline]
    fn bit_u64(&self, idx: usize) -> u64 {
        let limb = idx / 64;
        let bit = idx % 64;
        (self.0[limb] >> bit) & 1
    }
}

/// Edwards25519 扩展坐标点 `(X : Y : Z : T)`，`T = X*Y/Z`。
#[derive(Clone, Copy)]
pub(crate) struct ExtPoint {
    pub(crate) x: Fe,
    pub(crate) y: Fe,
    pub(crate) z: Fe,
    pub(crate) t: Fe,
}

impl ExtPoint {
    pub(crate) const IDENTITY: Self = Self {
        x: Fe::ZERO,
        y: Fe::ONE,
        z: Fe::ONE,
        t: Fe::ZERO,
    };

    pub(crate) fn base_point() -> Self {
        const BY_BYTES: [u8; 32] = [
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66,
        ];
        Self::decompress(&BY_BYTES).expect("Edwards25519 基点必然合法")
    }

    pub(crate) fn add(self, other: Self) -> Self {
        let d2 = edwards_d().add(edwards_d());
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self.t.mul(d2).mul(other.t);
        let d = self.z.add(self.z).mul(other.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    pub(crate) fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let z2 = self.z.square();
        let c = z2.add(z2);
        let d = a.neg();
        let e = self.x.add(self.y).square().sub(a).sub(b);
        let g = d.add(b);
        let f = g.sub(c);
        let h = d.sub(b);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            z: f.mul(g),
            t: e.mul(h),
        }
    }

    #[inline]
    fn ct_select(a: Self, b: Self, choice: u64) -> Self {
        let mask = 0u64.wrapping_sub(choice & 1);
        let select_fe = |x: Fe, y: Fe| -> Fe {
            Fe([
                (x.0[0] & !mask) | (y.0[0] & mask),
                (x.0[1] & !mask) | (y.0[1] & mask),
                (x.0[2] & !mask) | (y.0[2] & mask),
                (x.0[3] & !mask) | (y.0[3] & mask),
                (x.0[4] & !mask) | (y.0[4] & mask),
            ])
        };
        Self {
            x: select_fe(a.x, b.x),
            y: select_fe(a.y, b.y),
            z: select_fe(a.z, b.z),
            t: select_fe(a.t, b.t),
        }
    }

    pub(crate) fn scalar_base_mult(s: &Scalar) -> Self {
        let base = Self::base_point();
        let mut acc = Self::IDENTITY;
        let mut cur = base;
        for i in 0..256 {
            let added = acc.add(cur);
            acc = Self::ct_select(acc, added, s.bit_u64(i));
            cur = cur.double();
        }
        acc
    }

    pub(crate) fn compress(self) -> [u8; 32] {
        let z_inv = self.z.invert();
        let x = self.x.mul(z_inv);
        let y = self.y.mul(z_inv);
        let mut out = y.to_bytes();
        out[31] |= x.is_negative() << 7;
        out
    }

    /// RFC 8032 点解压；对齐 `filippo.io/edwards25519` / `metacubex/edwards25519`：
    /// 清除符号位后按模 `p` 归约 `y`，检查 `x^2 = (y^2 - 1)/(d*y^2 + 1)` 且拒绝 `x == 0 && sign == 1`。
    pub(crate) fn decompress(bytes: &[u8; 32]) -> Option<Self> {
        let sign = bytes[31] >> 7;
        let mut y_bytes = *bytes;
        y_bytes[31] &= 0x7f;
        let y = Fe::from_bytes(&y_bytes);
        let y2 = y.square();
        let u = y2.sub(Fe::ONE);
        let v = edwards_d().mul(y2).add(Fe::ONE);
        let (ok, mut x) = sqrt_ratio_i(u, v);
        if !ok {
            return None;
        }
        if x.is_zero() && sign == 1 {
            return None;
        }
        if x.is_negative() != sign {
            x = x.neg();
        }
        Some(Self {
            x,
            y,
            z: Fe::ONE,
            t: x.mul(y),
        })
    }
}

pub(crate) struct KeyPair {
    pub(crate) private: Scalar,
    pub(crate) public: ExtPoint,
}

pub(crate) fn generate_master_key() -> anyhow::Result<KeyPair> {
    let mut seed = [0u8; 64];
    aws_rand::fill(&mut seed).map_err(|_| anyhow::anyhow!("系统随机源不可用"))?;
    let private = Scalar::from_bytes_mod_order_wide(&seed);
    zeroize_bytes(&mut seed);
    let public = ExtPoint::scalar_base_mult(&private);
    Ok(KeyPair { private, public })
}

pub(crate) fn split_private_key(master: &Scalar) -> anyhow::Result<String> {
    let mut seed = [0u8; 64];
    aws_rand::fill(&mut seed).map_err(|_| anyhow::anyhow!("系统随机源不可用"))?;
    let r = Scalar::from_bytes_mod_order_wide(&seed);
    zeroize_bytes(&mut seed);
    let k = master.sub(&r);
    let mut full = [0u8; 64];
    let mut r_bytes = r.to_bytes();
    let mut k_bytes = k.to_bytes();
    full[..32].copy_from_slice(&r_bytes);
    full[32..].copy_from_slice(&k_bytes);
    zeroize_bytes(&mut r_bytes);
    zeroize_bytes(&mut k_bytes);
    let encoded = hex_encode(&full);
    zeroize_bytes(&mut full);
    Ok(encoded)
}

pub(crate) fn recover_public_key(key_hex: &str) -> anyhow::Result<ExtPoint> {
    let mut raw = hex_decode(key_hex).ok_or_else(|| anyhow::anyhow!("invalid hex"))?;
    let res = if raw.len() == 32 {
        let mut bytes: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid scalar length"))?;
        let x = Scalar::from_canonical_bytes(&bytes);
        zeroize_bytes(&mut bytes);
        let x = x.ok_or_else(|| anyhow::anyhow!("invalid scalar"))?;
        Ok(ExtPoint::scalar_base_mult(&x))
    } else if raw.len() == 64 {
        let mut r_bytes: [u8; 32] = raw[..32]
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid scalar r"))?;
        let mut k_bytes: [u8; 32] = raw[32..]
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid scalar k"))?;
        let r_opt = Scalar::from_canonical_bytes(&r_bytes);
        let k_opt = Scalar::from_canonical_bytes(&k_bytes);
        zeroize_bytes(&mut r_bytes);
        zeroize_bytes(&mut k_bytes);
        let r = r_opt.ok_or_else(|| anyhow::anyhow!("invalid scalar r"))?;
        let k = k_opt.ok_or_else(|| anyhow::anyhow!("invalid scalar k"))?;
        let sum = r.add(&k);
        Ok(ExtPoint::scalar_base_mult(&sum))
    } else {
        Err(anyhow::anyhow!(
            "invalid key length: must be 32 bytes (Master) or 64 bytes (Split)"
        ))
    };
    zeroize_bytes(&mut raw);
    res
}

/// 规范化 AEAD seed：32B hex **先尝试点解压**再尝试标量恢复；64B hex 恢复公钥；非 hex 原样返回。
pub(crate) fn canonical_aead_seed(key: &str) -> String {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Some(bytes) = hex_decode(trimmed) else {
        return trimmed.to_owned();
    };
    if bytes.len() == 32 {
        let arr: [u8; 32] = match bytes.as_slice().try_into() {
            Ok(a) => a,
            Err(_) => return trimmed.to_owned(),
        };
        if let Some(point) = ExtPoint::decompress(&arr) {
            return hex_encode(&point.compress());
        }
    }
    if bytes.len() != 64 && bytes.len() != 32 {
        return trimmed.to_owned();
    }
    match recover_public_key(trimmed) {
        Ok(point) => hex_encode(&point.compress()),
        Err(_) => trimmed.to_owned(),
    }
}

/// KIP `UserHash`：合法非空 hex 哈希解码后字节，非 hex 哈希 UTF-8 字节，取前 8 字节。
pub(crate) fn kip_user_hash(key: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return out;
    }
    let digest = if let Some(decoded) = hex_decode(trimmed)
        && !decoded.is_empty()
    {
        Sha256::digest(&decoded)
    } else {
        Sha256::digest(trimmed.as_bytes())
    };
    out.copy_from_slice(&digest[..8]);
    out
}

/// RFC 5869 HKDF-Extract (SHA-256)。
pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
    let tag = hmac::sign(&key, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// RFC 5869 HKDF-Expand (SHA-256) 输出 32 字节（单块 `T(1)`）。
pub(crate) fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, prk);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(info);
    ctx.update(&[1u8]);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// PSK 阶段方向性基础密钥（**永远哈希 `seed` 的 UTF-8 字符串字节**）。
pub(crate) fn derive_psk_directional_bases(seed: &str) -> ([u8; 32], [u8; 32]) {
    let sum: [u8; 32] = Sha256::digest(seed.as_bytes()).into();
    let c2s = hkdf_expand_32(&sum, b"sudoku-psk-c2s");
    let s2c = hkdf_expand_32(&sum, b"sudoku-psk-s2c");
    (c2s, s2c)
}

/// 会话阶段方向性基础密钥（**永远哈希 `seed` 的 UTF-8 字符串字节**）。
pub(crate) fn derive_session_directional_bases(
    seed: &str,
    shared: &[u8],
    nonce: &[u8; 16],
) -> ([u8; 32], [u8; 32]) {
    let mut sum: [u8; 32] = Sha256::digest(seed.as_bytes()).into();
    let mut ikm = Vec::with_capacity(shared.len() + nonce.len());
    ikm.extend_from_slice(shared);
    ikm.extend_from_slice(nonce);
    let mut prk = hkdf_extract(&sum, &ikm);
    zeroize_bytes(&mut sum);
    zeroize_bytes(&mut ikm);
    let c2s = hkdf_expand_32(&prk, b"sudoku-session-c2s");
    let s2c = hkdf_expand_32(&prk, b"sudoku-session-s2c");
    zeroize_bytes(&mut prk);
    (c2s, s2c)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hex_decode(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    for pair in bytes.as_chunks::<2>().0 {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_golden_ed25519_vectors() {
        let master_wide_hex = "da4274dfbff588b5859bf3212abf1b335efc028c2cd7bdf48286f08dfc0f55d70c9d3646c67e1ec08d7941097564a73b82b92f2d91a6d5351d83424c4e862ed1";
        let master_scalar_hex = "f71b6332ad55309096ae934c5e465ca0f34f5f87148c8da505c8268082103d06";
        let pub_hex = "efd0a1bc7ddd6cebfc50a536c66fa6df73eeaef958bb0fd64be2ad803f1055f6";
        let split_hex = "af43a926addf59ea50b9f78c91e486c404eeb96dc2724c3eb83104435ef7460835acaf681ad9e8fd1b929362ab5bb4f0ee61a519521941674d96223d2419f60d";
        let split_user_hash_hex = "7ffd91a9cd707fff";
        let pub_user_hash_hex = "e06baf943ac37da1";
        let two_g_hex = "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022";

        // 2G check (double == add)
        let g = ExtPoint::base_point();
        assert_eq!(hex_encode(&g.double().compress()), two_g_hex);
        assert_eq!(hex_encode(&g.add(g).compress()), two_g_hex);

        // wide -> master scalar
        let wide: [u8; 64] = hex_decode(master_wide_hex).unwrap().try_into().unwrap();
        let master = Scalar::from_bytes_mod_order_wide(&wide);
        assert_eq!(hex_encode(&master.to_bytes()), master_scalar_hex);

        // master -> pub
        let pub_pt = ExtPoint::scalar_base_mult(&master);
        assert_eq!(hex_encode(&pub_pt.compress()), pub_hex);

        // split -> recover == pub
        let recovered = recover_public_key(split_hex).unwrap();
        assert_eq!(hex_encode(&recovered.compress()), pub_hex);

        // master scalar hex -> recover == pub
        let recovered_m = recover_public_key(master_scalar_hex).unwrap();
        assert_eq!(hex_encode(&recovered_m.compress()), pub_hex);

        // canonical_aead_seed prefers point decompression for 32B hex
        assert_eq!(canonical_aead_seed(pub_hex), pub_hex);
        assert_eq!(canonical_aead_seed(split_hex), pub_hex);
        assert_eq!(canonical_aead_seed(master_scalar_hex), pub_hex);
        assert_eq!(canonical_aead_seed("not-hex-psk"), "not-hex-psk");

        // kip_user_hash: hex decodes bytes; non-hex hashes UTF-8
        assert_eq!(hex_encode(&kip_user_hash(split_hex)), split_user_hash_hex);
        assert_eq!(hex_encode(&kip_user_hash(pub_hex)), pub_user_hash_hex);
        let expected_psk: [u8; 32] = Sha256::digest(b"my-secret-psk").into();
        assert_eq!(kip_user_hash("my-secret-psk"), expected_psk[..8]);

        // RFC 8032 rejects y with x==0 and sign==1
        let mut neg_zero = [0u8; 32];
        neg_zero[0] = 1;
        neg_zero[31] = 0x80;
        assert!(ExtPoint::decompress(&neg_zero).is_none());

        // generate_master_key + split_private_key roundtrip
        let kp = generate_master_key().unwrap();
        let split = split_private_key(&kp.private).unwrap();
        assert_eq!(split.len(), 128);
        assert_eq!(
            recover_public_key(&split).unwrap().compress(),
            kp.public.compress()
        );
    }
}
