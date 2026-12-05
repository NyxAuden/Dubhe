use blake2::{Blake2b, Digest, digest::consts::U32};

// ---------------------------------------------------------------------------
// profile 派生
// ---------------------------------------------------------------------------

const GOLDEN_GAMMA: u64 = 0x9e37_79b9_7f4a_7c15;

pub(super) const LABEL_PADDING: u32 = 0;
pub(super) const LABEL_BIT_PERCENT: u32 = 1;
pub(super) const LABEL_MOTIF: u32 = 2;
pub(super) const LABEL_MIX_OFFSET: u32 = 3;
pub(super) const LABEL_SALT: u32 = 3;
pub(super) const LABEL_PROFILE_ID: u32 = 5;
pub(super) const LABEL_GENERATOR: u32 = 6;
pub(super) const LABEL_PAD_MIN: u32 = 7;
pub(super) const LABEL_PAD_MAX: u32 = 8;
pub(super) const LABEL_PAD_COUNT: u32 = 9;
pub(super) const LABEL_PAD_INTERVAL: u32 = 10;
pub(super) const LABEL_SMALL_LIMIT: u32 = 11;
pub(super) const LABEL_BIT_MIN: u32 = 12;
pub(super) const LABEL_BIT_MAX: u32 = 13;
pub(super) const LABEL_PREFIX_MIN: u32 = 14;
pub(super) const LABEL_PREFIX_MAX: u32 = 15;
pub(super) const LABEL_MIX_MODE: u32 = 16;
pub(super) const LABEL_MIX_ROUNDS: u32 = 17;
pub(super) const LABEL_MIX_STRIDE: u32 = 18;
pub(super) const LABEL_MIX_OFFSET_BASE: u32 = 19;
pub(super) const LABEL_MIX_BLOCK: u32 = 20;
pub(super) const LABEL_CHUNK_POLICY: u32 = 21;
pub(super) const LABEL_CHUNK_INITIAL: u32 = 22;
pub(super) const LABEL_CHUNK_FIRST_CAP: u32 = 22;
pub(super) const LABEL_CHUNK_MAX: u32 = 23;
pub(super) const LABEL_CHUNK_STEP: u32 = 24;
pub(super) const LABEL_CHUNK_JITTER: u32 = 25;
pub(super) const LABEL_CHUNK_BUCKET: u32 = 26;
pub(super) const LABEL_IDLE_RESET: u32 = 27;
pub(super) const LABEL_WRITE_POLICY: u32 = 28;
pub(super) const LABEL_WRITE_FIRST: u32 = 29;
pub(super) const LABEL_WRITE_BUCKET: u32 = 30;
pub(super) const LABEL_WRITE_SEQ: u32 = 31;
pub(super) const LABEL_WRITE_JITTER: u32 = 32;
pub(super) const LABEL_RECORD_PREFIX: u32 = 33;
pub(super) const LABEL_PAYLOAD_PAD: u32 = 34;
pub(super) const LABEL_WRITE_TARGET: u32 = 35;
pub(super) const LABEL_WRITE_JITTER_V: u32 = 36;
pub(super) const LABEL_WRITE_NEXT: u32 = 37;
pub(super) const LABEL_CHUNK_SIZE: u32 = 38;
pub(super) const LABEL_CHUNK_JITTER_V: u32 = 39;

pub(super) const HANDSHAKE_DOMAIN: u32 = 0x7053;
pub(super) const MIX_HANDSHAKE_DOMAIN: u32 = 0x51a7;
pub(super) const CHUNK_INITIAL_DOMAIN: u32 = 0xf17c;

const NS_SEED_PROFILE: u64 = 0xb46c_2e7d_9a15_38f1;
const NS_SEED_PREFIX: u64 = 0x5d92_17c0_83e6_4ab9;
const NS_SEED_MOTIF: u64 = 0xa71f_0c54_d839_6e2b;
const NS_SEED_SALT: u64 = 0x3e8a_91b5_2740_f6cd;
const NS_SEED_MIX: u64 = 0xc9f4_260b_7d1e_835a;
const NS_SEED_CHUNK: u64 = 0x62d0_b5e1_9c4a_783f;
const NS_SEED_WRITE: u64 = 0x917b_3c48_e6a2_05d4;

const DOMAIN_MUL: u64 = 0xd6e8_feb8_6659_fd93;
const NAMESPACE_ADD: u64 = 0xa076_1d64_78bd_642f;
pub(super) const COEF_B: u64 = 0x5899_65cc_7537_4cc3;
pub(super) const ADD_B: u64 = 0x33a2_13ec_50ff_e2e9;
pub(super) const COEF_A: u64 = 0xe703_7ed1_a0b4_28db;
pub(super) const ADD_A: u64 = 0x8f39_07f7_b2b8_0c35;

pub(super) const SALT_NS_XOR: u64 = 0xdaa6_6d2c_7ddf_743f;

/// `blake2b(profileSeed || psk, 32)` 的前缀。
const PROFILE_SEED: [u8; 24] = [
    0x8d, 0x41, 0xa7, 0x13, 0x5c, 0xe2, 0x09, 0xbb, 0x70, 0x2f, 0xd6, 0x94, 0x33, 0x18, 0xc0, 0x6e,
    0x4a, 0x91, 0x25, 0xfd, 0xb8, 0x03, 0x77, 0xac,
];

pub(super) fn splitmix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

pub(super) fn prf_fold(namespace: u64, label: u32, a: u64, b: u64) -> u32 {
    let x = namespace
        ^ b.wrapping_mul(COEF_B).wrapping_add(ADD_B)
        ^ u64::from(label).wrapping_mul(GOLDEN_GAMMA)
        ^ a.wrapping_mul(COEF_A).wrapping_add(ADD_A);
    let y = splitmix64(x);
    (y ^ (y >> 32)) as u32
}

pub(super) fn pick(raw: u32, lo: usize, hi: usize) -> usize {
    debug_assert!(hi >= lo);
    lo + (u64::from(raw) % (hi - lo + 1) as u64) as usize
}

pub(super) fn pick_u32(raw: u32, lo: u32, hi: u32) -> u32 {
    debug_assert!(hi >= lo);
    lo + raw % (hi - lo + 1)
}

fn derive_namespace(secret: &[u8; 32], label: u32, seed: u64) -> u64 {
    let s0 = u64::from_le_bytes(secret[0..8].try_into().expect("8 字节"));
    let s1 = u64::from_le_bytes(secret[8..16].try_into().expect("8 字节"));
    let s2 = u64::from_le_bytes(secret[16..24].try_into().expect("8 字节"));
    let s3 = u64::from_le_bytes(secret[24..32].try_into().expect("8 字节"));
    let mixed = u64::from(label).wrapping_mul(DOMAIN_MUL)
        ^ seed.wrapping_add(NAMESPACE_ADD)
        ^ s0
        ^ s1.wrapping_add(GOLDEN_GAMMA)
        ^ s2.rotate_left(17)
        ^ s3.rotate_right(11);
    splitmix64(mixed)
}

#[derive(Clone, Debug)]
pub(super) struct Namespaces {
    pub(super) profile: u64,
    pub(super) prefix: u64,
    pub(super) motif: u64,
    pub(super) salt: u64,
    pub(super) mix: u64,
    pub(super) chunk: u64,
    pub(super) write: u64,
}

impl Namespaces {
    pub(super) fn new(secret: &[u8; 32]) -> Self {
        Self {
            profile: derive_namespace(secret, LABEL_PROFILE_ID, NS_SEED_PROFILE),
            prefix: derive_namespace(secret, LABEL_PADDING, NS_SEED_PREFIX),
            motif: derive_namespace(secret, LABEL_MOTIF, NS_SEED_MOTIF),
            salt: derive_namespace(secret, LABEL_SALT, NS_SEED_SALT),
            mix: derive_namespace(secret, LABEL_MIX_MODE, NS_SEED_MIX),
            chunk: derive_namespace(secret, LABEL_CHUNK_POLICY, NS_SEED_CHUNK),
            write: derive_namespace(secret, LABEL_WRITE_POLICY, NS_SEED_WRITE),
        }
    }

    fn for_label(&self, label: u32) -> u64 {
        match label {
            LABEL_PADDING | LABEL_BIT_PERCENT | LABEL_PREFIX_MIN | LABEL_PREFIX_MAX
            | LABEL_RECORD_PREFIX | LABEL_PAYLOAD_PAD => self.prefix,
            LABEL_MOTIF => self.motif,
            LABEL_MIX_OFFSET
            | LABEL_MIX_MODE
            | LABEL_MIX_ROUNDS
            | LABEL_MIX_STRIDE
            | LABEL_MIX_OFFSET_BASE
            | LABEL_MIX_BLOCK => self.mix,
            LABEL_CHUNK_POLICY | LABEL_CHUNK_INITIAL | LABEL_CHUNK_MAX | LABEL_CHUNK_STEP
            | LABEL_CHUNK_JITTER | LABEL_CHUNK_BUCKET | LABEL_CHUNK_SIZE | LABEL_CHUNK_JITTER_V => {
                self.chunk
            }
            LABEL_WRITE_POLICY | LABEL_WRITE_FIRST | LABEL_WRITE_BUCKET | LABEL_WRITE_SEQ
            | LABEL_WRITE_JITTER | LABEL_WRITE_TARGET | LABEL_WRITE_JITTER_V | LABEL_WRITE_NEXT => {
                self.write
            }
            _ => self.profile,
        }
    }

    pub(super) fn prf32(&self, label: u32, a: u32, b: u32) -> u32 {
        prf_fold(self.for_label(label), label, u64::from(a), u64::from(b))
    }

    pub(super) fn prf_static(&self, label: u32, domain: u32) -> u32 {
        prf_fold(self.for_label(label), label, 0, u64::from(domain))
    }

    /// 以 SplitMix64 流填充任意长度的伪随机字节。
    pub(super) fn prf_bytes(&self, label: u32, a: u32, output: &mut [u8]) {
        let mut seed = self.for_label(label)
            ^ u64::from(a)
                .wrapping_mul(DOMAIN_MUL)
                .wrapping_add(0xb57d_e1f3_f82c_b33f)
            ^ u64::from(label).wrapping_mul(0xa24b_aed4_963e_e407)
            ^ (output.len() as u64)
                .wrapping_mul(0x1656_67b1_9e37_79f9)
                .wrapping_add(0x0d4c_d3e7_b14a_36d7);
        let mut offset = 0;
        while offset < output.len() {
            seed = seed.wrapping_add(GOLDEN_GAMMA);
            let block = splitmix64(seed);
            for shift in (0..64).step_by(8) {
                if offset == output.len() {
                    break;
                }
                output[offset] = (block >> shift) as u8;
                offset += 1;
            }
        }
    }
}

/// `BLAKE2b-256(profileSeed || psk)`。
pub(super) fn profile_secret(psk: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(PROFILE_SEED);
    hasher.update(psk);
    hasher.finalize().into()
}
