//! Sudoku 字节布局（ascii / entropy / custom）、4×4 网格编码表与多表指纹。

use std::sync::Arc;

use anyhow::{Result, bail, ensure};
use sha2::{Digest, Sha256};

use super::grid_rng::{GoRand, generate_all_grids};

pub(crate) const POISON_HINT: u8 = 64;
pub(crate) const NOT_HINT: u8 = 0x80;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirMode {
    Ascii,
    Entropy,
}

impl DirMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Entropy => "entropy",
        }
    }

    fn preference(self) -> &'static str {
        match self {
            Self::Ascii => "prefer_ascii",
            Self::Entropy => "prefer_entropy",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AsciiMode {
    pub(crate) uplink: DirMode,
    pub(crate) downlink: DirMode,
}

impl AsciiMode {
    pub(crate) fn parse(mode: &str) -> Result<Self> {
        let raw = mode.trim().to_ascii_lowercase();
        match raw.as_str() {
            "" | "entropy" | "prefer_entropy" => {
                return Ok(Self {
                    uplink: DirMode::Entropy,
                    downlink: DirMode::Entropy,
                });
            }
            "ascii" | "prefer_ascii" => {
                return Ok(Self {
                    uplink: DirMode::Ascii,
                    downlink: DirMode::Ascii,
                });
            }
            _ => {}
        }
        let Some(rest) = raw.strip_prefix("up_") else {
            bail!("invalid ascii mode: {mode}");
        };
        let Some((up_raw, down_raw)) = rest.split_once("_down_") else {
            bail!("invalid ascii mode: {mode}");
        };
        let uplink =
            parse_dir_token(up_raw).ok_or_else(|| anyhow::anyhow!("invalid ascii mode: {mode}"))?;
        let downlink = parse_dir_token(down_raw)
            .ok_or_else(|| anyhow::anyhow!("invalid ascii mode: {mode}"))?;
        Ok(Self { uplink, downlink })
    }

    pub(crate) fn canonical(self) -> String {
        match (self.uplink, self.downlink) {
            (DirMode::Ascii, DirMode::Ascii) => "prefer_ascii".to_owned(),
            (DirMode::Entropy, DirMode::Entropy) => "prefer_entropy".to_owned(),
            (up, down) => format!("up_{}_down_{}", up.as_str(), down.as_str()),
        }
    }
}

fn parse_dir_token(token: &str) -> Option<DirMode> {
    match token.trim().to_ascii_lowercase().as_str() {
        "ascii" | "prefer_ascii" => Some(DirMode::Ascii),
        "entropy" | "prefer_entropy" | "" => Some(DirMode::Entropy),
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ByteLayout {
    pub(crate) is_ascii: bool,
    pub(crate) pad_marker: u8,
    pub(crate) padding_pool: Vec<u8>,
    pub(crate) hint_idx: [u8; 256],
    pub(crate) encode_hint: [[u8; 16]; 4],
    pub(crate) encode_group: [u8; 64],
    pub(crate) decode_group: [u8; 256],
}

impl ByteLayout {
    fn index_hints(&mut self, aliases: &[u8]) {
        self.hint_idx = [NOT_HINT; 256];
        for &b in aliases {
            self.hint_idx[b as usize] = POISON_HINT;
        }
        for val in 0..4 {
            for pos in 0..16 {
                let b = self.encode_hint[val][pos];
                self.hint_idx[b as usize] = ((pos as u8) << 2) | (val as u8);
            }
        }
    }

    pub(crate) fn hint_byte(&self, val: u8, pos: u8) -> u8 {
        self.encode_hint[(val & 0x03) as usize][(pos & 0x0f) as usize]
    }
}

fn resolve_layout(mode: &str, custom_pattern: &str) -> Result<ByteLayout> {
    match mode.to_ascii_lowercase().as_str() {
        "ascii" | "prefer_ascii" => return Ok(new_ascii_layout()),
        "entropy" | "prefer_entropy" | "" => {}
        other => bail!("invalid ascii mode: {other}"),
    }
    if !custom_pattern.trim().is_empty() {
        new_custom_layout(custom_pattern)
    } else {
        Ok(new_entropy_layout())
    }
}

fn new_ascii_layout() -> ByteLayout {
    let padding: Vec<u8> = (0u8..32).map(|i| 0x20 + i).collect();
    let mut layout = ByteLayout {
        is_ascii: true,
        pad_marker: 0x3f,
        padding_pool: padding,
        hint_idx: [NOT_HINT; 256],
        encode_hint: [[0; 16]; 4],
        encode_group: [0; 64],
        decode_group: [0xff; 256],
    };
    for val in 0..4u8 {
        for pos in 0..16u8 {
            let mut b = 0x40 | (val << 4) | pos;
            if b == 0x7f {
                b = b'\n';
            }
            layout.encode_hint[val as usize][pos as usize] = b;
        }
    }
    for group in 0..64u8 {
        let mut b = 0x40 | group;
        if b == 0x7f {
            b = b'\n';
        }
        layout.encode_group[group as usize] = b;
    }
    let mut aliases = Vec::with_capacity(64);
    for b in 0..=255u8 {
        if (b & 0x40) == 0x40 {
            layout.decode_group[b as usize] = b & 0x3f;
            aliases.push(b);
        }
    }
    layout.decode_group[b'\n' as usize] = 0x3f;
    layout.index_hints(&aliases);
    layout
}

fn new_entropy_layout() -> ByteLayout {
    let mut padding = Vec::with_capacity(16);
    for i in 0..8u8 {
        padding.push(0x80 + i);
        padding.push(0x10 + i);
    }
    let mut layout = ByteLayout {
        is_ascii: false,
        pad_marker: 0x80,
        padding_pool: padding,
        hint_idx: [NOT_HINT; 256],
        encode_hint: [[0; 16]; 4],
        encode_group: [0; 64],
        decode_group: [0xff; 256],
    };
    for val in 0..4u8 {
        for pos in 0..16u8 {
            layout.encode_hint[val as usize][pos as usize] = (val << 5) | pos;
        }
    }
    for group in 0..64u8 {
        layout.encode_group[group as usize] = ((group & 0x30) << 1) | (group & 0x0f);
    }
    for b in 0..=255u8 {
        if (b & 0x90) == 0 {
            layout.decode_group[b as usize] = ((b >> 1) & 0x30) | (b & 0x0f);
        }
    }
    layout.index_hints(&[]);
    layout
}

fn new_custom_layout(pattern: &str) -> Result<ByteLayout> {
    let cleaned: String = pattern
        .trim()
        .chars()
        .filter(|c| *c != ' ')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    ensure!(
        cleaned.len() == 8,
        "custom table must have 8 symbols, got {}",
        cleaned.len()
    );
    let mut x_bits = Vec::with_capacity(2);
    let mut p_bits = Vec::with_capacity(2);
    let mut v_bits = Vec::with_capacity(4);
    for (i, ch) in cleaned.chars().enumerate() {
        let bit = (7 - i) as u8;
        match ch {
            'x' => x_bits.push(bit),
            'p' => p_bits.push(bit),
            'v' => v_bits.push(bit),
            _ => bail!("invalid char {ch:?} in custom table"),
        }
    }
    ensure!(
        x_bits.len() == 2 && p_bits.len() == 2 && v_bits.len() == 4,
        "custom table must contain exactly 2 x, 2 p, 4 v"
    );
    let x_mask = (1u8 << x_bits[0]) | (1u8 << x_bits[1]);
    let encode_bits = |val: u8, pos: u8, drop_x: Option<usize>| -> u8 {
        let mut out = x_mask;
        if let Some(idx) = drop_x {
            out &= !(1u8 << x_bits[idx]);
        }
        if (val & 0x02) != 0 {
            out |= 1u8 << p_bits[0];
        }
        if (val & 0x01) != 0 {
            out |= 1u8 << p_bits[1];
        }
        for (i, &bit) in v_bits.iter().enumerate() {
            if (pos >> (3 - i as u8)) & 0x01 == 1 {
                out |= 1u8 << bit;
            }
        }
        out
    };

    let mut seen = [false; 256];
    let mut padding = Vec::new();
    for drop in 0..2 {
        for val in 0..4u8 {
            for pos in 0..16u8 {
                let b = encode_bits(val, pos, Some(drop));
                if b.count_ones() >= 5 && !seen[b as usize] {
                    seen[b as usize] = true;
                    padding.push(b);
                }
            }
        }
    }
    padding.sort_unstable();
    ensure!(
        !padding.is_empty(),
        "custom table produced empty padding pool"
    );

    let mut layout = ByteLayout {
        is_ascii: false,
        pad_marker: padding[0],
        padding_pool: padding,
        hint_idx: [NOT_HINT; 256],
        encode_hint: [[0; 16]; 4],
        encode_group: [0; 64],
        decode_group: [0xff; 256],
    };
    for val in 0..4u8 {
        for pos in 0..16u8 {
            layout.encode_hint[val as usize][pos as usize] = encode_bits(val, pos, None);
        }
    }
    for group in 0..64u8 {
        let val = (group >> 4) & 0x03;
        let pos = group & 0x0f;
        layout.encode_group[group as usize] = encode_bits(val, pos, None);
    }
    for b in 0..=255u8 {
        if (b & x_mask) != x_mask {
            continue;
        }
        let mut val = 0u8;
        let mut pos = 0u8;
        if (b & (1u8 << p_bits[0])) != 0 {
            val |= 0x02;
        }
        if (b & (1u8 << p_bits[1])) != 0 {
            val |= 0x01;
        }
        for (i, &bit) in v_bits.iter().enumerate() {
            if (b & (1u8 << bit)) != 0 {
                pos |= 1u8 << (3 - i as u8);
            }
        }
        layout.decode_group[b as usize] = (val << 4) | pos;
    }
    layout.index_hints(&[]);
    Ok(layout)
}

#[derive(Debug)]
pub(crate) struct SingleTable {
    pub(crate) encode_table: Vec<Vec<[u8; 4]>>,
    pub(crate) padding_pool: Vec<u8>,
    pub(crate) is_ascii: bool,
    pub(crate) layout: ByteLayout,
    pub(crate) hint_sets: [[u64; 5]; 128],
}

impl SingleTable {
    pub(crate) fn decode_hints(&self, a: u8, b: u8, c: u8, d: u8) -> Option<u8> {
        let sa = &self.hint_sets[(a & 127) as usize];
        let sb = &self.hint_sets[(b & 127) as usize];
        let sc = &self.hint_sets[(c & 127) as usize];
        let sd = &self.hint_sets[(d & 127) as usize];
        let r0 = sa[0] & sb[0] & sc[0] & sd[0];
        let r1 = sa[1] & sb[1] & sc[1] & sd[1];
        let r2 = sa[2] & sb[2] & sc[2] & sd[2];
        let r3 = sa[3] & sb[3] & sc[3] & sd[3];
        let r4 = sa[4] & sb[4] & sc[4] & sd[4];

        let multi = (r0 & r0.wrapping_sub(1))
            | (r1 & r1.wrapping_sub(1))
            | (r2 & r2.wrapping_sub(1))
            | (r3 & r3.wrapping_sub(1))
            | r4;
        let mut non_empty = 0u64;
        let mut word = 0u32;
        if r1 != 0 {
            non_empty += 1;
            word = 64;
        }
        if r2 != 0 {
            non_empty += 1;
            word = 128;
        }
        if r3 != 0 {
            non_empty += 1;
            word = 192;
        }
        if r0 != 0 {
            non_empty += 1;
        }
        if (multi | (non_empty ^ 1)) != 0 {
            return None;
        }
        let rank = word + (r0 | r1 | r2 | r3).trailing_zeros();
        Some(rank as u8)
    }
}

#[derive(Debug)]
pub(crate) struct Table {
    pub(crate) uplink: Arc<SingleTable>,
    pub(crate) downlink: Arc<SingleTable>,
    pub(crate) hint: u32,
}

impl Table {
    pub(crate) fn is_ascii(&self) -> bool {
        self.uplink.is_ascii
    }

    pub(crate) fn hint(&self) -> u32 {
        self.hint
    }

    pub(crate) fn same_pointer(&self, other: &Table) -> bool {
        self.hint == other.hint
            && Arc::ptr_eq(&self.uplink, &other.uplink)
            && Arc::ptr_eq(&self.downlink, &other.downlink)
    }
}

fn build_single_table(key: &str, mode: &str, custom_pattern: &str) -> Result<SingleTable> {
    let layout = resolve_layout(mode, custom_pattern)?;
    let is_ascii = layout.is_ascii;
    let padding_pool = layout.padding_pool.clone();

    let mut shuffled = generate_all_grids();
    let digest = Sha256::digest(key.as_bytes());
    let seed = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes")) as i64;
    GoRand::new(seed).shuffle(&mut shuffled);

    let mut hint_sets = [[0u64; 5]; 128];
    for (k, grid) in shuffled.iter().enumerate() {
        for (pos, &val) in grid.iter().enumerate() {
            let idx = (pos << 2) | ((val - 1) as usize);
            hint_sets[idx][k >> 6] |= 1u64 << (k & 63);
        }
    }

    // 预计算 C(16, 4) = 1820 种位置组合
    let mut combinations = Vec::with_capacity(1820);
    for a in 0..16usize {
        for b in (a + 1)..16 {
            for c in (b + 1)..16 {
                for d in (c + 1)..16 {
                    combinations.push([a, b, c, d]);
                }
            }
        }
    }

    let mut table = SingleTable {
        encode_table: vec![Vec::new(); 256],
        padding_pool,
        is_ascii,
        layout,
        hint_sets,
    };

    for byte_val in 0..256usize {
        let target_grid = &shuffled[byte_val];
        let mut entry = Vec::new();
        for pos in &combinations {
            let h0 = ((pos[0] as u8) << 2) | (target_grid[pos[0]] - 1);
            let h1 = ((pos[1] as u8) << 2) | (target_grid[pos[1]] - 1);
            let h2 = ((pos[2] as u8) << 2) | (target_grid[pos[2]] - 1);
            let h3 = ((pos[3] as u8) << 2) | (target_grid[pos[3]] - 1);
            if table.decode_hints(h0, h1, h2, h3).is_none() {
                continue;
            }
            entry.push([
                table
                    .layout
                    .hint_byte(target_grid[pos[0]] - 1, pos[0] as u8),
                table
                    .layout
                    .hint_byte(target_grid[pos[1]] - 1, pos[1] as u8),
                table
                    .layout
                    .hint_byte(target_grid[pos[2]] - 1, pos[2] as u8),
                table
                    .layout
                    .hint_byte(target_grid[pos[3]] - 1, pos[3] as u8),
            ]);
        }
        table.encode_table[byte_val] = entry;
    }
    Ok(table)
}

fn custom_pattern_for(dir: DirMode, custom_pattern: &str) -> &str {
    match dir {
        DirMode::Entropy => custom_pattern,
        DirMode::Ascii => "",
    }
}

fn table_hint_fingerprint(
    key: &str,
    canonical_mode: &str,
    uplink_pattern: &str,
    downlink_pattern: &str,
) -> u32 {
    let input = [
        "sudoku-table-hint",
        key,
        canonical_mode,
        &uplink_pattern.trim().to_ascii_lowercase(),
        &downlink_pattern.trim().to_ascii_lowercase(),
    ]
    .join("\x00");
    let sum = Sha256::digest(input.as_bytes());
    u32::from_be_bytes([sum[0], sum[1], sum[2], sum[3]])
}

pub(crate) fn new_table_with_custom(
    key: &str,
    table_type: &str,
    custom_pattern: &str,
) -> Result<Arc<Table>> {
    let mode = AsciiMode::parse(table_type)?;
    let up_pat = custom_pattern_for(mode.uplink, custom_pattern);
    let down_pat = custom_pattern_for(mode.downlink, custom_pattern);
    let hint = table_hint_fingerprint(key, &mode.canonical(), up_pat, down_pat);
    let uplink = Arc::new(build_single_table(key, mode.uplink.preference(), up_pat)?);
    let downlink = if mode.uplink == mode.downlink {
        uplink.clone()
    } else {
        Arc::new(build_single_table(
            key,
            mode.downlink.preference(),
            down_pat,
        )?)
    };
    Ok(Arc::new(Table {
        uplink,
        downlink,
        hint,
    }))
}

fn normalize_patterns(custom_table: Option<&str>, custom_tables: &[String]) -> Vec<String> {
    if !custom_tables.is_empty() {
        return custom_tables.to_vec();
    }
    if let Some(ct) = custom_table
        && !ct.trim().is_empty()
    {
        return vec![ct.to_owned()];
    }
    vec![String::new()]
}

pub(crate) fn build_client_tables(
    key: &str,
    table_type: &str,
    custom_table: Option<&str>,
    custom_tables: &[String],
) -> Result<Vec<Arc<Table>>> {
    let _ = AsciiMode::parse(table_type)?;
    let patterns = normalize_patterns(custom_table, custom_tables);
    let mut tables = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        tables.push(new_table_with_custom(key, table_type, pattern.trim())?);
    }
    Ok(tables)
}

/// 对齐上游 `NewServerTablesWithCustomPatterns`：当上行是 entropy 且启用了非空自定义表时，
/// 前置默认表 `""` 以兼容未同步更新自定义表的客户端。
pub(crate) fn build_server_tables(
    key: &str,
    table_type: &str,
    custom_table: Option<&str>,
    custom_tables: &[String],
) -> Result<Vec<Arc<Table>>> {
    let mode = AsciiMode::parse(table_type)?;
    let mut patterns = normalize_patterns(custom_table, custom_tables);
    if mode.uplink == DirMode::Entropy
        && let Some(first) = patterns.first()
        && !first.trim().is_empty()
    {
        patterns.insert(0, String::new());
    }
    let mut tables = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        tables.push(new_table_with_custom(key, table_type, pattern.trim())?);
    }
    Ok(tables)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::sudoku::codec::{PackedCodec, PureDecoder, PureEncoder};

    #[test]
    fn roundtrip_all_modes_and_ascii_0x7f_poison() {
        let modes = [
            ("prefer_entropy", ""),
            ("prefer_ascii", ""),
            ("up_ascii_down_entropy", ""),
            ("up_entropy_down_ascii", ""),
            ("prefer_entropy", "xpxvvpvv"),
        ];
        let sample: Vec<u8> = (0..=255).collect();
        for (mode, custom) in modes {
            let table = new_table_with_custom("test-key", mode, custom).unwrap();
            // Pure uplink
            let mut enc = PureEncoder::new(table.uplink.clone(), 10, 30);
            let wire = enc.encode(&sample);
            if table.uplink.is_ascii {
                assert!(!wire.contains(&0x7f), "ASCII mode must never emit 0x7F");
            }
            let mut dec = PureDecoder::new(table.uplink.clone());
            let decoded = dec.decode_all(&wire).unwrap();
            assert_eq!(decoded, sample, "pure mismatch for {mode}/{custom}");

            // Packed downlink
            let mut penc = PackedCodec::new(table.downlink.clone(), 10, 30);
            let pwire = penc.encode(&sample);
            if table.downlink.is_ascii {
                assert!(!pwire.contains(&0x7f), "packed ASCII must never emit 0x7F");
            }
            let mut pdec = PackedCodec::new(table.downlink.clone(), 10, 30);
            let pdecoded = pdec.decode_all(&pwire);
            assert_eq!(pdecoded, sample, "packed mismatch for {mode}/{custom}");
        }

        // Bare 0x7F in ASCII mode must fail decoding (poisonHint = 64)
        let ascii = new_table_with_custom("test-key", "prefer_ascii", "").unwrap();
        let mut dec = PureDecoder::new(ascii.uplink.clone());
        let err = dec.decode_all(&[0x7f, 0x40, 0x41, 0x42]);
        assert!(
            err.is_err(),
            "bare 0x7F must trigger invalid sudoku map miss"
        );
    }

    #[test]
    fn server_tables_prepend_default_for_entropy_custom() {
        let tables = build_server_tables("k", "prefer_entropy", Some("xpxvvpvv"), &[]).unwrap();
        assert_eq!(tables.len(), 2);
        let default_t = new_table_with_custom("k", "prefer_entropy", "").unwrap();
        assert_eq!(tables[0].hint(), default_t.hint());
    }
}
