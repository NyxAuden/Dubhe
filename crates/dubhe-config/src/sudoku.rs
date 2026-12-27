//! Sudoku 协议共享配置（HTTPMask 与公共默认值/校验）。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub(crate) fn default_sudoku_aead() -> String {
    "chacha20-poly1305".to_owned()
}

pub(crate) fn default_sudoku_padding_min() -> u8 {
    10
}

pub(crate) fn default_sudoku_padding_max() -> u8 {
    30
}

pub(crate) fn default_sudoku_table_type() -> String {
    "prefer_entropy".to_owned()
}

pub(crate) fn default_sudoku_httpmask_mode() -> String {
    "legacy".to_owned()
}

/// Sudoku HTTPMask 伪装与 HTTP/WS 隧道配置。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SudokuHttpMask {
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub disable: bool,
    /// `"legacy"`（默认）| `"stream"` | `"poll"` | `"auto"` | `"ws"`
    #[serde(default = "default_sudoku_httpmask_mode")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_root: Option<String>,
    /// Outbound 使用：通过 TLS/HTTPS/WSS 拨号
    #[serde(default, skip_serializing_if = "super::is_false")]
    pub tls: bool,
    /// Outbound 使用：覆盖 Host / SNI
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Outbound 使用：`"off"`（默认）| `"auto"` | `"on"`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiplex: Option<String>,
}

/// Sudoku 入站与出站共用的校验参数窄视图。
pub(crate) struct SudokuCommonRef<'a> {
    pub label: &'a str,
    pub key: &'a str,
    pub aead_method: &'a str,
    pub padding_min: u8,
    pub padding_max: u8,
    pub table_type: &'a str,
    pub custom_table: Option<&'a str>,
    pub custom_tables: &'a [String],
    pub httpmask: Option<&'a SudokuHttpMask>,
}

/// 校验 Sudoku 共享参数（AEAD、padding、table_type、custom_table(s)、httpmask）。
pub(crate) fn validate_sudoku_common(params: SudokuCommonRef<'_>) -> Result<()> {
    let SudokuCommonRef {
        label,
        key,
        aead_method,
        padding_min,
        padding_max,
        table_type,
        custom_table,
        custom_tables,
        httpmask,
    } = params;
    ensure!(!key.trim().is_empty(), "{label}.key 不得为空");
    ensure!(
        matches!(aead_method, "chacha20-poly1305" | "aes-128-gcm" | "none"),
        "{label}.aead_method 必须是 chacha20-poly1305、aes-128-gcm 或 none"
    );
    ensure!(
        padding_min <= 100 && padding_max <= 100 && padding_min <= padding_max,
        "{label}.padding_min/padding_max 必须满足 0 <= min <= max <= 100"
    );
    validate_sudoku_table_type(label, table_type)?;
    ensure!(
        custom_tables.len() <= 255,
        "{label}.custom_tables 最多 255 条"
    );
    if let Some(pattern) = custom_table {
        validate_custom_table_pattern(&format!("{label}.custom_table"), pattern)?;
    }
    for (idx, pattern) in custom_tables.iter().enumerate() {
        validate_custom_table_pattern(&format!("{label}.custom_tables[{idx}]"), pattern)?;
    }
    if let Some(hm) = httpmask {
        let mode = hm.mode.trim().to_ascii_lowercase();
        ensure!(
            matches!(
                mode.as_str(),
                "" | "legacy" | "stream" | "poll" | "auto" | "ws"
            ),
            "{label}.httpmask.mode 无效"
        );
        if let Some(root) = &hm.path_root {
            let trimmed = root.trim().trim_matches('/');
            if !trimmed.is_empty() {
                ensure!(
                    !trimmed.contains('/')
                        && trimmed
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                    "{label}.httpmask.path_root 必须是仅含 [A-Za-z0-9_-] 的单段路径"
                );
            }
        }
        if let Some(mux) = &hm.multiplex {
            validate_sudoku_multiplex(&format!("{label}.httpmask.multiplex"), mux)?;
        }
    }
    Ok(())
}

pub(crate) fn validate_sudoku_multiplex(label: &str, mode: &str) -> Result<()> {
    let normalized = mode.trim().to_ascii_lowercase();
    ensure!(
        matches!(normalized.as_str(), "" | "off" | "auto" | "on"),
        "{label} 必须是 off、auto 或 on"
    );
    Ok(())
}

fn validate_sudoku_table_type(label: &str, table_type: &str) -> Result<()> {
    let raw = table_type.trim().to_ascii_lowercase();
    match raw.as_str() {
        "" | "entropy" | "prefer_entropy" | "ascii" | "prefer_ascii" => return Ok(()),
        _ => {}
    }
    if let Some(rest) = raw.strip_prefix("up_")
        && let Some((up, down)) = rest.split_once("_down_")
    {
        let valid_tok = |t: &str| {
            matches!(
                t.trim(),
                "" | "ascii" | "prefer_ascii" | "entropy" | "prefer_entropy"
            )
        };
        if valid_tok(up) && valid_tok(down) {
            return Ok(());
        }
    }
    anyhow::bail!("{label}.table_type 无效")
}

fn validate_custom_table_pattern(label: &str, pattern: &str) -> Result<()> {
    let cleaned: String = pattern
        .trim()
        .chars()
        .filter(|c| *c != ' ')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.is_empty() {
        return Ok(());
    }
    ensure!(cleaned.len() == 8, "{label} 必须是恰好 8 个字符");
    let (mut x, mut p, mut v) = (0usize, 0usize, 0usize);
    for ch in cleaned.chars() {
        match ch {
            'x' => x += 1,
            'p' => p += 1,
            'v' => v += 1,
            _ => anyhow::bail!("{label} 包含非法字符 {ch:?}（仅允许 x/p/v）"),
        }
    }
    ensure!(
        x == 2 && p == 2 && v == 4,
        "{label} 必须恰好包含 2 个 x、2 个 p 和 4 个 v"
    );
    Ok(())
}
