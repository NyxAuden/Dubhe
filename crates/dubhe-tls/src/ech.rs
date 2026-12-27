//! RFC 9849 服务端 ECH（Encrypted Client Hello）密钥生成、解析与配置加载。

use std::sync::Arc;

use anyhow::{Result, anyhow};
use base64::Engine as _;
use rustls::{
    crypto::{aws_lc_rs::hpke as aws_hpke, hpke::HpkePrivateKey},
    pki_types::{DnsName, EchConfigListBytes},
    server::ech::{ServerEchConfig, ServerEchKey, generate_ech_config},
};

/// 生成的新 ECH 密钥对与标准分发格式。
#[derive(Clone, Debug)]
pub struct GeneratedEchKeyPair {
    pub config_id: u8,
    pub public_name: String,
    pub maximum_name_length: u8,
    /// 标准 Base64 编码的 `ECHConfigList`（适用于 Mihomo / Xray / Anywhere）。
    pub config_base64: String,
    /// PEM 封装的 `ECH CONFIGS`（适用于 sing-box）。
    pub config_pem: String,
    /// 标准 Base64 编码的 32 字节 X25519 HPKE 私钥。
    pub private_key_base64: String,
}

/// 生成一套标准 X25519 HPKE（AES-128-GCM / ChaCha20-Poly1305 / AES-256-GCM）ECH 密钥对。
pub fn generate_keypair(
    public_name: &str,
    config_id: Option<u8>,
    maximum_name_length: Option<u8>,
) -> Result<GeneratedEchKeyPair> {
    let trimmed = public_name.trim();
    let dns_name = DnsName::try_from(trimmed.to_owned())
        .map_err(|_| anyhow!("ECH public_name 必须是有效 DNS 域名"))?;
    let max_len = maximum_name_length.unwrap_or(64);
    let cid = match config_id {
        Some(id) => id,
        None => {
            let mut byte = [0u8; 1];
            aws_lc_rs::rand::fill(&mut byte).map_err(|_| anyhow!("生成 ECH config_id 失败"))?;
            if byte[0] == 0 { 1 } else { byte[0] }
        }
    };

    let suites = &[
        aws_hpke::DH_KEM_X25519_HKDF_SHA256_AES_128 as &dyn rustls::crypto::hpke::Hpke,
        aws_hpke::DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
        aws_hpke::DH_KEM_X25519_HKDF_SHA256_AES_256,
    ];
    let (config_list, priv_key) = generate_ech_config(cid, dns_name, max_len, suites)
        .map_err(|error| anyhow!("生成 ECH 密钥对失败: {error}"))?;

    let config_base64 = base64::engine::general_purpose::STANDARD.encode(config_list.as_ref());
    let config_pem = format_ech_config_pem(&config_base64);
    let private_key_base64 =
        base64::engine::general_purpose::STANDARD.encode(priv_key.secret_bytes());

    Ok(GeneratedEchKeyPair {
        config_id: cid,
        public_name: trimmed.to_owned(),
        maximum_name_length: max_len,
        config_base64,
        config_pem,
        private_key_base64,
    })
}

/// 将 Base64 `ECHConfigList` 包装为 sing-box 要求的 `ECH CONFIGS` PEM 格式。
pub fn format_ech_config_pem(config_base64: &str) -> String {
    format!("-----BEGIN ECH CONFIGS-----\n{config_base64}\n-----END ECH CONFIGS-----")
}

/// 规范化 `ECHConfigList` 为标准 Base64 字符串（接受裸 Base64 / URL-safe Base64 / PEM）。
pub fn normalize_ech_config_base64(raw: &str) -> Result<String> {
    let bytes = parse_ech_config_list(raw)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// 解析 `ECHConfigList`（支持标准 Base64、URL-safe Base64 或 `BEGIN ECH CONFIGS` PEM）。
pub fn parse_ech_config_list(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("ECH config 不得为空"));
    }
    let b64 = if trimmed.contains("-----BEGIN") {
        let mut body = String::new();
        let mut in_block = false;
        for line in trimmed.lines() {
            let l = line.trim();
            if l.starts_with("-----BEGIN") {
                in_block = true;
                continue;
            }
            if l.starts_with("-----END") {
                in_block = false;
                continue;
            }
            if in_block {
                body.push_str(l);
            }
        }
        body
    } else {
        trimmed
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
    };
    decode_flexible_base64(&b64).ok_or_else(|| anyhow!("ECH config Base64/PEM 解析失败"))
}

/// 解析 HPKE KEM 私钥（支持标准 Base64、URL-safe Base64 或 64 位十六进制）。
pub fn parse_ech_private_key(raw: &str) -> Result<HpkePrivateKey> {
    let trimmed: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if trimmed.is_empty() {
        return Err(anyhow!("ECH private_key 不得为空"));
    }
    let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        decode_hex(&trimmed)?
    } else {
        decode_flexible_base64(&trimmed).ok_or_else(|| anyhow!("ECH private_key 编码无效"))?
    };
    if bytes.is_empty() {
        return Err(anyhow!("ECH private_key 不得为空"));
    }
    Ok(HpkePrivateKey::from(bytes))
}

/// 解析并构造经过密钥匹配自检的服务端 [`ServerEchConfig`]。
pub fn load_server_ech(config: &str, private_key: &str) -> Result<Arc<ServerEchConfig>> {
    load_server_ech_with_previous(config, private_key, &[])
}

/// 解析当前活跃密钥与历史过渡密钥列表（仅对外广播活跃 `config` 作为 `retry_configs`）。
pub fn load_server_ech_with_previous(
    config: &str,
    private_key: &str,
    previous_keys: &[(&str, &str)],
) -> Result<Arc<ServerEchConfig>> {
    let parse_one = |cfg_raw: &str, key_raw: &str| -> Result<ServerEchKey> {
        let config_bytes = parse_ech_config_list(cfg_raw)?;
        let priv_key = parse_ech_private_key(key_raw)?;
        ServerEchKey::new(
            EchConfigListBytes::from(config_bytes),
            priv_key,
            aws_hpke::ALL_SUPPORTED_SUITES,
        )
        .map_err(|error| anyhow!("服务端 ECH 配置无效: {error}"))
    };
    let active = parse_one(config, private_key)?;
    let mut prev = Vec::with_capacity(previous_keys.len());
    for &(cfg_raw, key_raw) in previous_keys {
        prev.push(parse_one(cfg_raw, key_raw)?);
    }
    Ok(Arc::new(ServerEchConfig::with_previous_keys(active, prev)))
}

fn decode_flexible_base64(input: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
    STANDARD
        .decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .ok()
}

fn decode_hex(hex: &str) -> Result<Vec<u8>> {
    let bytes = hex.as_bytes();
    let (chunks, rem) = bytes.as_chunks::<2>();
    if !rem.is_empty() {
        return Err(anyhow!("十六进制长度必须为偶数"));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(anyhow!("包含非法十六进制字符")),
    }
}

#[cfg(test)]
#[path = "ech_tests.rs"]
mod tests;
