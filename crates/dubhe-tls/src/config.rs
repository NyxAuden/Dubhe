//! REALITY 的严格配置与纯本地密钥导入；此模块不执行 DNS 或网络 IO。
use std::{collections::HashSet, fmt, net::IpAddr};

use anyhow::{Result, anyhow, ensure};
use aws_lc_rs::agreement::{PrivateKey, X25519};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use dubhe_core::secret::Secret;
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RealityTarget {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Reality {
    pub target: RealityTarget,
    pub private_key: Secret,
    pub server_names: Vec<String>,
    pub short_ids: Vec<Secret>,
    #[serde(default = "default_window")]
    pub max_time_diff_ms: u64,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub min_client_version: Option<[u8; 3]>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_client_version: Option<[u8; 3]>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub mldsa65_seed: Option<Secret>,
    #[serde(default = "default_idle")]
    pub fallback_idle_timeout_ms: u64,
    #[serde(default = "default_duration")]
    pub fallback_max_duration_ms: u64,
    /// 严格限制未认证回落的 SNI 必须在 `server_names` 白名单内（防任意 SNI 盲转偷流量与回源暴露）。
    #[serde(default)]
    pub strict_fallback_sni: bool,
}

const fn default_window() -> u64 {
    120_000
}
const fn default_idle() -> u64 {
    10_000
}
const fn default_duration() -> u64 {
    60_000
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

// 不派生 Debug，防止把导入密钥、shortID 或种子带入上层日志。
pub struct PreparedReality {
    pub static_private: PrivateKey,
    pub public_key: [u8; 32],
    pub short_ids: Vec<[u8; 8]>,
    pub mldsa65_seed: Option<[u8; 32]>,
}

fn decode_key(value: &str) -> Result<[u8; 32]> {
    ensure!(value.len() == 43, "REALITY 密钥编码或长度无效");
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| anyhow!("REALITY 密钥编码或长度无效"))?;
    ensure!(
        URL_SAFE_NO_PAD.encode(&decoded) == value,
        "REALITY 密钥编码或长度无效"
    );
    decoded
        .try_into()
        .map_err(|_| anyhow!("REALITY 密钥编码或长度无效"))
}

fn dns_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.is_ascii()
        && value
            .strip_suffix('.')
            .unwrap_or(value)
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
}

fn short_id(value: &str) -> Result<[u8; 8]> {
    ensure!(
        value.len() <= 16 && value.len().is_multiple_of(2),
        "REALITY short_ids 格式无效"
    );
    let mut decoded = [0; 8];
    for (slot, pair) in decoded.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        let hex = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        *slot = (hex(pair[0]).ok_or_else(|| anyhow!("REALITY short_ids 格式无效"))? << 4)
            | hex(pair[1]).ok_or_else(|| anyhow!("REALITY short_ids 格式无效"))?;
    }
    Ok(decoded)
}

impl Reality {
    pub fn prepare(&self) -> Result<PreparedReality> {
        ensure!(self.target.port != 0, "REALITY target.port 必须非零");
        ensure!(
            self.target.host.parse::<IpAddr>().is_ok() || dns_name(&self.target.host),
            "REALITY target.host 必须为 IP 或 ASCII 域名"
        );
        ensure!(
            (1..=64).contains(&self.server_names.len()),
            "REALITY server_names 数量必须在1到64之间"
        );
        let mut names = HashSet::new();
        for name in &self.server_names {
            ensure!(
                dns_name(name) && name.parse::<IpAddr>().is_err(),
                "REALITY server_names 必须为 ASCII DNS 名"
            );
            ensure!(names.insert(name), "REALITY server_names 重复");
        }
        ensure!(
            (1..=256).contains(&self.short_ids.len()),
            "REALITY short_ids 数量必须在1到256之间"
        );
        let mut unique_ids = HashSet::new();
        let mut short_ids = Vec::with_capacity(self.short_ids.len());
        for value in &self.short_ids {
            let id = short_id(&value.0)?;
            ensure!(unique_ids.insert(id), "REALITY short_ids 规范化后重复");
            short_ids.push(id);
        }
        ensure!(
            (1..=600_000).contains(&self.max_time_diff_ms),
            "REALITY max_time_diff_ms 必须在1到600000之间"
        );
        ensure!(
            (1..=60_000).contains(&self.fallback_idle_timeout_ms),
            "REALITY fallback_idle_timeout_ms 必须在1到60000之间"
        );
        ensure!(
            (1..=300_000).contains(&self.fallback_max_duration_ms)
                && self.fallback_max_duration_ms >= self.fallback_idle_timeout_ms,
            "REALITY fallback_max_duration_ms 必须不小于 idle 且在1到300000之间"
        );
        if let (Some(min), Some(max)) = (self.min_client_version, self.max_client_version) {
            ensure!(min <= max, "REALITY 客户端版本上下界顺序错误");
        }
        let private = decode_key(&self.private_key.0)?;
        ensure!(private != [0; 32], "REALITY 静态私钥无效");
        let static_private = PrivateKey::from_private_key(&X25519, &private)
            .map_err(|_| anyhow!("REALITY 静态私钥导入失败"))?;
        let public_key = static_private
            .compute_public_key()
            .map_err(|_| anyhow!("REALITY 静态公钥派生失败"))?
            .as_ref()
            .try_into()
            .map_err(|_| anyhow!("REALITY 静态公钥长度无效"))?;
        let mldsa65_seed = self
            .mldsa65_seed
            .as_ref()
            .map(|value| decode_key(&value.0))
            .transpose()?;
        Ok(PreparedReality {
            static_private,
            public_key,
            short_ids,
            mldsa65_seed,
        })
    }
}

/// REALITY 出站参数；公钥与 shortId 来自 Portal 服务端配置。
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutboundReality {
    /// 服务端静态 X25519 公钥（base64，URL-safe 或标准字母表）。
    pub public_key: String,
    /// 8 字节以内十六进制 shortId；空表示未配置。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub short_id: String,
    /// SNI 与 REALITY serverName；必须是 DNS 名，不能是 IP。
    pub server_name: String,
    /// 客户端版本三元组，例如 `26.12.22`；缺省使用当前固定基线。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// 可选的 ML-DSA-65 服务端临时证书公钥（base64）；启用后校验证书
    /// 第一个扩展对 raw ClientHello/ServerHello 的签名。
    #[serde(
        rename = "mldsa65Verify",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub mldsa65_verify: Option<String>,
}

/// 默认 REALITY 客户端版本三元组。
pub const DEFAULT_OUTBOUND_REALITY_VERSION: [u8; 3] = [26, 12, 22];

/// 经过完整静态校验与解码的 REALITY 出站参数。
/// 不派生 Debug，防止把公钥、shortId 或 ML-DSA 公钥带入日志。
pub struct ParsedOutboundReality {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: rustls::pki_types::ServerName<'static>,
    pub version: [u8; 3],
    pub mldsa65_public_key: Option<Vec<u8>>,
}

fn decode_reality_base64(value: &str) -> std::result::Result<Vec<u8>, ()> {
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .or_else(|_| URL_SAFE_NO_PAD.decode(value))
        .map_err(|_| ())
}

impl OutboundReality {
    /// 统一校验并解码出站 REALITY 配置（单源真值）。
    pub fn parse_verified(&self) -> Result<ParsedOutboundReality> {
        let public_key: [u8; 32] = decode_reality_base64(&self.public_key)
            .map_err(|()| anyhow!("REALITY public_key 必须是 32 字节 base64"))?
            .try_into()
            .map_err(|_| anyhow!("REALITY public_key 必须是 32 字节 base64"))?;
        ensure!(public_key != [0u8; 32], "REALITY public_key 不能为全零公钥");
        ensure!(
            self.short_id.len() <= 16 && self.short_id.len().is_multiple_of(2),
            "REALITY short_id 必须是最多16个偶数位十六进制字符"
        );
        let short_bytes = dubhe_core::util::decode_hex(&self.short_id)
            .ok_or_else(|| anyhow!("REALITY short_id 无效"))?;
        let mut short_id = [0u8; 8];
        short_id[..short_bytes.len()].copy_from_slice(&short_bytes);
        ensure!(
            !self.server_name.is_empty()
                && self.server_name.len() <= 253
                && self.server_name.is_ascii()
                && self.server_name.parse::<IpAddr>().is_err()
                && !self.server_name.chars().any(char::is_whitespace),
            "REALITY server_name 必须是 DNS 名"
        );
        let server_name = rustls::pki_types::ServerName::try_from(self.server_name.clone())
            .map_err(|_| anyhow!("REALITY server_name 无效"))?;
        ensure!(
            !matches!(server_name, rustls::pki_types::ServerName::IpAddress(_)),
            "REALITY server_name 必须是 DNS 名"
        );
        let version = match &self.version {
            None => DEFAULT_OUTBOUND_REALITY_VERSION,
            Some(version) => {
                let parts: Vec<_> = version.split('.').collect();
                ensure!(parts.len() == 3, "REALITY version 必须是三段十进制版本");
                let mut out = [0u8; 3];
                for (slot, part) in out.iter_mut().zip(parts) {
                    ensure!(
                        !part.is_empty()
                            && part.len() <= 3
                            && part.bytes().all(|byte| byte.is_ascii_digit()),
                        "REALITY version 必须是三段十进制版本"
                    );
                    *slot = part
                        .parse::<u8>()
                        .map_err(|_| anyhow!("REALITY version 段越界"))?;
                }
                out
            }
        };
        let mldsa65_public_key = self
            .mldsa65_verify
            .as_deref()
            .map(|value| {
                let decoded = decode_reality_base64(value)
                    .map_err(|()| anyhow!("REALITY mldsa65Verify 必须是 base64"))?;
                ensure!(
                    decoded.len() == 1952,
                    "REALITY mldsa65Verify 必须是1952字节 ML-DSA-65 公钥"
                );
                Ok(decoded)
            })
            .transpose()?;
        Ok(ParsedOutboundReality {
            public_key,
            short_id,
            server_name,
            version,
            mldsa65_public_key,
        })
    }
}

impl fmt::Debug for OutboundReality {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundReality")
            .field("public_key", &"[REDACTED]")
            .field("short_id", &"[REDACTED]")
            .field("server_name", &self.server_name)
            .field("version", &self.version)
            .field(
                "mldsa65_verify",
                &self.mldsa65_verify.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_reality_rejects_all_zero_public_key() {
        let zero_std = base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
        let zero_url = URL_SAFE_NO_PAD.encode([0u8; 32]);
        for key in [zero_std, zero_url] {
            let reality = OutboundReality {
                public_key: key,
                short_id: String::new(),
                server_name: "example.com".to_owned(),
                version: None,
                mldsa65_verify: None,
            };
            assert!(reality.parse_verified().is_err());
        }

        let valid = OutboundReality {
            public_key: URL_SAFE_NO_PAD.encode([1u8; 32]),
            short_id: String::new(),
            server_name: "example.com".to_owned(),
            version: None,
            mldsa65_verify: None,
        };
        assert!(valid.parse_verified().is_ok());
    }
}
