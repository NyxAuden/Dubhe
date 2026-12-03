use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// 外部地理数据集路径。
///
/// 内核**只读取、不内置、不下载、不校验**用户提供的文件：数据正确性由数据源
/// 负责，本项目不为第三方列表背书。
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeoConfig {
    /// Xray/Mihomo 的 `geosite.dat`（protobuf）；供 `geosite:<code>` 使用。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geosite: Option<PathBuf>,
    /// Xray/Mihomo 的 `geoip.dat`（protobuf）；供 `geoip:<code>` 使用。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geoip: Option<PathBuf>,
    /// MaxMind `mmdb` 数据库；供 `mmdb:<code>` 使用。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mmdb: Option<PathBuf>,
    /// sing-box rule-set source JSON（非 SRS 二进制）；供 `rule_set:<tag>` 使用。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_sets: Vec<RuleSetSource>,
}

/// 一个 sing-box rule-set source JSON 文件。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetSource {
    pub tag: String,
    pub path: PathBuf,
}

/// 识别 `geosite:` / `geoip:` / `mmdb:` / `rule_set:` 引用并返回非空 code。
pub fn code_of(value: &str) -> Option<&str> {
    let code = value
        .strip_prefix("geosite:")
        .or_else(|| value.strip_prefix("rule_set:"))
        .or_else(|| value.strip_prefix("geoip:"))
        .or_else(|| value.strip_prefix("mmdb:"))?;
    (!code.is_empty()).then_some(code)
}
