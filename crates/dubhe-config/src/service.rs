//! 顶层后台服务（`services`）正交配置模型。
//!
//! 后台服务没有入站监听语义，也不属于路由出站；当前包含 `nw3_egress` 与
//! `reverse_bridge`，统一使用 `{ "type", "tag", ...spec }` 信封结构。

use std::fmt;

use serde::{Deserialize, Serialize, de, ser};
use serde_json::{Map, Value};

use super::default_true;
use super::inbound::{deserialize_unique_object, parse_spec, take_required};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceKind {
    Nw3Egress,
    ReverseBridge,
}

impl ServiceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nw3Egress => "nw3_egress",
            Self::ReverseBridge => "reverse_bridge",
        }
    }
}

/// 后台服务统一信封：`type` + `tag` + 强类型服务 spec。
#[derive(Clone)]
pub struct Service {
    pub tag: String,
    pub spec: ServiceSpec,
}

impl Service {
    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub const fn kind(&self) -> ServiceKind {
        self.spec.kind()
    }
}

impl fmt::Debug for Service {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Service")
            .field("type", &self.kind().as_str())
            .field("tag", &self.tag)
            .field("spec", &self.spec)
            .finish()
    }
}

#[derive(Clone, Debug)]
pub enum ServiceSpec {
    Nw3Egress(Nw3EgressService),
    ReverseBridge(ReverseBridgeService),
}

impl ServiceSpec {
    pub const fn kind(&self) -> ServiceKind {
        match self {
            Self::Nw3Egress(_) => ServiceKind::Nw3Egress,
            Self::ReverseBridge(_) => ServiceKind::ReverseBridge,
        }
    }
}

/// NW3 Egress 独立出口服务配置。
///
/// 出口服务不读取本内核的 route/outbounds，也不计入本内核统计；它把 Portal
/// 分配的目标连接直接拨出，与 NW3 Portal 入站的既有边界一致。
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Nw3EgressService {
    /// 远端 Portal 端点。支持 `host:port`、`host/tcp:port`、`host/udp:port`；
    /// 省略路径时使用 QUIC（与 Nowhere CLI 一致）。
    pub endpoint: String,
    /// 32 个小写十六进制字符的共享密钥。
    pub key: String,
    /// TLS 校验名；`none` 关闭 SNI。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// 证书 SHA-256 指纹；`none` 交回系统 CA 校验。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// Morph 线格式伪装；默认开启，必须与 Portal 一致。
    #[serde(default = "default_true")]
    pub morph: bool,
    /// Morph 掩码级别（`core` 或 `full`）；省略时使用 Nowhere 3.6 默认值（`core`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade: Option<crate::Nw3MorphGrade>,
    /// Morph 流密码（`aes` 或 `chacha`）；省略时使用 Nowhere 3.6 默认值（`aes`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<crate::Nw3MorphCipher>,
    /// 出站源地址绑定：`auto` 或具体 IP。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial: Option<String>,
    /// 仅 IPv4 源地址；与 `dial`/`dial6` 互斥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial4: Option<String>,
    /// 仅 IPv6 源地址；与 `dial`/`dial4` 互斥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dial6: Option<String>,
    /// 源到目标限速（Mbps）；0 或省略表示不限制。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<u32>,
    /// 目标到源限速（Mbps）；0 或省略表示不限制。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etar: Option<u32>,
}

impl fmt::Debug for Nw3EgressService {
    /// `key` 是出口共享密钥，诊断输出里必须脱敏。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Nw3EgressService")
            .field("endpoint", &self.endpoint)
            .field("key", &"<redacted>")
            .field("sni", &self.sni)
            .field("pin", &self.pin)
            .field("morph", &self.morph)
            .field("grade", &self.grade)
            .field("cipher", &self.cipher)
            .field("dial", &self.dial)
            .field("dial4", &self.dial4)
            .field("dial6", &self.dial6)
            .field("rate", &self.rate)
            .field("etar", &self.etar)
            .finish()
    }
}

/// 反向 Mux Bridge 服务：引用一个已配置的 VLESS 出站作为到 Portal 的连接。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReverseBridgeService {
    /// 已配置的 `vless` 出站 tag；其 endpoint/TLS/transport/flow 全部复用。
    pub outbound: String,
    /// 断线重连间隔（毫秒），默认 5000。
    #[serde(default = "default_bridge_reconnect_ms")]
    pub reconnect_ms: u64,
}

const fn default_bridge_reconnect_ms() -> u64 {
    5_000
}

const KNOWN_SERVICE_TYPES: &[&str] = &["nw3_egress", "reverse_bridge"];

impl<'de> Deserialize<'de> for Service {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        let mut map = deserialize_unique_object(deserializer)?;
        let kind: String = take_required(&mut map, "type")?;
        let tag: String = take_required(&mut map, "tag")?;
        let spec = match kind.as_str() {
            "nw3_egress" => ServiceSpec::Nw3Egress(parse_spec(map)?),
            "reverse_bridge" => ServiceSpec::ReverseBridge(parse_spec(map)?),
            other => return Err(de::Error::unknown_variant(other, KNOWN_SERVICE_TYPES)),
        };
        Ok(Self { tag, spec })
    }
}

impl Serialize for Service {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        let spec_value = match &self.spec {
            ServiceSpec::Nw3Egress(v) => serde_json::to_value(v),
            ServiceSpec::ReverseBridge(v) => serde_json::to_value(v),
        }
        .map_err(ser::Error::custom)?;
        let mut map = Map::new();
        map.insert("type".into(), Value::String(self.kind().as_str().into()));
        map.insert("tag".into(), Value::String(self.tag.clone()));
        if let Value::Object(fields) = spec_value {
            for (key, value) in fields {
                map.insert(key, value);
            }
        }
        map.serialize(serializer)
    }
}
