use std::collections::BTreeMap;
use std::fmt;

use anyhow::{Result, ensure};
use serde::{Deserialize, Deserializer, Serialize, de};

/// XHTTP 上行模式；auto 由服务端接受任一合法请求形状。
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    #[default]
    Auto,
    StreamOne,
    StreamUp,
    PacketUp,
}

/// XHTTP 入站配置；路径与模式为兼容性核心，其余为有界资源参数。
///
/// 反序列化额外接受 Xray 风格的 `extra` 对象，但只映射可由本内核服务端
/// 语义真实承接的字段；映射结果会规范化到下面的顶层字段。`extra` 与顶层
/// 字段出现同一语义时拒绝加载，不做静默覆盖。
#[derive(Clone, Debug, Serialize)]
pub struct Xhttp {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub no_sse_header: bool,
    /// 附加到每个下行响应上的静态头；名称/值在加载时严格校验。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_post_bytes")]
    pub sc_max_each_post_bytes: u32,
    #[serde(default = "default_buffered_posts")]
    pub sc_max_buffered_posts: usize,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x_padding: Option<Padding>,
    /// `stream-up` 服务端向 POST 响应体写入 `'X'` 保活填充的间隔秒数范围。
    /// `0`/`"0-0"` 表示显式禁用并归一化为 `None`；正范围需满足 `1<=from<=to<=3600`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sc_stream_up_server_secs: Option<Range>,
    /// 混淆 padding 模式：请求/响应按 `x_padding_placement` 放置。
    #[serde(default)]
    pub x_padding_obfs_mode: bool,
    #[serde(default = "default_padding_key")]
    pub x_padding_key: String,
    #[serde(default = "default_padding_header")]
    pub x_padding_header: String,
    /// `queryInHeader`（默认）、`cookie`、`header`、`query`。
    #[serde(default = "default_padding_placement")]
    pub x_padding_placement: String,
    /// 目前仅支持 `repeat-x`；`tokenish` 在加载时拒绝。
    #[serde(default = "default_padding_method")]
    pub x_padding_method: String,
    /// 会话标识放置位置：`path`（默认）、`cookie`、`header`、`query`。
    #[serde(default = "default_meta_placement")]
    pub session_id_placement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id_key: Option<String>,
    /// 序号放置位置：`path`（默认）、`cookie`、`header`、`query`。
    #[serde(default = "default_meta_placement")]
    pub seq_placement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq_key: Option<String>,
    /// packet-up 上行数据放置位置：`body`（默认）、`auto`、`cookie`、`header`。
    #[serde(default = "default_uplink_data_placement")]
    pub uplink_data_placement: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_data_key: Option<String>,
    /// HTTP/1.1 与 HTTP/2 服务端请求头上限；0 表示上游默认 8192。
    #[serde(default)]
    pub server_max_header_bytes: u32,
    /// 使用 QUIC/HTTP3 承载而不是 TCP 上的 HTTP/1.1 或 HTTP/2。
    /// QUIC 强制 TLS 1.3，因此必须配置真实证书与私钥。
    #[serde(default)]
    pub h3: bool,
}

/// 允许的 x_padding 长度范围；空填充始终接受。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Padding {
    pub from: usize,
    pub to: usize,
}

/// 秒数范围（如 `sc_stream_up_server_secs`）；JSON 支持整数或 `"from-to"` 字符串。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub from: u32,
    pub to: u32,
}

impl Serialize for Range {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&format!("{}-{}", self.from, self.to))
    }
}

impl<'de> Deserialize<'de> for Range {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = XrayIntRange::deserialize(deserializer)?;
        if raw.from < 0 || raw.to < 0 {
            return Err(de::Error::custom("范围端点不能为负数"));
        }
        Ok(Self {
            from: raw.from as u32,
            to: raw.to as u32,
        })
    }
}

const fn default_post_bytes() -> u32 {
    1_000_000
}
const fn default_buffered_posts() -> usize {
    30
}
const fn default_session_ttl() -> u64 {
    30_000
}
fn default_padding_key() -> String {
    "x_padding".to_owned()
}
fn default_padding_header() -> String {
    "X-Padding".to_owned()
}
fn default_padding_placement() -> String {
    "queryInHeader".to_owned()
}
fn default_padding_method() -> String {
    "repeat-x".to_owned()
}
fn default_meta_placement() -> String {
    "path".to_owned()
}
fn default_uplink_data_placement() -> String {
    "body".to_owned()
}
const fn default_server_max_header_bytes() -> u32 {
    8_192
}

impl Padding {
    pub const DEFAULT: Self = Self {
        from: 100,
        to: 1_000,
    };
    pub fn contains(&self, length: usize) -> bool {
        length == 0 || (self.from..=self.to).contains(&length)
    }
}

impl Xhttp {
    pub fn validate(&self, inbound_index: usize) -> Result<()> {
        validate(self, inbound_index)
    }

    pub fn padding(&self) -> Padding {
        match self.x_padding {
            // Xray 把零范围归一化为默认 100..1000。
            Some(padding) if padding.to > 0 => padding,
            _ => Padding::DEFAULT,
        }
    }

    /// 生效的会话 key；`path` 放置没有 key。
    pub fn session_key(&self) -> Option<&str> {
        placement_key(
            &self.session_id_placement,
            self.session_id_key.as_deref(),
            "x_session",
            "X-Session",
        )
    }

    /// 生效的序号 key；`path` 放置没有 key。
    pub fn seq_key(&self) -> Option<&str> {
        placement_key(
            &self.seq_placement,
            self.seq_key.as_deref(),
            "x_seq",
            "X-Seq",
        )
    }

    /// 生效的上行数据 key；`body` 放置没有 key。
    pub fn uplink_data_key(&self) -> Option<&str> {
        match self.uplink_data_placement.as_str() {
            "body" => None,
            "cookie" => Some(self.uplink_data_key.as_deref().unwrap_or("x_data")),
            _ => Some(self.uplink_data_key.as_deref().unwrap_or("X-Data")),
        }
    }

    /// 服务端请求头上限；0 归一化为上游默认 8192。
    pub fn server_max_header_bytes(&self) -> usize {
        if self.server_max_header_bytes == 0 {
            8_192
        } else {
            self.server_max_header_bytes as usize
        }
    }
}

fn placement_key<'a>(
    placement: &str,
    configured: Option<&'a str>,
    lower: &'a str,
    header: &'a str,
) -> Option<&'a str> {
    match placement {
        "path" => None,
        "cookie" | "query" => Some(configured.unwrap_or(lower)),
        "header" => Some(configured.unwrap_or(header)),
        _ => None,
    }
}

/// 顶层字段的原始形状：保留“是否显式出现”，用于拒绝 `extra` 冲突。
/// `deny_unknown_fields` 维持顶层配置的严格性。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XhttpRaw {
    path: String,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    mode: Option<Mode>,
    #[serde(default)]
    no_sse_header: Option<bool>,
    #[serde(default)]
    headers: Option<BTreeMap<String, String>>,
    #[serde(default)]
    sc_max_each_post_bytes: Option<u32>,
    #[serde(default)]
    sc_max_buffered_posts: Option<usize>,
    #[serde(default)]
    session_ttl_ms: Option<u64>,
    #[serde(default)]
    x_padding: Option<Padding>,
    #[serde(default)]
    sc_stream_up_server_secs: Option<XrayIntRange>,
    #[serde(default)]
    x_padding_obfs_mode: Option<bool>,
    #[serde(default)]
    x_padding_key: Option<String>,
    #[serde(default)]
    x_padding_header: Option<String>,
    #[serde(default)]
    x_padding_placement: Option<String>,
    #[serde(default)]
    x_padding_method: Option<String>,
    #[serde(default)]
    session_id_placement: Option<String>,
    #[serde(default)]
    session_id_key: Option<String>,
    #[serde(default)]
    seq_placement: Option<String>,
    #[serde(default)]
    seq_key: Option<String>,
    #[serde(default)]
    uplink_data_placement: Option<String>,
    #[serde(default)]
    uplink_data_key: Option<String>,
    #[serde(default)]
    server_max_header_bytes: Option<u32>,
    #[serde(default)]
    h3: Option<bool>,
    /// Xray 风格 `extra`；仅接受可安全映射到服务端线格式的子集。
    #[serde(default)]
    extra: Option<XhttpExtra>,
}

impl<'de> Deserialize<'de> for Xhttp {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        XhttpRaw::deserialize(deserializer)?
            .build()
            .map_err(de::Error::custom)
    }
}

impl XhttpRaw {
    fn build(mut self) -> std::result::Result<Xhttp, String> {
        if let Some(extra) = self.extra.take() {
            extra.merge_into(&mut self)?;
        }
        Ok(Xhttp {
            path: self.path,
            host: self.host,
            mode: self.mode.unwrap_or_default(),
            no_sse_header: self.no_sse_header.unwrap_or(false),
            headers: self.headers.unwrap_or_default(),
            sc_max_each_post_bytes: self
                .sc_max_each_post_bytes
                .unwrap_or_else(default_post_bytes),
            sc_max_buffered_posts: self
                .sc_max_buffered_posts
                .unwrap_or_else(default_buffered_posts),
            session_ttl_ms: self.session_ttl_ms.unwrap_or_else(default_session_ttl),
            x_padding: self.x_padding,
            sc_stream_up_server_secs: self
                .sc_stream_up_server_secs
                .map(stream_up_secs_from_xray)
                .transpose()?
                .flatten(),
            x_padding_obfs_mode: self.x_padding_obfs_mode.unwrap_or(false),
            x_padding_key: self.x_padding_key.unwrap_or_else(default_padding_key),
            x_padding_header: self.x_padding_header.unwrap_or_else(default_padding_header),
            x_padding_placement: self
                .x_padding_placement
                .unwrap_or_else(default_padding_placement),
            x_padding_method: self.x_padding_method.unwrap_or_else(default_padding_method),
            session_id_placement: self
                .session_id_placement
                .unwrap_or_else(default_meta_placement),
            session_id_key: self.session_id_key,
            seq_placement: self.seq_placement.unwrap_or_else(default_meta_placement),
            seq_key: self.seq_key,
            uplink_data_placement: self
                .uplink_data_placement
                .unwrap_or_else(default_uplink_data_placement),
            uplink_data_key: self.uplink_data_key,
            server_max_header_bytes: self
                .server_max_header_bytes
                .unwrap_or_else(default_server_max_header_bytes),
            h3: self.h3.unwrap_or(false),
        })
    }
}

fn merge_extra<T, U>(
    top: &mut Option<T>,
    extra: Option<U>,
    name: &str,
    top_name: Option<&str>,
    convert: impl FnOnce(U) -> std::result::Result<T, String>,
) -> std::result::Result<(), String> {
    if let Some(value) = extra {
        if top.is_some() {
            return Err(match top_name {
                Some(top_name) => {
                    format!("xhttp.extra.{name} 与顶层 xhttp.{top_name} 语义冲突，拒绝静默覆盖")
                }
                None => format!("xhttp.extra.{name} 与顶层同义字段冲突，拒绝静默覆盖"),
            });
        }
        *top = Some(convert(value)?);
    }
    Ok(())
}

/// Xray v26.12.22 `SplitHTTPConfig.extra` 的严格子集。
///
/// 可映射字段沿用上游 JSON 名称与值形状；其余已知字段显式声明后拒绝，
/// 未知字段由 `deny_unknown_fields` 拒绝。这里不使用 `flatten`，避免破坏
/// 未知字段诊断。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct XhttpExtra {
    #[serde(rename = "xPaddingBytes")]
    x_padding_bytes: Option<XrayIntRange>,
    #[serde(rename = "scMaxEachPostBytes")]
    sc_max_each_post_bytes: Option<XrayIntRange>,
    #[serde(rename = "scMaxBufferedPosts")]
    sc_max_buffered_posts: Option<i64>,
    #[serde(rename = "noSSEHeader")]
    no_sse_header: Option<bool>,

    // 服务端可真实承接的线格式/行为字段。
    #[serde(rename = "xPaddingObfsMode")]
    x_padding_obfs_mode: Option<bool>,
    #[serde(rename = "xPaddingKey")]
    x_padding_key: Option<String>,
    #[serde(rename = "xPaddingHeader")]
    x_padding_header: Option<String>,
    #[serde(rename = "xPaddingPlacement")]
    x_padding_placement: Option<String>,
    #[serde(rename = "xPaddingMethod")]
    x_padding_method: Option<String>,
    #[serde(rename = "sessionIDPlacement")]
    session_id_placement: Option<String>,
    #[serde(rename = "sessionIDKey")]
    session_id_key: Option<String>,
    #[serde(rename = "seqPlacement")]
    seq_placement: Option<String>,
    #[serde(rename = "seqKey")]
    seq_key: Option<String>,
    #[serde(rename = "uplinkDataPlacement")]
    uplink_data_placement: Option<String>,
    #[serde(rename = "uplinkDataKey")]
    uplink_data_key: Option<String>,
    #[serde(rename = "scStreamUpServerSecs")]
    sc_stream_up_server_secs: Option<XrayIntRange>,
    #[serde(rename = "serverMaxHeaderBytes")]
    server_max_header_bytes: Option<i64>,

    // 以下字段属于客户端请求形状/独立下行/连接复用，或本内核无法等价
    // 承接；全部显式拒绝，绝不静默忽略或假装支持。
    host: Option<serde_json::Value>,
    path: Option<serde_json::Value>,
    mode: Option<serde_json::Value>,
    headers: Option<serde_json::Value>,
    #[serde(rename = "uplinkHTTPMethod")]
    uplink_http_method: Option<serde_json::Value>,
    #[serde(rename = "sessionIDTable")]
    session_id_table: Option<serde_json::Value>,
    #[serde(rename = "sessionIDLength")]
    session_id_length: Option<serde_json::Value>,
    #[serde(rename = "uplinkChunkSize")]
    uplink_chunk_size: Option<serde_json::Value>,
    #[serde(rename = "noGRPCHeader")]
    no_grpc_header: Option<serde_json::Value>,
    #[serde(rename = "scMinPostsIntervalMs")]
    sc_min_posts_interval_ms: Option<serde_json::Value>,
    xmux: Option<serde_json::Value>,
    #[serde(rename = "downloadSettings")]
    download_settings: Option<serde_json::Value>,
    #[serde(rename = "h2Params")]
    h2_params: Option<serde_json::Value>,
    extra: Option<serde_json::Value>,
}

impl XhttpExtra {
    fn merge_into(self, raw: &mut XhttpRaw) -> std::result::Result<(), String> {
        self.reject_unsupported()?;

        merge_extra(
            &mut raw.x_padding,
            self.x_padding_bytes,
            "xPaddingBytes",
            Some("x_padding"),
            padding_from_xray,
        )?;
        merge_extra(
            &mut raw.sc_stream_up_server_secs,
            self.sc_stream_up_server_secs,
            "scStreamUpServerSecs",
            Some("sc_stream_up_server_secs"),
            Ok,
        )?;
        merge_extra(
            &mut raw.sc_max_each_post_bytes,
            self.sc_max_each_post_bytes,
            "scMaxEachPostBytes",
            Some("sc_max_each_post_bytes"),
            post_bytes_from_xray,
        )?;
        merge_extra(
            &mut raw.sc_max_buffered_posts,
            self.sc_max_buffered_posts,
            "scMaxBufferedPosts",
            Some("sc_max_buffered_posts"),
            buffered_posts_from_xray,
        )?;
        merge_extra(
            &mut raw.no_sse_header,
            self.no_sse_header,
            "noSSEHeader",
            Some("no_sse_header"),
            Ok,
        )?;
        merge_extra(
            &mut raw.x_padding_obfs_mode,
            self.x_padding_obfs_mode,
            "xPaddingObfsMode",
            None,
            Ok,
        )?;
        merge_extra(
            &mut raw.x_padding_key,
            self.x_padding_key,
            "xPaddingKey",
            None,
            Ok,
        )?;
        merge_extra(
            &mut raw.x_padding_header,
            self.x_padding_header,
            "xPaddingHeader",
            None,
            Ok,
        )?;
        merge_extra(
            &mut raw.x_padding_placement,
            self.x_padding_placement,
            "xPaddingPlacement",
            None,
            Ok,
        )?;
        merge_extra(
            &mut raw.x_padding_method,
            self.x_padding_method,
            "xPaddingMethod",
            None,
            Ok,
        )?;
        merge_extra(
            &mut raw.session_id_placement,
            self.session_id_placement,
            "sessionIDPlacement",
            None,
            Ok,
        )?;
        merge_extra(
            &mut raw.session_id_key,
            self.session_id_key,
            "sessionIDKey",
            None,
            Ok,
        )?;
        merge_extra(
            &mut raw.seq_placement,
            self.seq_placement,
            "seqPlacement",
            None,
            Ok,
        )?;
        merge_extra(&mut raw.seq_key, self.seq_key, "seqKey", None, Ok)?;
        merge_extra(
            &mut raw.uplink_data_placement,
            self.uplink_data_placement,
            "uplinkDataPlacement",
            None,
            Ok,
        )?;
        merge_extra(
            &mut raw.uplink_data_key,
            self.uplink_data_key,
            "uplinkDataKey",
            None,
            Ok,
        )?;
        merge_extra(
            &mut raw.server_max_header_bytes,
            self.server_max_header_bytes,
            "serverMaxHeaderBytes",
            None,
            server_max_header_from_xray,
        )?;
        Ok(())
    }

    fn reject_unsupported(&self) -> std::result::Result<(), String> {
        if self.download_settings.is_some() {
            return Err(
                "xhttp.extra.downloadSettings 不受支持：这是客户端独立下行连接配置（含独立目标/TLS/路径），入站不支持下行分离配置，出站请使用 transport.download_settings"
                    .into(),
            );
        }
        for (name, present) in [
            ("host", self.host.is_some()),
            ("path", self.path.is_some()),
            ("mode", self.mode.is_some()),
        ] {
            if present {
                return Err(format!(
                    "xhttp.extra.{name} 不受支持：Xray 会用顶层值覆盖 {name}，本实现拒绝在 extra 中重复表达"
                ));
            }
        }
        if self.headers.is_some() {
            return Err(
                "xhttp.extra.headers 不受支持：Xray 的 headers 是客户端请求头语义，本内核入站 headers 是下行响应头，二者不能安全互换"
                    .into(),
            );
        }
        if self.uplink_http_method.is_some() {
            return Err(
                "xhttp.extra.uplinkHTTPMethod 不受支持：这是客户端上行方法配置；服务端按请求形状分类，本内核不把它作为入站配置项"
                    .into(),
            );
        }
        for (name, present) in [
            ("sessionIDTable", self.session_id_table.is_some()),
            ("sessionIDLength", self.session_id_length.is_some()),
        ] {
            if present {
                return Err(format!(
                    "xhttp.extra.{name} 不受支持：只用于客户端生成会话标识，服务端不生成会话 ID"
                ));
            }
        }
        if self.uplink_chunk_size.is_some() {
            return Err(
                "xhttp.extra.uplinkChunkSize 不受支持：只控制客户端把上行数据切分成头/Cookie 块的大小，服务端解码不依赖该值"
                    .into(),
            );
        }
        if self.no_grpc_header.is_some() {
            return Err(
                "xhttp.extra.noGRPCHeader 不受支持：这是客户端请求 Content-Type 形状配置，服务端不校验该头"
                    .into(),
            );
        }
        if self.sc_min_posts_interval_ms.is_some() {
            return Err(
                "xhttp.extra.scMinPostsIntervalMs 不受支持：这是客户端 POST 发送间隔，服务端无对应行为"
                    .into(),
            );
        }
        if self.xmux.is_some() {
            return Err(
                "xhttp.extra.xmux 不受支持：属于客户端连接复用/请求配额参数，服务端无对应行为"
                    .into(),
            );
        }
        if self.h2_params.is_some() {
            return Err(
                "xhttp.extra.h2Params 不受支持：需要等价覆盖 SETTINGS、流控窗口与超时等 HTTP/2 参数，本内核的 h2/h3 承载无法逐项等价映射"
                    .into(),
            );
        }
        if self.extra.is_some() {
            return Err("xhttp.extra.extra 不受支持：拒绝嵌套 extra".into());
        }
        Ok(())
    }
}

/// Xray `Int32Range`：接受整数或 `"from-to"` 字符串，`from > to` 时交换。
/// 与会改变线格式的字段一样，这里只用于可安全映射到本内核的字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct XrayIntRange {
    from: i32,
    to: i32,
}

impl<'de> Deserialize<'de> for XrayIntRange {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RangeVisitor;

        impl<'de> de::Visitor<'de> for RangeVisitor {
            type Value = XrayIntRange;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("整数或形如 \"100-1000\" 的范围字符串")
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> std::result::Result<Self::Value, E> {
                XrayIntRange::new(value, value).map_err(E::custom)
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> std::result::Result<Self::Value, E> {
                let value =
                    i64::try_from(value).map_err(|_| E::custom("xhttp.extra 范围端点超出 i32"))?;
                XrayIntRange::new(value, value).map_err(E::custom)
            }

            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                let (left, right) = parse_xray_range(value).map_err(E::custom)?;
                XrayIntRange::new(left, right).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(RangeVisitor)
    }
}

impl XrayIntRange {
    fn new(left: i64, right: i64) -> std::result::Result<Self, String> {
        let left =
            i32::try_from(left).map_err(|_| "xhttp.extra 范围端点超出 i32 范围".to_owned())?;
        let right =
            i32::try_from(right).map_err(|_| "xhttp.extra 范围端点超出 i32 范围".to_owned())?;
        // 与 Xray 的 ensureOrder 一致：保证 from <= to。
        Ok(Self {
            from: left.min(right),
            to: left.max(right),
        })
    }

    fn is_zero(self) -> bool {
        self.from == 0 && self.to == 0
    }
}

/// 复刻 Xray `ParseRangeString`：支持 `"114"`、`"114-514"`、
/// `"-114-514"`、`"-1919--810"` 与空字符串（0/0）。
fn parse_xray_range(value: &str) -> std::result::Result<(i64, i64), String> {
    if let Ok(single) = value.parse::<i64>() {
        return Ok((single, single));
    }
    if value.is_empty() {
        return Ok((0, 0));
    }
    let (left, right) = if value.starts_with('-') {
        match value.splitn(3, '-').collect::<Vec<_>>().as_slice() {
            [first, second, rest] => (format!("{first}-{second}"), (*rest).to_owned()),
            _ => {
                return Err(format!(
                    "无效的 xhttp.extra 范围字符串 {value:?}，应为整数或 \"from-to\""
                ));
            }
        }
    } else {
        match value.splitn(2, '-').collect::<Vec<_>>().as_slice() {
            [left, right] => ((*left).to_owned(), (*right).to_owned()),
            _ => {
                return Err(format!(
                    "无效的 xhttp.extra 范围字符串 {value:?}，应为整数或 \"from-to\""
                ));
            }
        }
    };
    let left = left
        .parse::<i64>()
        .map_err(|_| format!("无效的 xhttp.extra 范围字符串 {value:?}，应为整数或 \"from-to\""))?;
    let right = right
        .parse::<i64>()
        .map_err(|_| format!("无效的 xhttp.extra 范围字符串 {value:?}，应为整数或 \"from-to\""))?;
    Ok((left, right))
}

fn padding_from_xray(range: XrayIntRange) -> std::result::Result<Padding, String> {
    if range.is_zero() {
        // Xray GetNormalizedXPaddingBytes 对零值返回默认 100..1000。
        return Ok(Padding::DEFAULT);
    }
    if range.from <= 0 || range.to <= 0 {
        return Err(
            "xhttp.extra.xPaddingBytes 不能禁用 padding：from/to 必须为正整数（0 表示默认范围）"
                .into(),
        );
    }
    Ok(Padding {
        from: range.from as usize,
        to: range.to as usize,
    })
}

fn stream_up_secs_from_xray(range: XrayIntRange) -> std::result::Result<Option<Range>, String> {
    if range.is_zero() {
        // 0 或 "0-0" 表示显式禁用 stream-up 服务端保活填充。
        return Ok(None);
    }
    if range.from < 0 || range.to < 0 {
        return Err("scStreamUpServerSecs 不能为负数（0 表示禁用）".into());
    }
    if range.from == 0 {
        return Err("scStreamUpServerSecs 非零范围的 from 必须大于等于 1（0 表示禁用）".into());
    }
    if range.to > 3_600 {
        return Err("scStreamUpServerSecs 不能超过 3600 秒".into());
    }
    Ok(Some(Range {
        from: range.from as u32,
        to: range.to as u32,
    }))
}

fn post_bytes_from_xray(range: XrayIntRange) -> std::result::Result<u32, String> {
    if range.is_zero() {
        // Xray GetNormalizedScMaxEachPostBytes 对零值返回 1,000,000。
        return Ok(default_post_bytes());
    }
    if range.from <= 0 || range.to <= 0 {
        return Err(
            "xhttp.extra.scMaxEachPostBytes 的 from/to 必须为正整数（0 表示默认值）".into(),
        );
    }
    // 与 Xray 服务端 hub.go 一致：单次 POST 上限使用范围的 To。
    Ok(range.to as u32)
}

fn buffered_posts_from_xray(value: i64) -> std::result::Result<usize, String> {
    if value == 0 {
        // Xray GetNormalizedScMaxBufferedPosts 对 0 返回 30。
        return Ok(default_buffered_posts());
    }
    usize::try_from(value)
        .map_err(|_| "xhttp.extra.scMaxBufferedPosts 必须为非负整数（0 表示默认值）".to_owned())
}

fn server_max_header_from_xray(value: i64) -> std::result::Result<u32, String> {
    if value < 0 {
        return Err("xhttp.extra.serverMaxHeaderBytes 不能为负数".into());
    }
    if value == 0 {
        // Xray GetNormalizedServerMaxHeaderBytes 对 <=0 返回 8192。
        return Ok(default_server_max_header_bytes());
    }
    if value > 16 * 1024 * 1024 {
        return Err("xhttp.extra.serverMaxHeaderBytes 不能超过16MiB".into());
    }
    Ok(value as u32)
}

fn valid_path(path: &str) -> bool {
    (1..=1024).contains(&path.len())
        && path.starts_with('/')
        && path
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'#' && byte != b'?')
}

pub(super) fn validate(xhttp: &Xhttp, inbound_index: usize) -> Result<()> {
    ensure!(
        valid_path(&xhttp.path),
        "inbounds[{inbound_index}].xhttp.path 必须是1到1024字节、以/开头的ASCII路径"
    );
    if let Some(host) = &xhttp.host {
        ensure!(
            (1..=255).contains(&host.len()) && host.bytes().all(|b| b.is_ascii_graphic()),
            "inbounds[{inbound_index}].xhttp.host 必须是1到255字节的ASCII主机名"
        );
    }
    ensure!(
        (64..=16 * 1024 * 1024).contains(&xhttp.sc_max_each_post_bytes),
        "inbounds[{inbound_index}].xhttp.sc_max_each_post_bytes 必须在64到16MiB之间"
    );
    ensure!(
        (1..=1024).contains(&xhttp.sc_max_buffered_posts),
        "inbounds[{inbound_index}].xhttp.sc_max_buffered_posts 必须在1到1024之间"
    );
    ensure!(
        (1_000..=600_000).contains(&xhttp.session_ttl_ms),
        "inbounds[{inbound_index}].xhttp.session_ttl_ms 必须在1000到600000之间"
    );
    ensure!(
        xhttp.headers.len() <= 16,
        "inbounds[{inbound_index}].xhttp.headers 最多16项"
    );
    for (name, value) in &xhttp.headers {
        ensure!(
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b':')
                && !name.eq_ignore_ascii_case("content-length")
                && !name.eq_ignore_ascii_case("transfer-encoding")
                && !name.eq_ignore_ascii_case("connection")
                && !name.eq_ignore_ascii_case("host"),
            "inbounds[{inbound_index}].xhttp.headers 名称非法或受保护"
        );
        ensure!(
            value.len() <= 1024 && !value.contains(['\r', '\n']),
            "inbounds[{inbound_index}].xhttp.headers[{name}] 值非法"
        );
    }
    if let Some(padding) = xhttp.x_padding {
        ensure!(
            padding.from <= padding.to && padding.to <= 16_384,
            "inbounds[{inbound_index}].xhttp.x_padding 必须满足 from<=to<=16384"
        );
    }
    if let Some(secs) = xhttp.sc_stream_up_server_secs {
        ensure!(
            secs.from >= 1 && secs.from <= secs.to && secs.to <= 3_600,
            "inbounds[{inbound_index}].xhttp.sc_stream_up_server_secs 必须满足 1<=from<=to<=3600"
        );
    }
    ensure!(
        matches!(
            xhttp.x_padding_placement.as_str(),
            "queryInHeader" | "cookie" | "header" | "query"
        ),
        "inbounds[{inbound_index}].xhttp.x_padding_placement 必须是 queryInHeader/cookie/header/query"
    );
    ensure!(
        valid_name(&xhttp.x_padding_key),
        "inbounds[{inbound_index}].xhttp.x_padding_key 必须是1到64字节的安全ASCII键名"
    );
    if xhttp.x_padding_placement != "query" {
        ensure!(
            valid_header_name(&xhttp.x_padding_header),
            "inbounds[{inbound_index}].xhttp.x_padding_header 必须是安全的HTTP头名称"
        );
    }
    for (name, placement) in [
        ("session_id_placement", xhttp.session_id_placement.as_str()),
        ("seq_placement", xhttp.seq_placement.as_str()),
    ] {
        ensure!(
            matches!(placement, "path" | "cookie" | "header" | "query"),
            "inbounds[{inbound_index}].xhttp.{name} 必须是 path/cookie/header/query"
        );
    }
    ensure!(
        matches!(
            xhttp.uplink_data_placement.as_str(),
            "body" | "auto" | "cookie" | "header"
        ),
        "inbounds[{inbound_index}].xhttp.uplink_data_placement 必须是 body/auto/cookie/header"
    );
    if xhttp.session_id_placement != "path"
        && let Some(key) = xhttp.session_key()
    {
        ensure!(
            valid_placement_key(&xhttp.session_id_placement, key),
            "inbounds[{inbound_index}].xhttp.session_id_key 非法"
        );
    }
    if xhttp.seq_placement != "path"
        && let Some(key) = xhttp.seq_key()
    {
        ensure!(
            valid_placement_key(&xhttp.seq_placement, key),
            "inbounds[{inbound_index}].xhttp.seq_key 非法"
        );
    }
    if xhttp.uplink_data_placement != "body"
        && let Some(key) = xhttp.uplink_data_key()
    {
        let placement = if xhttp.uplink_data_placement == "cookie" {
            "cookie"
        } else {
            "header"
        };
        ensure!(
            valid_placement_key(placement, key),
            "inbounds[{inbound_index}].xhttp.uplink_data_key 非法"
        );
    }
    ensure!(
        xhttp.server_max_header_bytes == 0
            || (128..=16 * 1024 * 1024).contains(&xhttp.server_max_header_bytes),
        "inbounds[{inbound_index}].xhttp.server_max_header_bytes 必须为0（默认8192）或128到16MiB之间"
    );
    ensure!(
        xhttp.x_padding_method == "repeat-x",
        "inbounds[{inbound_index}].xhttp.x_padding_method 目前仅支持 repeat-x；tokenish 需要逐字节复刻 HPACK Huffman 长度表，未实现"
    );
    if xhttp.x_padding_obfs_mode {
        // 混淆模式下客户端必须发送可校验的 padding；不是认证，但缺失即拒绝。
        ensure!(
            xhttp.padding().to > 0,
            "inbounds[{inbound_index}].xhttp.x_padding_obfs_mode 需要非零 padding 范围"
        );
    }
    Ok(())
}

fn valid_name(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_graphic() && !matches!(byte, b'=' | b'&' | b';' | b',' | b'"' | b'#')
        })
}

fn valid_header_name(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && http::header::HeaderName::from_bytes(value.as_bytes()).is_ok()
        && !matches!(
            value.to_ascii_lowercase().as_str(),
            "content-length"
                | "transfer-encoding"
                | "connection"
                | "host"
                | "keep-alive"
                | "proxy-connection"
                | "upgrade"
                | "te"
                | "trailer"
        )
}

fn valid_placement_key(placement: &str, key: &str) -> bool {
    match placement {
        "cookie" | "header" => valid_header_name(key),
        "query" => valid_name(key) && !key.contains('?'),
        _ => false,
    }
}

#[cfg(test)]
#[path = "xhttp_tests.rs"]
mod tests;
