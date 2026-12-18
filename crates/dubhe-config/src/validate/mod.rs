//! 配置校验：跨入口/出站的引用、端口、协议组合与资源上限规则。
//!
//! 只做纯静态检查；证书读取、密钥匹配与监听准备留给运行器。

use super::*;

mod inbound;
mod outbound;
mod route_services;
#[cfg(feature = "shadowsocks")]
pub(super) use inbound::validate_users;

impl Config {
    /// 解析并执行纯静态校验；证书读取、密钥匹配和监听准备由运行器完成。
    pub fn from_json(input: &str) -> Result<Self> {
        let config: Self = serde_json::from_str(input).map_err(sanitize_json_error)?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 2, "version 仅支持版本 2");
        ensure!(!self.inbounds.is_empty(), "inbounds 不得为空");
        ensure!(!self.outbounds.is_empty(), "outbounds 不得为空");
        self.limits.validate()?;
        if let Some(id) = &self.deployment_id {
            ensure!(
                dubhe_core::apply::valid_deployment_id(id),
                "deployment_id 必须是 32 位小写十六进制"
            );
        }
        if let Some(api) = &self.api {
            ensure!(api.listen.ip().is_loopback(), "api.listen 必须是回环地址");
            ensure!(
                api.token_file.is_none() || api.token.is_empty(),
                "api.token 与 api.token_file 只能配置一个"
            );
            match &api.token_file {
                Some(path) => ensure!(!path.as_os_str().is_empty(), "api.token_file 不得为空"),
                None => validate_api_token(&api.token)?,
            }
        }
        self.validate_dns()?;
        let inbound_tags = self.validate_inbounds()?;
        self.validate_sniffing(&inbound_tags)?;
        let (outbound_tags, outbound_by_tag) = self.validate_outbounds()?;
        self.validate_route_and_services(&inbound_tags, &outbound_tags, &outbound_by_tag)?;
        Ok(())
    }
}

impl Limits {
    fn validate(&self) -> Result<()> {
        // 同时满足 Tokio 的平台限制以及 acquire_many 使用的 u32 范围。
        let max_permits = dubhe_core::admission::MAX_SEMAPHORE_PERMITS.min(u32::MAX as usize);
        for (field, value) in [
            ("max_connections", self.max_connections),
            ("max_handshakes", self.max_handshakes),
            // 0 表示不限制，因此单独放行，不进 `(1..=max)` 区间检查。
            ("per_ip_handshakes", self.per_ip_handshakes.max(1)),
            ("max_udp_associations", self.max_udp_associations),
            ("max_udp_targets", self.max_udp_targets),
            ("udp_queue_packets", self.udp_queue_packets),
            ("max_dns_queries", self.max_dns_queries),
        ] {
            ensure!(
                (1..=max_permits).contains(&value),
                "limits.{field} 超出允许的非零资源范围"
            );
        }
        ensure!(
            (1..=1_048_576).contains(&self.max_replay_entries),
            "limits.max_replay_entries 必须在1到1048576之间"
        );
        ensure!(
            (1..=1_048_576).contains(&self.max_vmess_replay_entries),
            "limits.max_vmess_replay_entries 必须在1到1048576之间"
        );
        ensure!(
            (1..=1_048_576).contains(&self.max_reality_replay_entries),
            "limits.max_reality_replay_entries 必须在1到1048576之间"
        );
        // 队列字节预算最多为 1 GiB，载荷上限适用于 IPv4/IPv6 公共 UDP 路径。
        ensure!(
            (1..=(1 << 30).min(max_permits)).contains(&self.udp_queue_bytes),
            "limits.udp_queue_bytes 超出允许的非零字节范围"
        );
        ensure!(
            (1..=65_507).contains(&self.max_udp_payload),
            "limits.max_udp_payload 必须在 1 到 65507 之间"
        );
        ensure!(
            (1..=max_permits).contains(&self.max_grpc_streams),
            "limits.max_grpc_streams 超出允许的非零资源范围"
        );
        ensure!(
            (1..=128).contains(&self.max_grpc_streams_per_connection),
            "limits.max_grpc_streams_per_connection 必须在1到128之间"
        );
        ensure!(
            self.max_grpc_streams_per_connection <= self.max_grpc_streams,
            "limits.max_grpc_streams_per_connection 不得超过 limits.max_grpc_streams"
        );
        ensure!(
            (1..=max_permits).contains(&self.max_xhttp_sessions),
            "limits.max_xhttp_sessions 超出允许的非零资源范围"
        );
        ensure!(
            (1..=(1 << 30).min(max_permits)).contains(&self.xhttp_buffer_bytes),
            "limits.xhttp_buffer_bytes 超出允许的非零字节范围"
        );
        for (field, value) in [
            ("handshake_timeout_ms", self.handshake_timeout_ms),
            ("dial_timeout_ms", self.dial_timeout_ms),
            ("dial_attempt_timeout_ms", self.dial_attempt_timeout_ms),
            ("dns_timeout_ms", self.dns_timeout_ms),
            ("udp_idle_timeout_ms", self.udp_idle_timeout_ms),
            ("shutdown_timeout_ms", self.shutdown_timeout_ms),
            ("stats_interval_ms", self.stats_interval_ms),
        ] {
            ensure!(
                (1..=86_400_000).contains(&value),
                "limits.{field} 必须为非零毫秒数且不超过一天"
            );
        }
        // 0 是显式的「不限制」，与其它非零超时字段不同。
        for (field, value) in [
            ("idle_timeout_ms", self.idle_timeout_ms),
            ("uplink_only_ms", self.uplink_only_ms),
            ("downlink_only_ms", self.downlink_only_ms),
        ] {
            ensure!(
                value <= 86_400_000,
                "limits.{field} 不得超过一天（0 表示不限制）"
            );
        }
        Ok(())
    }
}

fn valid_tag(tag: &str) -> bool {
    // 日志及引用使用简洁标识符，不允许空白、控制字符或转义分隔符。
    !tag.is_empty()
        && tag.len() <= 128
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

/// 后缀片段允许前导点（`.example.com`）与普通域名，其余规则同 `valid_domain`。
fn valid_domain_fragment(value: &str) -> bool {
    let value = value.strip_prefix('.').unwrap_or(value);
    valid_domain(value)
}

fn valid_domain(domain: &str) -> bool {
    // 国际化域名使用 ASCII 编码；仅接受精确匹配，不隐式支持通配符。
    let domain = domain.trim_end_matches('.');
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn sanitize_json_error(error: serde_json::Error) -> anyhow::Error {
    use serde_json::error::Category;

    let reason = match error.classify() {
        Category::Io => "JSON 读取失败",
        Category::Syntax => "JSON 语法错误",
        Category::Eof => "JSON 输入不完整",
        Category::Data => {
            // 原始 Serde 诊断可能含密码、未知键或完整输入值；仅取固定类别。
            let message = error.to_string();
            if message.starts_with("unknown field") {
                "存在未知字段或尚未实现的选项"
            } else if message.starts_with("unknown variant") {
                "协议或枚举类型不受支持"
            } else if message.starts_with("missing field") {
                "缺少必填字段"
            } else if message.starts_with("duplicate field") {
                "字段重复"
            } else if message.starts_with("invalid type") {
                "字段类型不正确"
            } else {
                "字段结构、类型或取值无效"
            }
        }
    };
    // 不保留原始错误链，避免上层使用 Debug 或完整错误链时泄漏输入。
    anyhow!(
        "配置 JSON 错误：{reason}（line {}, column {}）",
        error.line(),
        error.column()
    )
}
