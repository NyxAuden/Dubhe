//! TUIC v5 的现代 QUIC 能力策略。
//!
//! 本模块只承载**可在 TUIC 模块内独立完成**的 QUIC/TLS 配置决策，不实现任何
//! 线协议、密码学或 UDP 封装：
//!
//! - [`CongestionControl`]：映射到 quinn 自带的 Cubic/NewReno/BBR 控制器；
//! - [`ZeroRtt`]：服务端是否接受 TLS 1.3 0-RTT 早期数据，以及对应的
//!   `max_early_data_size`（QUIC 只允许 0 或 `u32::MAX`）。
//!
//! # 0-RTT 语义与重放风险
//!
//! TUIC v5 的身份认证仍然只在 QUIC 连接建立后通过 TLS exporter 派生 token 完成；
//! 0-RTT 不会绕过认证、版本检查或失败关闭：
//!
//! - 认证流在握手完成前无法调用 exporter（rustls 的 QUIC exporter 依赖握手中
//!   派生的密钥），因此服务端统一在握手完成后读取早期流；
//! - 未认证的连接不会处理 Connect/Packet/Dissociate，认证失败/超时、版本不为 5、
//!   数据报格式错误都会关闭整条连接；
//! - rustls 的 0-RTT 只支持**有状态会话存储**（`session_storage`，默认内存缓存），
//!   并在接受 PSK 时用 `take` 消费票据，因此同一票据在单实例内只能使用一次。
//!   这构成 TLS 层的票据重放防线。
//!
//! 但仍必须明确：TLS 1.3 0-RTT 数据在协议上**天生可被重放**。如果部署方把会话
//! 存储替换为可复制/共享且不消费票据的实现，或在票据被消费前录制并重放整个
//! 0-RTT flight，非幂等的 TCP Connect/UDP Packet 仍可能被执行。默认关闭 0-RTT；
//! 只有明确接受该风险时才应启用。`udp_over_stream` 是已舍弃的旧封装，本模块
//! 与 TUIC 服务端都不实现它。
//!
//! 会话票据、PSK、exporter 均由 rustls/quinn 真实实现，本模块不生成或伪造任何
//! QUIC 报文或密钥。

use std::{io, sync::Arc};

use quinn::TransportConfig;
use quinn_proto::congestion::{BbrConfig, BbrProfile};

/// QUIC 拥塞控制算法。
///
/// 三种算法都由当前锁定的 quinn-proto 0.11.19 真实提供：
/// `quinn::congestion::{CubicConfig, NewRenoConfig, BbrConfig}`。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum CongestionControl {
    /// quinn 默认算法。
    #[default]
    Cubic,
    NewReno,
    Bbr(BbrProfile),
}

impl CongestionControl {
    /// 解析配置文本。接受上游常见的下划线与连字符写法。
    #[cfg(test)]
    pub(crate) fn parse(value: &str) -> io::Result<Self> {
        Self::parse_with_profile(value, None)
    }

    /// 解析拥塞控制算法及可选 `bbr_profile` 档位（`conservative`/`standard`/`aggressive`）。
    pub(crate) fn parse_with_profile(value: &str, bbr_profile: Option<&str>) -> io::Result<Self> {
        let algorithm = match value {
            "cubic" => Self::Cubic,
            "new_reno" | "new-reno" => Self::NewReno,
            "bbr" => {
                let profile = match bbr_profile {
                    None | Some("standard") => BbrProfile::Standard,
                    Some("conservative") => BbrProfile::Conservative,
                    Some("aggressive") => BbrProfile::Aggressive,
                    Some(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "TUIC bbr_profile 无效（仅支持 conservative/standard/aggressive）",
                        ));
                    }
                };
                return Ok(Self::Bbr(profile));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "TUIC 拥塞控制算法无效（仅支持 cubic/new_reno/bbr）",
                ));
            }
        };
        if bbr_profile.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC bbr_profile 仅在 congestion_control=bbr 时生效",
            ));
        }
        Ok(algorithm)
    }

    #[cfg(test)]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::NewReno => "new_reno",
            Self::Bbr(_) => "bbr",
        }
    }

    /// 把算法写入 quinn 传输配置。显式设置 Cubic 也能避免依赖 quinn 的默认值。
    pub(crate) fn apply(self, transport: &mut TransportConfig) {
        match self {
            Self::Cubic => transport
                .congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default())),
            Self::NewReno => transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            )),
            Self::Bbr(profile) => {
                let mut config = BbrConfig::default();
                config.profile(profile);
                transport.congestion_controller_factory(Arc::new(config))
            }
        };
    }
}

/// 服务端 0-RTT 早期数据策略。
///
/// `Disabled` 是默认值：TLS 层设置 `max_early_data_size = 0`，客户端即使缓存了
/// 票据也无法发送早期数据。`Enabled` 设置 `u32::MAX`（QUIC 允许的唯一非零值），
/// 由 rustls 的有状态票据存储与单次 `take` 消费提供 TLS 层重放防护。
///
/// 注意：0-RTT 只减少客户端等待握手的时间，不改变 TUIC 的认证顺序。服务端仍在
/// 握手完成后校验 UUID 与 exporter token；早期数据不会让未认证连接获得转发能力。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ZeroRtt {
    #[default]
    Disabled,
    Enabled,
}

impl ZeroRtt {
    /// 解析配置文本；同时接受 JSON 布尔语义的 `true`/`false`。
    #[cfg(test)]
    pub(crate) fn parse(value: &str) -> io::Result<Self> {
        match value {
            "false" | "disabled" | "off" => Ok(Self::Disabled),
            "true" | "enabled" | "on" => Ok(Self::Enabled),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUIC 0-RTT 配置无效（仅支持 true/false）",
            )),
        }
    }

    pub(crate) fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }

    /// rustls/QUIC 的合法取值：0 或 `u32::MAX`，其他值会被 `QuicServerConfig`
    /// 或 rustls 的 QUIC 校验拒绝。
    pub(crate) fn max_early_data_size(self) -> u32 {
        match self {
            Self::Disabled => 0,
            Self::Enabled => u32::MAX,
        }
    }
}

#[cfg(test)]
#[path = "modern_tests.rs"]
mod tests;
