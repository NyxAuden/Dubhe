//! REALITY 配置类型由 `dubhe-tls` 定义，此处重导出并保留完整 `Config` 级校验测试。
pub use dubhe_tls::config::{PreparedReality, Reality, RealityTarget};

#[cfg(test)]
#[path = "reality_tests.rs"]
mod tests;
