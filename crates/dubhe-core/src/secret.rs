use std::fmt;

use serde::{Deserialize, Serialize};

/// 敏感字符串包装类型：序列化透明，但 `Debug` 永不打印明文。
#[derive(Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[REDACTED]")
    }
}
