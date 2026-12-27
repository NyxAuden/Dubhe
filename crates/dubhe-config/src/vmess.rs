use std::{collections::HashSet, fmt};

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};

use super::parse_uuid;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VmessUser {
    pub name: String,
    pub uuid: String,
}

impl fmt::Debug for VmessUser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VmessUser")
            .field("name", &self.name)
            .field("uuid", &"[REDACTED]")
            .finish()
    }
}

pub(super) fn validate_users(users: &[VmessUser], inbound_index: usize) -> Result<()> {
    ensure!(
        (1..=1024).contains(&users.len()),
        "inbounds[{inbound_index}].users 数量必须在1到1024之间"
    );
    let mut names = HashSet::new();
    let mut uuids = HashSet::new();
    for (user_index, user) in users.iter().enumerate() {
        ensure!(
            !user.name.is_empty(),
            "inbounds[{inbound_index}].users[{user_index}] 用户名不得为空"
        );
        ensure!(
            names.insert(user.name.as_str()),
            "inbounds[{inbound_index}].users[{user_index}] 用户名重复"
        );
        let uuid = parse_uuid(&user.uuid).ok_or_else(|| {
            anyhow!("inbounds[{inbound_index}].users[{user_index}] UUID 必须为标准 36 字符格式")
        })?;
        ensure!(
            uuids.insert(uuid),
            "inbounds[{inbound_index}].users[{user_index}] UUID 重复"
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "vmess_tests.rs"]
mod tests;
