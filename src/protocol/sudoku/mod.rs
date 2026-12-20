//! Sudoku 协议模块（4×4 数独低熵/ASCII 隐写 + KIP + AEAD 记录层 + HTTPMask + UoT + Multiplex）。

use std::{sync::Arc, time::Duration};

use anyhow::Result;

use crate::config::{Fallback, SudokuInbound, User};

pub(crate) mod client;
pub(crate) mod codec;
pub(crate) mod ed25519;
pub(crate) mod grid_rng;
pub(crate) mod httpmask;
pub(crate) mod kip;
pub(crate) mod record;
pub(crate) mod server;
pub(crate) mod session;
pub(crate) mod table;

pub(crate) use client::SudokuDriver;
pub(crate) use ed25519::{
    canonical_aead_seed, generate_master_key, hex_encode, kip_user_hash, recover_public_key,
    split_private_key,
};

/// 为 CLI `dubhe sudoku-keygen` 生成 Ed25519 master / public / split 密钥（JSON 对象字段）。
pub fn keygen(split_from: Option<&str>) -> Result<serde_json::Value> {
    if let Some(master_hex) = split_from {
        let raw = ed25519::hex_decode(master_hex.trim())
            .ok_or_else(|| anyhow::anyhow!("--split-from 必须是合法十六进制字符串"))?;
        anyhow::ensure!(
            raw.len() == 32,
            "--split-from 必须是 32 字节（64 位 hex）master scalar"
        );
        let bytes: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow::anyhow!("--split-from 长度无效"))?;
        let scalar = ed25519::Scalar::from_canonical_bytes(&bytes)
            .ok_or_else(|| anyhow::anyhow!("--split-from 不是合法的规范标量"))?;
        let split_key = split_private_key(&scalar)?;
        let public_key = hex_encode(&recover_public_key(master_hex.trim())?.compress());
        let user_hash = hex_encode(&kip_user_hash(&split_key));
        Ok(serde_json::json!({
            "public_key": public_key,
            "split_key": split_key,
            "user_hash": user_hash,
        }))
    } else {
        let kp = generate_master_key()?;
        let master_key = hex_encode(&kp.private.to_bytes());
        let public_key = hex_encode(&kp.public.compress());
        let split_key = split_private_key(&kp.private)?;
        let user_hash = hex_encode(&kip_user_hash(&split_key));
        Ok(serde_json::json!({
            "master_key": master_key,
            "public_key": public_key,
            "split_key": split_key,
            "user_hash": user_hash,
        }))
    }
}
use httpmask::{TunnelMode, TunnelServer};
use kip::{HandshakeParams, ReplayCache};
use record::AeadMethod;
use table::{Table, build_server_tables};

/// 预编译的 Sudoku 多用户表项（支持热重载零停机吊销）。
#[derive(Clone, Debug)]
pub(crate) struct PreparedUser {
    pub(crate) name: String,
    pub(crate) user_hash: [u8; 8],
}

/// 解析 `user.password` 为 8 字节 `user_hash`：
/// - 若是恰好 16 位合法 hex，直接作为 `user_hash`；
/// - 否则调用 `kip_user_hash`（合法 hex 哈希解码后字节，非 hex 哈希 UTF-8 字节）。
pub(crate) fn prepare_users(users: &[User]) -> Vec<PreparedUser> {
    users
        .iter()
        .map(|user| {
            let trimmed = user.password.trim();
            let user_hash = if trimmed.len() == 16
                && let Some(bytes) = ed25519::hex_decode(trimmed)
                && bytes.len() == 8
            {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&bytes);
                arr
            } else {
                kip_user_hash(trimmed)
            };
            PreparedUser {
                name: user.name.clone(),
                user_hash,
            }
        })
        .collect()
}

/// 入站级共享运行态（跨 TCP 连接共享 `tables`、`ReplayCache` 与 `TunnelServer`）。
pub(crate) struct PreparedInbound {
    pub(crate) tag: String,
    pub(crate) params: HandshakeParams,
    pub(crate) tables: Vec<Arc<Table>>,
    pub(crate) replay: ReplayCache,
    pub(crate) users: Vec<PreparedUser>,
    pub(crate) handshake_timeout: Duration,
    pub(crate) legacy_httpmask: bool,
    pub(crate) tunnel_server: Option<Arc<TunnelServer>>,
    pub(crate) fallbacks: Vec<Fallback>,
}

impl PreparedInbound {
    pub(crate) fn from_config_with_lifecycle(
        tag: &str,
        cfg: &SudokuInbound,
        shutdown: tokio_util::sync::CancellationToken,
        children: Option<crate::forward::TaskTracker>,
    ) -> Result<Self> {
        let seed = canonical_aead_seed(&cfg.key.0);
        let method = AeadMethod::parse(&cfg.aead_method)?;
        let tables = build_server_tables(
            &seed,
            &cfg.table_type,
            cfg.custom_table.as_deref(),
            &cfg.custom_tables,
        )?;
        let params = HandshakeParams {
            seed: seed.clone(),
            method,
            padding_min: cfg.padding_min,
            padding_max: cfg.padding_max,
            pure_downlink: cfg.enable_pure_downlink,
        };
        let replay = ReplayCache::new();
        let users = prepare_users(&cfg.users);
        let handshake_timeout = Duration::from_secs(cfg.handshake_timeout_secs.unwrap_or(5));
        let (disable, mode, path_root) = match &cfg.httpmask {
            Some(hm) => (
                hm.disable,
                TunnelMode::parse(&hm.mode),
                hm.path_root.clone().unwrap_or_default(),
            ),
            None => (false, TunnelMode::Legacy, String::new()),
        };
        let legacy_httpmask = !disable && mode == TunnelMode::Legacy;
        let tunnel_server = if !disable && mode.uses_http_tunnel() {
            Some(Arc::new(TunnelServer::new_with_lifecycle(
                mode,
                path_root,
                seed,
                params.clone(),
                tables.clone(),
                replay.clone(),
                !cfg.fallbacks.is_empty(),
                shutdown,
                children,
                httpmask::DEFAULT_MAX_SESSIONS,
            )))
        } else {
            None
        };
        Ok(Self {
            tag: tag.to_owned(),
            params,
            tables,
            replay,
            users,
            handshake_timeout,
            legacy_httpmask,
            tunnel_server,
            fallbacks: cfg.fallbacks.clone(),
        })
    }
}
