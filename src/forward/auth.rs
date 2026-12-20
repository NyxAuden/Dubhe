//! 入站多用户热重载认证快照与凭据变更差异计算。
//!
//! 所有支持多用户的入站均在此预计算认证结构（UUID/SHA-224/SHA-256/AEAD-2022/HMAC），
//! 通过 [`SharedAuth`] 跨热重载原子替换；既有重放池（VMess / Shadowsocks）在重载间保留，
//! 并通过 [`InboundAuthRegistry::diff_disconnected`] 精确识别被删除或凭据轮换的用户，
//! 供热重载句柄即时断开其存量活跃会话。

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use sha2::{Digest, Sha256};

use crate::config::{Config, InboundSpec, User};

#[cfg(feature = "vmess")]
use crate::config::InboundTransport;
#[cfg(feature = "shadowsocks")]
use crate::protocol::shadowsocks;
#[cfg(feature = "snell")]
use crate::protocol::snell;
#[cfg(feature = "sudoku")]
use crate::protocol::sudoku;
#[cfg(feature = "trojan")]
use crate::protocol::trojan;
#[cfg(feature = "vless")]
use crate::protocol::vless;
#[cfg(feature = "vmess")]
use crate::protocol::vmess;
#[cfg(feature = "anytls")]
use crate::transport::anytls;
#[cfg(feature = "hysteria2")]
use crate::transport::hysteria2;
#[cfg(feature = "shadowtls")]
use crate::transport::shadowtls;
#[cfg(feature = "tuic")]
use crate::transport::tuic;

fn digest_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

fn record_basic_users(
    fingerprints: &mut HashMap<String, HashMap<String, [u8; 32]>>,
    tag: &str,
    prefix: &[u8],
    users: &[User],
) {
    if users.is_empty() {
        return;
    }
    let entry = fingerprints.entry(tag.to_owned()).or_default();
    for user in users {
        entry.insert(
            user.name.clone(),
            digest_parts(&[prefix, user.password.as_bytes()]),
        );
    }
}

#[cfg(feature = "anytls")]
pub(crate) type AnyTlsUsers = Vec<([u8; 32], String)>;

#[cfg(feature = "trusttunnel")]
#[derive(Clone)]
pub(crate) struct PreparedBasicUser {
    pub(crate) name: String,
    pub(crate) name_hash: [u8; 32],
    pub(crate) pass_hash: [u8; 32],
}

#[cfg(feature = "trusttunnel")]
pub(crate) fn prepare_basic_users(users: &[User]) -> Vec<PreparedBasicUser> {
    users
        .iter()
        .map(|user| PreparedBasicUser {
            name: user.name.clone(),
            name_hash: Sha256::digest(user.name.as_bytes()).into(),
            pass_hash: Sha256::digest(user.password.as_bytes()).into(),
        })
        .collect()
}

/// 所有入站当前生效的预计算用户认证表与凭据指纹快照。
#[derive(Default)]
pub(crate) struct InboundAuthRegistry {
    #[cfg(feature = "vless")]
    vless: HashMap<String, Arc<vless::PreparedUsers>>,
    #[cfg(feature = "trojan")]
    trojan: HashMap<String, Arc<trojan::PreparedUsers>>,
    #[cfg(feature = "vmess")]
    vmess: HashMap<String, Arc<vmess::Prepared>>,
    #[cfg(feature = "vmess")]
    vmess_replay: Option<Arc<vmess::replay::ReplayPool>>,
    #[cfg(feature = "shadowsocks")]
    shadowsocks: HashMap<String, Arc<shadowsocks::Prepared>>,
    #[cfg(feature = "shadowsocks")]
    shadowsocks_replay: Option<Arc<shadowsocks::replay::ReplayPool>>,
    #[cfg(feature = "snell")]
    snell: HashMap<String, Arc<Vec<snell::PreparedUser>>>,
    #[cfg(feature = "hysteria2")]
    hysteria2: HashMap<String, Arc<hysteria2::AuthUsers>>,
    #[cfg(feature = "tuic")]
    tuic: HashMap<String, Arc<Vec<tuic::Credential>>>,
    #[cfg(feature = "anytls")]
    anytls: HashMap<String, Arc<AnyTlsUsers>>,
    #[cfg(feature = "naive")]
    naive: HashMap<String, Arc<Vec<User>>>,
    #[cfg(feature = "trusttunnel")]
    trusttunnel: HashMap<String, Arc<Vec<PreparedBasicUser>>>,
    #[cfg(feature = "sudoku")]
    sudoku: HashMap<String, Arc<Vec<sudoku::PreparedUser>>>,
    #[cfg(feature = "shadowtls")]
    shadowtls: HashMap<String, Arc<Vec<shadowtls::User>>>,
    basic_users: HashMap<String, Arc<Vec<User>>>,
    /// `inbound_tag -> { user_name -> sha256(credential material) }`，用于判断删人与轮换。
    fingerprints: HashMap<String, HashMap<String, [u8; 32]>>,
}

impl InboundAuthRegistry {
    pub(crate) fn build(
        config: &Config,
        previous: Option<&InboundAuthRegistry>,
    ) -> anyhow::Result<Self> {
        let mut registry = Self::default();
        #[cfg(feature = "vmess")]
        let vmess_replay = previous
            .and_then(|prev| prev.vmess_replay.clone())
            .unwrap_or_else(|| {
                Arc::new(vmess::replay::ReplayPool::new(
                    config.limits.max_vmess_replay_entries,
                ))
            });
        #[cfg(feature = "vmess")]
        {
            registry.vmess_replay = Some(vmess_replay.clone());
        }
        #[cfg(feature = "shadowsocks")]
        let shadowsocks_replay = previous
            .and_then(|prev| prev.shadowsocks_replay.clone())
            .unwrap_or_else(|| {
                Arc::new(shadowsocks::replay::ReplayPool::new(
                    config.limits.max_replay_entries,
                ))
            });
        #[cfg(feature = "shadowsocks")]
        {
            registry.shadowsocks_replay = Some(shadowsocks_replay.clone());
        }
        #[cfg(not(any(feature = "vmess", feature = "shadowsocks")))]
        let _ = previous;

        for (index, inbound) in config.inbounds.iter().enumerate() {
            let tag = inbound.tag.as_str();
            #[cfg(not(feature = "shadowsocks"))]
            let _ = index;
            match &inbound.spec {
                InboundSpec::Socks5(s) => {
                    registry
                        .basic_users
                        .insert(tag.to_owned(), Arc::new(s.users.clone()));
                    record_basic_users(&mut registry.fingerprints, tag, b"socks5", &s.users);
                }
                InboundSpec::Http(h) => {
                    registry
                        .basic_users
                        .insert(tag.to_owned(), Arc::new(h.users.clone()));
                    record_basic_users(&mut registry.fingerprints, tag, b"http", &h.users);
                }
                InboundSpec::Mixed(m) => {
                    registry
                        .basic_users
                        .insert(tag.to_owned(), Arc::new(m.users.clone()));
                    record_basic_users(&mut registry.fingerprints, tag, b"mixed", &m.users);
                }
                #[cfg(feature = "vless")]
                InboundSpec::Vless(v) => {
                    registry.vless.insert(
                        tag.to_owned(),
                        Arc::new(vless::PreparedUsers::new(&v.users)),
                    );
                    let entry = registry.fingerprints.entry(tag.to_owned()).or_default();
                    for user in &v.users {
                        let flow = format!("{:?}", user.flow);
                        let rev = user.reverse_tag().unwrap_or("");
                        entry.insert(
                            user.name.clone(),
                            digest_parts(&[
                                b"vless",
                                user.uuid.as_bytes(),
                                flow.as_bytes(),
                                rev.as_bytes(),
                            ]),
                        );
                    }
                }
                #[cfg(feature = "trojan")]
                InboundSpec::Trojan(t) => {
                    registry.trojan.insert(
                        tag.to_owned(),
                        Arc::new(trojan::PreparedUsers::new(&t.users)),
                    );
                    record_basic_users(&mut registry.fingerprints, tag, b"trojan", &t.users);
                }
                #[cfg(feature = "vmess")]
                InboundSpec::Vmess(vm) => {
                    let is_quic = matches!(inbound.transport, Some(InboundTransport::Quic(_)));
                    let prepared = vmess::Prepared::new(
                        &vm.users,
                        vmess_replay.clone(),
                        vmess::Policy {
                            xudp: vm.xudp,
                            packetaddr: vm.packetaddr,
                            allow_insecure_body: !is_quic && vm.allow_insecure_body,
                            allow_authenticated_length: vm.allow_authenticated_length,
                        },
                    )?;
                    registry.vmess.insert(tag.to_owned(), Arc::new(prepared));
                    let entry = registry.fingerprints.entry(tag.to_owned()).or_default();
                    for user in &vm.users {
                        entry.insert(
                            user.name.clone(),
                            digest_parts(&[b"vmess", user.uuid.as_bytes()]),
                        );
                    }
                }
                #[cfg(feature = "shadowsocks")]
                InboundSpec::Shadowsocks(ss) => {
                    let keys = crate::config::prepare_shadowsocks(
                        ss.method,
                        &ss.password,
                        ss.users.as_deref(),
                        index,
                    )?;
                    registry.shadowsocks.insert(
                        tag.to_owned(),
                        Arc::new(shadowsocks::Prepared {
                            keys,
                            inbound: index,
                            replay: shadowsocks_replay.clone(),
                        }),
                    );
                    if let Some(users) = &ss.users {
                        record_basic_users(&mut registry.fingerprints, tag, b"ss", users);
                    }
                }
                #[cfg(feature = "snell")]
                InboundSpec::Snell(s) => {
                    let raw_users: Vec<snell::SnellUser> = s
                        .users
                        .iter()
                        .map(|user| snell::SnellUser {
                            name: user.name.clone(),
                            user_key: user.userkey.0.as_bytes().to_vec(),
                        })
                        .collect();
                    let prepared = snell::prepare_users(raw_users)?;
                    registry.snell.insert(tag.to_owned(), Arc::new(prepared));
                    let entry = registry.fingerprints.entry(tag.to_owned()).or_default();
                    for user in &s.users {
                        if !user.name.is_empty() {
                            entry.insert(
                                user.name.clone(),
                                digest_parts(&[b"snell", user.userkey.0.as_bytes()]),
                            );
                        }
                    }
                }
                #[cfg(feature = "hysteria2")]
                InboundSpec::Hysteria2(h) => {
                    let auth_users = hysteria2::AuthUsers::from_users(&h.users)?;
                    registry
                        .hysteria2
                        .insert(tag.to_owned(), Arc::new(auth_users));
                    record_basic_users(&mut registry.fingerprints, tag, b"hy2", &h.users);
                }
                #[cfg(feature = "tuic")]
                InboundSpec::Tuic(t) => {
                    let mut credentials = Vec::with_capacity(t.users.len());
                    let entry = registry.fingerprints.entry(tag.to_owned()).or_default();
                    for user in &t.users {
                        credentials.push(tuic::Credential::parse(
                            user.name.clone(),
                            &user.uuid,
                            user.password.0.clone(),
                        )?);
                        entry.insert(
                            user.name.clone(),
                            digest_parts(&[
                                b"tuic",
                                user.uuid.as_bytes(),
                                user.password.0.as_bytes(),
                            ]),
                        );
                    }
                    registry.tuic.insert(tag.to_owned(), Arc::new(credentials));
                }
                #[cfg(feature = "anytls")]
                InboundSpec::AnyTls(a) => {
                    registry
                        .anytls
                        .insert(tag.to_owned(), Arc::new(anytls::prepare_users(&a.users)));
                    record_basic_users(&mut registry.fingerprints, tag, b"anytls", &a.users);
                }
                #[cfg(feature = "naive")]
                InboundSpec::Naive(n) => {
                    registry
                        .naive
                        .insert(tag.to_owned(), Arc::new(n.users.clone()));
                    record_basic_users(&mut registry.fingerprints, tag, b"naive", &n.users);
                }
                #[cfg(feature = "trusttunnel")]
                InboundSpec::TrustTunnel(tt) => {
                    registry
                        .trusttunnel
                        .insert(tag.to_owned(), Arc::new(prepare_basic_users(&tt.users)));
                    record_basic_users(&mut registry.fingerprints, tag, b"trusttunnel", &tt.users);
                }
                #[cfg(feature = "sudoku")]
                InboundSpec::Sudoku(s) => {
                    let prepared = sudoku::prepare_users(&s.users);
                    registry.sudoku.insert(tag.to_owned(), Arc::new(prepared));
                    record_basic_users(&mut registry.fingerprints, tag, b"sudoku", &s.users);
                }
                #[cfg(feature = "shadowtls")]
                InboundSpec::ShadowTls(s) => {
                    let users = shadowtls::prepare_users(&s.users)?;
                    registry.shadowtls.insert(tag.to_owned(), Arc::new(users));
                    record_basic_users(&mut registry.fingerprints, tag, b"shadowtls", &s.users);
                }
                _ => {}
            }
        }
        Ok(registry)
    }

    /// 找出在 `self` 中存在但在 `next` 中已被删除或凭据已变更的 `(inbound, user)` 列表。
    pub(crate) fn diff_disconnected(&self, next: &Self) -> Vec<(String, String)> {
        let mut disconnected = Vec::new();
        for (inbound, prev_users) in &self.fingerprints {
            let next_users = next.fingerprints.get(inbound);
            for (user, prev_digest) in prev_users {
                let unchanged = next_users
                    .and_then(|users| users.get(user))
                    .is_some_and(|next_digest| next_digest == prev_digest);
                if !unchanged {
                    disconnected.push((inbound.clone(), user.clone()));
                }
            }
        }
        disconnected
    }

    #[cfg(feature = "vless")]
    pub(crate) fn vless(&self, tag: &str) -> Option<&Arc<vless::PreparedUsers>> {
        self.vless.get(tag)
    }

    #[cfg(feature = "trojan")]
    pub(crate) fn trojan(&self, tag: &str) -> Option<&Arc<trojan::PreparedUsers>> {
        self.trojan.get(tag)
    }

    #[cfg(feature = "vmess")]
    pub(crate) fn vmess(&self, tag: &str) -> Option<&Arc<vmess::Prepared>> {
        self.vmess.get(tag)
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn shadowsocks(&self, tag: &str) -> Option<&Arc<shadowsocks::Prepared>> {
        self.shadowsocks.get(tag)
    }

    #[cfg(feature = "snell")]
    pub(crate) fn snell(&self, tag: &str) -> Option<&Arc<Vec<snell::PreparedUser>>> {
        self.snell.get(tag)
    }

    #[cfg(feature = "hysteria2")]
    pub(crate) fn hysteria2(&self, tag: &str) -> Option<&Arc<hysteria2::AuthUsers>> {
        self.hysteria2.get(tag)
    }

    #[cfg(feature = "tuic")]
    pub(crate) fn tuic(&self, tag: &str) -> Option<&Arc<Vec<tuic::Credential>>> {
        self.tuic.get(tag)
    }

    #[cfg(feature = "anytls")]
    pub(crate) fn anytls(&self, tag: &str) -> Option<&Arc<AnyTlsUsers>> {
        self.anytls.get(tag)
    }

    #[cfg(feature = "naive")]
    pub(crate) fn naive(&self, tag: &str) -> Option<&Arc<Vec<User>>> {
        self.naive.get(tag)
    }

    #[cfg(feature = "trusttunnel")]
    pub(crate) fn trusttunnel(&self, tag: &str) -> Option<&Arc<Vec<PreparedBasicUser>>> {
        self.trusttunnel.get(tag)
    }

    #[cfg(feature = "sudoku")]
    pub(crate) fn sudoku(&self, tag: &str) -> Option<&Arc<Vec<sudoku::PreparedUser>>> {
        self.sudoku.get(tag)
    }

    #[cfg(feature = "shadowtls")]
    pub(crate) fn shadowtls(&self, tag: &str) -> Option<&Arc<Vec<shadowtls::User>>> {
        self.shadowtls.get(tag)
    }

    #[cfg(feature = "vmess")]
    pub(crate) fn vmess_replay(&self) -> Option<Arc<vmess::replay::ReplayPool>> {
        self.vmess_replay.clone()
    }

    #[cfg(feature = "shadowsocks")]
    pub(crate) fn shadowsocks_replay(&self) -> Option<Arc<shadowsocks::replay::ReplayPool>> {
        self.shadowsocks_replay.clone()
    }

    pub(crate) fn basic_users(&self, tag: &str) -> Option<&Arc<Vec<User>>> {
        self.basic_users.get(tag)
    }
}

/// 跨热重载共享的入站认证快照槽；长连接（H2 / Naive / Snell / QUIC）也可实时读取最新用户表。
#[derive(Clone)]
pub(crate) struct SharedAuth(Arc<RwLock<Arc<InboundAuthRegistry>>>);

impl Default for SharedAuth {
    fn default() -> Self {
        Self::new(Arc::new(InboundAuthRegistry::default()))
    }
}

impl SharedAuth {
    pub(crate) fn new(registry: Arc<InboundAuthRegistry>) -> Self {
        Self(Arc::new(RwLock::new(registry)))
    }

    pub(crate) fn snapshot(&self) -> Arc<InboundAuthRegistry> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn replace(&self, next: Arc<InboundAuthRegistry>) -> Arc<InboundAuthRegistry> {
        let mut guard = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::replace(&mut *guard, next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_detects_removed_and_rotated_users_only() {
        let mut prev = InboundAuthRegistry::default();
        prev.fingerprints.insert(
            "in".into(),
            HashMap::from([
                ("alice".into(), digest_parts(&[b"u", b"pw1"])),
                ("bob".into(), digest_parts(&[b"u", b"pw2"])),
                ("carol".into(), digest_parts(&[b"u", b"pw3"])),
            ]),
        );

        let mut next = InboundAuthRegistry::default();
        next.fingerprints.insert(
            "in".into(),
            HashMap::from([
                // bob unchanged
                ("bob".into(), digest_parts(&[b"u", b"pw2"])),
                // carol rotated password
                ("carol".into(), digest_parts(&[b"u", b"pw3-new"])),
                // dave newly added
                ("dave".into(), digest_parts(&[b"u", b"pw4"])),
            ]),
        );

        let mut kicked = prev.diff_disconnected(&next);
        kicked.sort();
        assert_eq!(
            kicked,
            vec![
                ("in".to_owned(), "alice".to_owned()),
                ("in".to_owned(), "carol".to_owned()),
            ]
        );
    }
}
