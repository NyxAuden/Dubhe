//! 按 `(inbound, user)` 索引的活跃会话取消注册表。
//!
//! 供多用户热更新在删除或轮换某用户凭证时即时断开其全部存量活跃会话
//! （TCP / UDP / QUIC / AnyTLS / Mux / H2 / H3 / Snell），同时保证其余在线用户零影响。

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use tokio_util::sync::CancellationToken;

#[derive(Clone, Default)]
pub struct UserSessionRegistry {
    tokens: Arc<Mutex<HashMap<(String, String), CancellationToken>>>,
    on_disconnect: Arc<tokio::sync::Notify>,
}

impl UserSessionRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 等待下一次任意用户会话被断开（供无状态 UDP 调度循环即时驱逐已踢用户）。
    pub fn disconnected(&self) -> tokio::sync::futures::Notified<'_> {
        self.on_disconnect.notified()
    }

    /// 取得（或懒创建）指定 `(inbound, user)` 的当前活跃会话取消令牌。
    pub fn token(&self, inbound: &str, user: &str) -> CancellationToken {
        let mut map = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(token) = map.get(&(inbound.to_owned(), user.to_owned())) {
            return token.clone();
        }
        let token = CancellationToken::new();
        map.insert((inbound.to_owned(), user.to_owned()), token.clone());
        token
    }

    /// 即时取消并移除指定 `(inbound, user)` 的全部活跃会话。
    /// 若该用户名稍后重新加入，后续新握手会自动获得一枚全新的未取消令牌。
    pub fn disconnect_user(&self, inbound: &str, user: &str) -> bool {
        let removed = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&(inbound.to_owned(), user.to_owned()));
        if let Some(token) = removed {
            token.cancel();
            self.on_disconnect.notify_waiters();
            true
        } else {
            false
        }
    }

    /// 取消 `inbound` 上所有不在 `kept` 集合中的用户会话，返回被断开的用户数。
    pub fn disconnect_except(&self, inbound: &str, kept: &HashSet<String>) -> usize {
        let to_cancel: Vec<CancellationToken> = {
            let mut map = self
                .tokens
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let keys: Vec<(String, String)> = map
                .keys()
                .filter(|(inb, user)| inb == inbound && !kept.contains(user))
                .cloned()
                .collect();
            keys.into_iter()
                .filter_map(|key| map.remove(&key))
                .collect()
        };
        let count = to_cancel.len();
        for token in to_cancel {
            token.cancel();
        }
        if count > 0 {
            self.on_disconnect.notify_waiters();
        }
        count
    }

    /// 停机时清空并取消所有登记令牌。
    pub fn cancel_all(&self) {
        let tokens: Vec<CancellationToken> = self
            .tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .drain()
            .map(|(_, token)| token)
            .collect();
        if !tokens.is_empty() {
            for token in tokens {
                token.cancel();
            }
            self.on_disconnect.notify_waiters();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnect_user_cancels_only_target_and_readd_gets_fresh_token() {
        let reg = UserSessionRegistry::new();
        let alice_old = reg.token("in-a", "alice");
        let bob = reg.token("in-a", "bob");
        let alice_other_in = reg.token("in-b", "alice");

        assert!(reg.disconnect_user("in-a", "alice"));
        assert!(alice_old.is_cancelled());
        assert!(!bob.is_cancelled());
        assert!(!alice_other_in.is_cancelled());

        let alice_new = reg.token("in-a", "alice");
        assert!(!alice_new.is_cancelled());
    }
}
