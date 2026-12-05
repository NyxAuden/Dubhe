//! 入站握手准入控制：全局握手名额、按源 IP 在途限流与深层异步释放槽。
//!
//! 独立于 `runtime`，供所有协议和传输模块在不反向依赖监听器的前提下持有
//! 并在认证成功那一刻归还握手许可。

use std::sync::Arc;

/// Tokio `Semaphore` 允许的单信号量最大许可数，供配置校验层无需直接依赖 `tokio` 时引用。
pub const MAX_SEMAPHORE_PERMITS: usize = tokio::sync::Semaphore::MAX_PERMITS;

/// 按源 IP 计数的在途握手槽。
///
/// 存在的理由：全局 `max_handshakes` 是每个入口一个闸门，单个 IP 开满它就
/// 能让该入口对其他所有 IP 不可用——实测 64 条不发 ClientHello 的连接使
/// 合法握手 0/3，释放后立即恢复。
///
/// 计数表用 `Arc<Mutex<..>>` 共享：guard 会随连接任务活到结束，归还时必须
/// 能触达同一张表。锁只在 admit/释放时短暂持有，不在 I/O 期间持有。
#[derive(Clone)]
pub struct PerIpHandshakes {
    limit: usize,
    active: Arc<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, usize>>>,
}

impl PerIpHandshakes {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            active: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// 允许则返回随连接生命周期释放的 guard；超限返回 `None`。
    pub fn admit(&self, ip: std::net::IpAddr) -> Option<PerIpGuard> {
        if self.limit == 0 {
            return Some(PerIpGuard {
                shared: None,
                ip: None,
            });
        }
        let ip = match ip {
            std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(ip.into(), Into::into),
            ip => ip,
        };
        let mut active = crate::sync::locked(&self.active);
        let count = active.entry(ip).or_insert(0);
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        drop(active);
        Some(PerIpGuard {
            shared: Some(self.clone()),
            ip: Some(ip),
        })
    }

    fn release(&self, ip: std::net::IpAddr) {
        let mut active = crate::sync::locked(&self.active);
        if let Some(count) = active.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                active.remove(&ip);
            }
        }
    }
}

/// 把 per-IP 计数与全局握手名额绑成一体。
///
/// 关键点：它**必须**和 `handshake_permit` 同生命周期。早期实现让 guard 活到
/// 整个连接结束，于是「每 IP 8 个并发连接」被当成了「每 IP 8 个在途握手」，
/// 一个浏览器开 8 个标签页后第 9 个就连不上（实测 12 条正常连接只成功 8 条）。
/// 把两者打包后，协议实现里既有的 `drop(handshake)` 释放时机自动对齐。
pub struct HandshakePermits {
    _global: tokio::sync::OwnedSemaphorePermit,
    _per_ip: Option<PerIpGuard>,
}

impl HandshakePermits {
    pub fn new(global: tokio::sync::OwnedSemaphorePermit, per_ip: Option<PerIpGuard>) -> Self {
        Self {
            _global: global,
            _per_ip: per_ip,
        }
    }

    /// 在解析入站 PROXY protocol 头获得真实客户端 IP 后补挂 per-IP 握手守卫。
    pub fn set_per_ip(&mut self, per_ip: PerIpGuard) {
        self._per_ip = Some(per_ip);
    }
}

/// 可在深层异步函数里释放的握手许可。
///
/// gRPC / XHTTP 的认证发生在 `dispatch` 内部（协议握手成功后才知道用户是谁），
/// 而许可需要在**认证成功的那一刻**归还。用一个可共享的槽把它传下去：
/// 只有真正认证成功的路径调用 [`AuthSlot::release`]，其余路径在连接结束时
/// 由 `Drop` 释放。
#[derive(Clone)]
pub struct AuthSlot(Arc<std::sync::Mutex<Option<HandshakePermits>>>);

pub type WeakAuthSlot = std::sync::Weak<std::sync::Mutex<Option<HandshakePermits>>>;

impl AuthSlot {
    pub fn new(permits: HandshakePermits) -> Self {
        Self(Arc::new(std::sync::Mutex::new(Some(permits))))
    }

    /// 认证成功后归还握手名额；重复调用无副作用。
    pub fn release(&self) {
        let taken = self
            .0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        drop(taken);
    }

    /// 仍在等待首次认证。
    pub fn pending(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .is_some()
    }

    pub fn downgrade(&self) -> WeakAuthSlot {
        Arc::downgrade(&self.0)
    }

    pub fn upgrade(weak: &WeakAuthSlot) -> Option<Self> {
        weak.upgrade().map(Self)
    }
}

/// 连接结束时归还在途计数。
pub struct PerIpGuard {
    shared: Option<PerIpHandshakes>,
    ip: Option<std::net::IpAddr>,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        if let (Some(shared), Some(ip)) = (&self.shared, self.ip) {
            shared.release(ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 单 IP 占满槽位后，同 IP 被拒、其他 IP 不受影响。
    ///
    /// 这对应实测场景：64 条同源半开连接曾让该入口对其他所有 IP 不可用
    /// （合法握手 0/3）。修复后其他 IP 仍 3/3。
    #[test]
    fn per_ip_handshakes_are_isolated() {
        let limit = 2;
        let tracker = PerIpHandshakes::new(limit);
        let ip_a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let ip_b: std::net::IpAddr = "192.0.2.2".parse().unwrap();

        let guards_a: Vec<_> = (0..limit)
            .map(|_| tracker.admit(ip_a).expect("应放行至上限"))
            .collect();
        assert!(tracker.admit(ip_a).is_none(), "达到上限后同 IP 应被拒");
        assert!(tracker.admit(ip_b).is_some(), "其他 IP 不受影响");
        assert_eq!(
            *crate::sync::locked(&tracker.active).get(&ip_a).unwrap(),
            limit
        );

        drop(guards_a);
        assert!(
            crate::sync::locked(&tracker.active).get(&ip_a).is_none(),
            "归零后应删除条目"
        );
    }

    /// `0` 表示不限制：任何连接都放行（退化为原行为，供不想启用的人使用）。
    #[test]
    fn zero_limit_disables_the_cap() {
        let tracker = PerIpHandshakes::new(0);
        let ip: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let _guard = tracker.admit(ip).unwrap();
        assert!(tracker.active.lock().unwrap().is_empty());
    }
}
