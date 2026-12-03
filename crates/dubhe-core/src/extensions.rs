//! 类型安全的运行时扩展容器与命名进程级预算池。
//!
//! 用于让 `forward::Context` 彻底脱离协议专属字段：任何协议或传输层都可以在
//! `Extensions` 中挂载自身状态，并通过 `BudgetPool` 取得跨热重载持久共享的
//! 进程级资源信号量，而不必修改内核公共结构体。

use std::{
    any::{Any, TypeId},
    collections::HashMap,
    sync::{Arc, Mutex, RwLock},
};

use tokio::sync::Semaphore;

/// 线程安全、类型安全的异构扩展容器。
#[derive(Clone, Default)]
pub struct Extensions {
    inner: Arc<RwLock<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>>,
}

impl Extensions {
    pub fn new() -> Self {
        Self::default()
    }

    /// 写入或覆盖某种类型的共享实例。
    pub fn insert<T: Send + Sync + 'static>(&self, value: Arc<T>) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        guard.insert(TypeId::of::<T>(), value);
    }

    /// 按类型读取共享实例。
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        let guard = self.inner.read().unwrap_or_else(|error| error.into_inner());
        guard
            .get(&TypeId::of::<T>())
            .and_then(|value| Arc::clone(value).downcast::<T>().ok())
    }

    /// 按类型读取；缺失时使用 `init` 初始化并缓存。
    pub fn get_or_insert_with<T: Send + Sync + 'static>(&self, init: impl FnOnce() -> T) -> Arc<T> {
        if let Some(existing) = self.get::<T>() {
            return existing;
        }
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(existing) = guard
            .get(&TypeId::of::<T>())
            .and_then(|value| Arc::clone(value).downcast::<T>().ok())
        {
            return existing;
        }
        let value = Arc::new(init());
        guard.insert(TypeId::of::<T>(), value.clone());
        value
    }
}

/// 进程级命名预算池：跨热重载共享同一套 `Semaphore` 实例。
///
/// 克隆 `BudgetPool` 共享底层映射，因此热重载产生的新 `Context` 天然继承
/// 在途连接持有的预算额度，不会在重载时倍增内存上限。
#[derive(Clone, Default)]
pub struct BudgetPool {
    inner: Arc<Mutex<HashMap<&'static str, Arc<Semaphore>>>>,
}

impl BudgetPool {
    pub fn new() -> Self {
        Self::default()
    }

    /// 取得命名预算信号量；首次访问时按 `capacity` 创建并缓存。
    pub fn get_or_create(&self, name: &'static str, capacity: usize) -> Arc<Semaphore> {
        let mut guard = self.inner.lock().unwrap_or_else(|error| error.into_inner());
        guard
            .entry(name)
            .or_insert_with(|| Arc::new(Semaphore::new(capacity)))
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensions_store_and_retrieve_typed_values() {
        let ext = Extensions::new();
        assert!(ext.get::<u64>().is_none());
        ext.insert(Arc::new(42u64));
        assert_eq!(*ext.get::<u64>().unwrap(), 42);
        let text = ext.get_or_insert_with(|| "hello".to_owned());
        assert_eq!(text.as_str(), "hello");
    }

    #[test]
    fn budget_pool_shares_permits_across_clones() {
        let pool = BudgetPool::new();
        let a = pool.get_or_create("demo", 4);
        let permit = a.clone().try_acquire_owned().unwrap();
        let cloned = pool.clone();
        let b = cloned.get_or_create("demo", 4);
        assert_eq!(b.available_permits(), 3);
        drop(permit);
        assert_eq!(b.available_permits(), 4);
    }
}
