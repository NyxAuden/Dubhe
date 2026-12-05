//! 对 `tokio_util::task::TaskTracker` 的类型擦除封装。
//!
//! 统一在 `spawn` / `track_future` 处把异步闭包擦除为 `BoxFuture`，避免全仓 600+ 个
//! 不同匿名 `Future` 各自单态化一套 `TrackedFuture<F>` 与 Tokio 任务状态机桩。

use crate::stream::BoxFuture;

#[derive(Clone, Debug, Default)]
pub struct TaskTracker(tokio_util::task::TaskTracker);

impl TaskTracker {
    pub fn new() -> Self {
        Self(tokio_util::task::TaskTracker::new())
    }

    pub fn spawn<F>(&self, future: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let boxed: BoxFuture<'static, F::Output> = Box::pin(future);
        self.0.spawn(boxed)
    }

    pub fn track_future<'a, F>(
        &self,
        future: F,
    ) -> tokio_util::task::task_tracker::TrackedFuture<BoxFuture<'a, F::Output>>
    where
        F: std::future::Future + Send + 'a,
    {
        let boxed: BoxFuture<'a, F::Output> = Box::pin(future);
        self.0.track_future(boxed)
    }

    pub fn close(&self) -> bool {
        self.0.close()
    }

    pub async fn wait(&self) {
        self.0.wait().await
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[allow(dead_code)]
    pub fn is_closed(&self) -> bool {
        self.0.is_closed()
    }
}
