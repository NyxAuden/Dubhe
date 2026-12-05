//! 协议无关的固定目标数据报会话抽象（由 WireGuard / NW3 / Snell / Naive 等共享）。

use std::{future::Future, io, pin::Pin};

pub trait DatagramSession: Send {
    fn send<'a>(
        &'a mut self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
    fn recv(&mut self) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + '_>>;
    fn close(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}
