//! 隧道出站共享的固定目标 UDP `DatagramSession` 重导出与 NW3 适配。

pub(crate) use dubhe_core::datagram::DatagramSession;

#[cfg(feature = "nw3")]
pub(crate) struct Nw3Datagram(pub(crate) nowhere::VectorDatagram);

#[cfg(feature = "nw3")]
mod nw3_impl {
    use std::{future::Future, io, pin::Pin};

    use super::{DatagramSession, Nw3Datagram};

    impl DatagramSession for Nw3Datagram {
        fn send<'a>(
            &'a mut self,
            payload: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(async move {
                match nowhere::VectorDatagram::send(&mut self.0, payload).await {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "NW3 UDP 数据报未发送",
                    )),
                    Err(error) => Err(io::Error::other(format!("NW3 UDP 发送失败: {error}"))),
                }
            })
        }
        fn recv(&mut self) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + '_>> {
            Box::pin(async move {
                nowhere::VectorDatagram::recv(&mut self.0)
                    .await
                    .map_err(|error| io::Error::other(format!("NW3 UDP 接收失败: {error}")))?
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "NW3 UDP Flow 结束")
                    })
            })
        }
        fn close(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async move { nowhere::VectorDatagram::close(&mut self.0).await })
        }
    }
}
