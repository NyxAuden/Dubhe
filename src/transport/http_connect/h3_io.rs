//! HTTP/3 流 I/O 共享适配器（`H3Reader`、`H3Writer`、`pump_h3_write`、`AbortOnDrop`）。

use std::{
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
};

use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use h3_quinn::RecvStream as H3RecvStream;
use tokio::io::{AsyncRead, ReadBuf};

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
use std::{future::Future, time::Duration};
#[cfg(any(feature = "naive", feature = "trusttunnel"))]
use tokio::{
    io::AsyncWrite,
    sync::{mpsc, oneshot},
    time::timeout,
};
#[cfg(any(feature = "naive", feature = "trusttunnel"))]
use tokio_util::sync::{CancellationToken, PollSender};

/// `h3` 错误只保证 `Display`，统一转换成 `io::Error`。
pub(crate) fn h3_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

/// HTTP/3 请求体读取器；DATA 帧本身就是原始字节，无需 chunked 解码。
pub(crate) struct H3Reader {
    recv: RequestStream<H3RecvStream, Bytes>,
    current: Bytes,
    offset: usize,
}

impl H3Reader {
    pub(crate) fn new(recv: RequestStream<H3RecvStream, Bytes>) -> Self {
        Self {
            recv,
            current: Bytes::new(),
            offset: 0,
        }
    }
}

impl AsyncRead for H3Reader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.offset < self.current.len() {
                let take = buf.remaining().min(self.current.len() - self.offset);
                buf.put_slice(&self.current[self.offset..self.offset + take]);
                self.offset += take;
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(self.recv.poll_recv_data(cx)) {
                Ok(Some(mut next)) => {
                    let size = next.remaining();
                    self.current = next.copy_to_bytes(size);
                    self.offset = 0;
                }
                Ok(None) => return Poll::Ready(Ok(())),
                Err(error) => return Poll::Ready(Err(h3_error(error))),
            }
        }
    }
}

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::AbortHandle);

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
pub(crate) enum H3Write {
    Data(Bytes),
    Flush(oneshot::Sender<io::Result<()>>),
    Finish(oneshot::Sender<io::Result<()>>),
}

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
pub(crate) async fn pump_h3_write(
    mut stream: RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    mut rx: mpsc::Receiver<H3Write>,
    force: CancellationToken,
    wait: Duration,
    label: &'static str,
) -> io::Result<()> {
    while let Some(item) = rx.recv().await {
        let finishing = matches!(&item, H3Write::Finish(_));
        let write = async {
            match item {
                H3Write::Data(data) => stream.send_data(data).await.map_err(h3_error),
                H3Write::Flush(done) => {
                    let _ = done.send(Ok(()));
                    Ok(())
                }
                H3Write::Finish(done) => {
                    let result = stream.finish().await.map_err(h3_error);
                    let _ = done.send(
                        result
                            .as_ref()
                            .map(|_| ())
                            .map_err(|err| io::Error::new(err.kind(), err.to_string())),
                    );
                    result
                }
            }
        };
        tokio::select! {
            biased;
            _ = force.cancelled() => return Ok(()),
            result = timeout(wait, write) => {
                result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{label} H3 写超时")))??
            }
        }
        if finishing {
            return Ok(());
        }
    }
    tokio::select! {
        biased;
        _ = force.cancelled() => Ok(()),
        result = timeout(wait, stream.finish()) => {
            result
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{label} H3 FIN 超时")))?
                .map_err(h3_error)
        }
    }
}

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
pub(crate) struct H3Writer {
    tx: PollSender<H3Write>,
    pending: Option<oneshot::Receiver<io::Result<()>>>,
    finishing: bool,
    closed: bool,
    label: &'static str,
}

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
impl H3Writer {
    pub(crate) fn new(tx: mpsc::Sender<H3Write>, label: &'static str) -> Self {
        Self {
            tx: PollSender::new(tx),
            pending: None,
            finishing: false,
            closed: false,
            label,
        }
    }

    fn barrier(&mut self, cx: &mut TaskContext<'_>, finish: bool) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        if self.pending.is_none() {
            std::task::ready!(self.tx.poll_reserve(cx)).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("{} H3 写任务结束", self.label),
                )
            })?;
            let (tx, rx) = oneshot::channel();
            self.tx
                .send_item(if finish {
                    H3Write::Finish(tx)
                } else {
                    H3Write::Flush(tx)
                })
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("{} H3 写任务结束", self.label),
                    )
                })?;
            self.finishing = finish;
            self.pending = Some(rx);
        }
        let pending = self.pending.as_mut().expect("已设置确认");
        let result = std::task::ready!(Pin::new(pending).poll(cx));
        self.pending = None;
        result.map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("{} H3 写任务未确认", self.label),
            )
        })??;
        if self.finishing {
            self.closed = true;
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(any(feature = "naive", feature = "trusttunnel"))]
impl AsyncWrite for H3Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("{} H3 已关闭", self.label),
            )));
        }
        if self.pending.is_some() {
            std::task::ready!(self.barrier(cx, false))?;
        }
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("{} H3 已关闭", self.label),
            )));
        }
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        std::task::ready!(self.tx.poll_reserve(cx)).map_err(|_| {
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("{} H3 写任务结束", self.label),
            )
        })?;
        let count = buffer.len().min(16 * 1024);
        self.tx
            .send_item(H3Write::Data(Bytes::copy_from_slice(&buffer[..count])))
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("{} H3 写任务结束", self.label),
                )
            })?;
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.barrier(cx, false)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.pending.is_some() {
            std::task::ready!(self.barrier(cx, false))?;
        }
        self.barrier(cx, true)
    }
}

#[cfg(all(test, any(feature = "naive", feature = "trusttunnel")))]
mod tests {
    use super::*;

    #[test]
    fn writer_bounds_queue_and_preserves_cancelled_flush_and_fin() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut writer = H3Writer::new(tx, "test");
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let data = vec![7; 32 * 1024];
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, &data),
            Poll::Ready(Ok(16384))
        ));
        assert!(
            Pin::new(&mut writer)
                .poll_write(&mut cx, b"not-accepted")
                .is_pending()
        );
        let H3Write::Data(accepted) = rx.try_recv().unwrap() else {
            panic!("应为数据")
        };
        assert_eq!(accepted.len(), 16384);
        assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
        let H3Write::Flush(done) = rx.try_recv().unwrap() else {
            panic!("应为flush")
        };
        assert!(
            Pin::new(&mut writer)
                .poll_write(&mut cx, b"next")
                .is_pending()
        );
        assert!(rx.try_recv().is_err());
        done.send(Ok(())).unwrap();
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"next"),
            Poll::Ready(Ok(4))
        ));
        let H3Write::Data(next) = rx.try_recv().unwrap() else {
            panic!("应为新数据")
        };
        assert_eq!(&next[..], b"next");
        assert!(Pin::new(&mut writer).poll_shutdown(&mut cx).is_pending());
        let H3Write::Finish(done) = rx.try_recv().unwrap() else {
            panic!("应为FIN")
        };
        assert!(Pin::new(&mut writer).poll_shutdown(&mut cx).is_pending());
        assert!(rx.try_recv().is_err());
        done.send(Ok(())).unwrap();
        assert!(matches!(
            Pin::new(&mut writer).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            Pin::new(&mut writer).poll_write(&mut cx, b"late"),
            Poll::Ready(Err(_))
        ));
    }

    #[test]
    fn writer_reports_pump_errors_and_missing_confirmation() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut writer = H3Writer::new(tx, "test");
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
        let H3Write::Flush(done) = rx.try_recv().unwrap() else {
            panic!("应为flush")
        };
        done.send(Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "测试写任务失败",
        )))
        .unwrap();
        let Poll::Ready(Err(error)) = Pin::new(&mut writer).poll_flush(&mut cx) else {
            panic!("必须返回发送错误")
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        assert!(Pin::new(&mut writer).poll_shutdown(&mut cx).is_pending());
        drop(rx.try_recv().unwrap());
        let Poll::Ready(Err(error)) = Pin::new(&mut writer).poll_shutdown(&mut cx) else {
            panic!("必须返回确认丢失")
        };
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
}
