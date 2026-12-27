//! XHTTP 客户端 HTTP/2 承载适配器。

use super::*;

pub(super) type H2Sender = h2::client::SendRequest<H2Data>;

#[derive(Clone)]
pub(super) struct H2Client {
    pub(super) sender: H2Sender,
    pub(super) progress: Arc<H2Progress>,
}

pub(super) async fn h2_handshake<S>(
    stream: S,
) -> io::Result<(
    H2Client,
    h2::client::Connection<FlushIo<S>, H2Data>,
    Arc<H2Progress>,
)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let progress = Arc::new(H2Progress::default());
    let stream = FlushIo {
        inner: stream,
        progress: progress.clone(),
    };
    let (sender, connection) = bounded(async {
        h2::client::Builder::new()
            .initial_window_size(H2_INITIAL_WINDOW)
            .initial_connection_window_size(H2_INITIAL_WINDOW)
            .max_frame_size(H2_MAX_FRAME)
            .max_header_list_size(MAX_HEAD as u32)
            .max_concurrent_streams(H2_MAX_CONCURRENT)
            .handshake::<_, H2Data>(stream)
            .await
            .map_err(h2_error)
    })
    .await?;
    let client = H2Client {
        sender,
        progress: progress.clone(),
    };
    Ok((client, connection, progress))
}

async fn h2_flush(progress: &H2Progress) -> io::Result<()> {
    let target = progress.submitted.load(Ordering::SeqCst);
    bounded(poll_fn(|cx| {
        progress.waker.register(cx.waker());
        if progress.flushed.load(Ordering::SeqCst) >= target {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }))
    .await
}

async fn h2_send_all(
    send: &mut h2::SendStream<H2Data>,
    data: Vec<u8>,
    progress: &Arc<H2Progress>,
) -> io::Result<()> {
    let mut remaining = Bytes::from(data);
    while !remaining.is_empty() {
        if send.capacity() == 0 {
            send.reserve_capacity(remaining.len());
            match poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(0)) => continue,
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(h2_error(error)),
                None => return Err(closed()),
            }
        }
        let take = send.capacity().min(remaining.len()).min(STREAM_CHUNK);
        if take == 0 {
            continue;
        }
        send.send_data(H2Data::new(remaining.split_to(take), progress), false)
            .map_err(h2_error)?;
    }
    Ok(())
}

impl HxClient for H2Client {
    const LABEL: &'static str = "XHTTP/2";
    const UPLOAD_LABEL: &'static str = "XHTTP/2上行";
    const DOWNLINK_LABEL: &'static str = "XHTTP/2下行";

    type Send = h2::SendStream<H2Data>;
    type Recv = h2::RecvStream;
    type RespHandle = h2::client::ResponseFuture;

    fn into_keepalive(self) -> KeepAlive {
        KeepAlive::H2(self.sender)
    }

    async fn open(
        &mut self,
        method: Method,
        options: &ClientOptions,
        session: Option<&str>,
        seq: Option<u64>,
        end_stream: bool,
    ) -> io::Result<(Self::RespHandle, Self::Send)> {
        let request = http_request(method, options, session, seq, false)?;
        bounded(async {
            poll_fn(|cx| self.sender.poll_ready(cx))
                .await
                .map_err(h2_error)?;
            self.sender
                .send_request(request, end_stream)
                .map_err(h2_error)
        })
        .await
    }

    async fn wait_response(handle: Self::RespHandle) -> io::Result<(StatusCode, Self::Recv)> {
        let response = handle.await.map_err(h2_error)?;
        Ok((response.status(), response.into_body()))
    }

    async fn send_chunk(&self, send: &mut Self::Send, data: Vec<u8>) -> io::Result<()> {
        h2_send_all(send, data, &self.progress).await
    }

    async fn end_send(&self, send: &mut Self::Send) -> io::Result<()> {
        send.send_data(H2Data::new(Bytes::new(), &self.progress), true)
            .map_err(h2_error)
    }

    async fn flush_barrier(&self) -> io::Result<()> {
        h2_flush(&self.progress).await
    }

    async fn recv_chunk(recv: &mut Self::Recv) -> io::Result<Option<Bytes>> {
        recv.data().await.transpose().map_err(h2_error)
    }

    fn release_recv(recv: &mut Self::Recv, len: usize) -> io::Result<()> {
        recv.flow_control().release_capacity(len).map_err(h2_error)
    }

    async fn drain_post(body: &mut Self::Recv) -> io::Result<()> {
        let mut total = 0usize;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(h2_error)?;
            total += chunk.len();
            if total > MAX_POST_RESPONSE {
                return Err(invalid("XHTTP上行响应体过大"));
            }
            body.flow_control()
                .release_capacity(chunk.len())
                .map_err(h2_error)?;
        }
        body.trailers().await.map_err(h2_error)?;
        Ok(())
    }
}
