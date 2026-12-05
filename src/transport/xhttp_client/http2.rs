//! XHTTP 客户端 HTTP/2 承载。

use super::*;

// ---------------------------------------------------------------------------
// HTTP/2
// ---------------------------------------------------------------------------

use crate::transport::h2_progress::{H2Data, H2Progress};

pub(super) type H2Sender = h2::client::SendRequest<H2Data>;

pub(super) async fn h2_flush(progress: &H2Progress) -> io::Result<()> {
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

pub(super) async fn h2_open(
    sender: &mut H2Sender,
    request: Request<()>,
    end: bool,
) -> io::Result<(h2::client::ResponseFuture, h2::SendStream<H2Data>)> {
    bounded(async {
        poll_fn(|cx| sender.poll_ready(cx))
            .await
            .map_err(h2_error)?;
        sender.send_request(request, end).map_err(h2_error)
    })
    .await
}

pub(super) async fn h2_stream_one<S>(
    mut sender: H2Sender,
    options: &ClientOptions,
    shared: Arc<Shared>,
    lifetime: Lifetime,
    progress: Arc<H2Progress>,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>> {
    let (response, upload) = h2_open(
        &mut sender,
        h2_request(Method::POST, options, None, None)?,
        false,
    )
    .await?;
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let (out, out_rx) = mpsc::channel(READ_QUEUE);
    spawn_io(
        tracker,
        &shared,
        h2_upload_pump(upload, rx, progress, None, None),
    );
    spawn_io(tracker, &shared, async move {
        let response = bounded(async { response.await.map_err(h2_error) }).await?;
        ensure_ok("XHTTP/2", response.status())?;
        h2_download(response.into_body(), out).await
    });
    Ok(XhttpStream::new(
        out_rx,
        tx,
        KeepAlive::H2(sender),
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

pub(super) async fn h2_stream_up<S>(
    mut sender: H2Sender,
    options: &ClientOptions,
    downlink: Option<DownlinkStarter>,
    shared: Arc<Shared>,
    lifetime: Lifetime,
    progress: Arc<H2Progress>,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>> {
    let session = unique_session_id()?;
    let ready = CancellationToken::new();
    let upload = h2_start_upload(&mut sender, options, &session, tracker, &shared, &ready).await?;
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let (out, out_rx) = mpsc::channel(READ_QUEUE);
    spawn_io(
        tracker,
        &shared,
        h2_stream_up_manager(upload, rx, progress, ready.clone()),
    );
    let get_options = options.clone();
    let get_sender = sender.clone();
    spawn_io(tracker, &shared, async move {
        ready.cancelled().await;
        if let Some(starter) = downlink {
            starter(session, out, true).await
        } else {
            h2_downlink_get(get_sender, &get_options, &session, out, true).await
        }
    });
    Ok(XhttpStream::new(
        out_rx,
        tx,
        KeepAlive::H2(sender),
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

type H2Upload = (
    h2::SendStream<H2Data>,
    tokio::task::JoinHandle<io::Result<()>>,
    CancellationToken,
);

async fn h2_start_upload(
    sender: &mut H2Sender,
    options: &ClientOptions,
    session: &str,
    tracker: &TaskTracker,
    shared: &Arc<Shared>,
    ready: &CancellationToken,
) -> io::Result<H2Upload> {
    let (response, send) = h2_open(
        sender,
        h2_request(Method::POST, options, Some(session), None)?,
        false,
    )
    .await?;
    let finished = CancellationToken::new();
    let response_finished = finished.clone();
    let ready = ready.clone();
    let task = spawn_response(tracker, shared, async move {
        tokio::pin!(response);
        let response = tokio::select! {
            result = &mut response => result.map_err(h2_error)?,
            _ = response_finished.cancelled() => bounded(async { response.await.map_err(h2_error) }).await?,
        };
        ensure_ok("XHTTP/2上行", response.status())?;
        ready.cancel();
        let mut body = response.into_body();
        {
            let drain = h2_drain_post(&mut body);
            tokio::pin!(drain);
            tokio::select! {
                result = &mut drain => result,
                _ = response_finished.cancelled() => bounded(drain).await,
            }
        }
    });
    Ok((send, task, finished))
}

async fn h2_finish_upload(
    send: &mut h2::SendStream<H2Data>,
    progress: &Arc<H2Progress>,
    finished: &CancellationToken,
) -> io::Result<()> {
    send.send_data(H2Data::new(Bytes::new(), progress), true)
        .map_err(h2_error)?;
    h2_flush(progress).await?;
    finished.cancel();
    Ok(())
}

pub(super) async fn h2_stream_up_manager(
    upload: H2Upload,
    mut rx: mpsc::Receiver<Upload>,
    progress: Arc<H2Progress>,
    ready: CancellationToken,
) -> io::Result<()> {
    let (mut send, response, finished) = upload;
    while let Some(command) = rx.recv().await {
        match command {
            Upload::Data(chunk) => {
                bounded(h2_send_all(&mut send, &chunk, &progress)).await?;
                // stream-up 与独立 GET 下行共享同一条 H2 连接；逐块 flush 会在
                // 下行窗口被读端暂时填满时把上行阻塞在 flush 屏障上。数据已
                // 交给 h2 连接驱动，显式 Flush 命令仍会等待完整屏障。
                ready.cancel();
            }
            Upload::Flush(ack) => {
                h2_flush(&progress).await?;
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                h2_finish_upload(&mut send, &progress, &finished).await?;
                join_response(response).await?;
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    Ok(())
}

pub(super) fn h2_packet_up<S>(
    sender: H2Sender,
    options: &ClientOptions,
    downlink: Option<DownlinkStarter>,
    shared: Arc<Shared>,
    lifetime: Lifetime,
    progress: Arc<H2Progress>,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>> {
    let session = unique_session_id()?;
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let (out, out_rx) = mpsc::channel(READ_QUEUE);
    let (started, wait_started) = oneshot::channel();
    let get_sender = sender.clone();
    let get_options = options.clone();
    let get_session = session.clone();
    spawn_io(tracker, &shared, async move {
        wait_started.await.map_err(|_| closed())?;
        if let Some(starter) = downlink {
            starter(get_session, out, true).await
        } else {
            h2_downlink_get(get_sender, &get_options, &get_session, out, false).await
        }
    });
    spawn_io(
        tracker,
        &shared,
        h2_packet_up_manager(
            sender.clone(),
            options.clone(),
            session,
            rx,
            started,
            progress,
        ),
    );
    Ok(XhttpStream::new(
        out_rx,
        tx,
        KeepAlive::H2(sender),
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

pub(super) async fn h2_packet_up_manager(
    mut sender: H2Sender,
    options: ClientOptions,
    session: String,
    mut rx: mpsc::Receiver<Upload>,
    started: oneshot::Sender<()>,
    progress: Arc<H2Progress>,
) -> io::Result<()> {
    let mut seq = 0u64;
    let mut started = Some(started);
    while let Some(command) = rx.recv().await {
        match command {
            Upload::Data(payload) => {
                bounded(h2_post_block(
                    &mut sender,
                    &options,
                    &session,
                    seq,
                    payload,
                    &progress,
                ))
                .await?;
                seq = seq.checked_add(1).ok_or_else(|| invalid("XHTTP序号溢出"))?;
                if let Some(started) = started.take() {
                    let _ = started.send(());
                }
            }
            Upload::Flush(ack) => {
                h2_flush(&progress).await?;
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                h2_flush(&progress).await?;
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn h2_post_block(
    sender: &mut H2Sender,
    options: &ClientOptions,
    session: &str,
    seq: u64,
    payload: Vec<u8>,
    progress: &Arc<H2Progress>,
) -> io::Result<()> {
    let request = h2_request(Method::POST, options, Some(session), Some(seq))?;
    let (response, mut upload) = h2_open(sender, request, false).await?;
    h2_send_all(&mut upload, &payload, progress).await?;
    upload
        .send_data(H2Data::new(Bytes::new(), progress), true)
        .map_err(h2_error)?;
    let response = response.await.map_err(h2_error)?;
    ensure_ok("XHTTP/2上行", response.status())?;
    h2_drain_post(&mut response.into_body()).await
}

async fn h2_drain_post(body: &mut h2::RecvStream) -> io::Result<()> {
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

pub(super) async fn h2_downlink_get(
    mut sender: H2Sender,
    options: &ClientOptions,
    session: &str,
    out: mpsc::Sender<Vec<u8>>,
    retry: bool,
) -> io::Result<()> {
    for attempt in 0..8 {
        let (response, send) = h2_open(
            &mut sender,
            h2_request(Method::GET, options, Some(session), None)?,
            true,
        )
        .await?;
        drop(send);
        let response = bounded(async { response.await.map_err(h2_error) }).await?;
        if retry && response.status() == StatusCode::NOT_FOUND && attempt < 7 {
            bounded(h2_drain_post(&mut response.into_body())).await?;
            tokio::time::sleep(Duration::from_millis(5 << attempt.min(5))).await;
            continue;
        }
        ensure_ok("XHTTP/2下行", response.status())?;
        return h2_download(response.into_body(), out).await;
    }
    Err(invalid("XHTTP下行重试耗尽"))
}

pub(super) async fn h2_download(
    body: h2::RecvStream,
    out: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut body = H2BodyReader::new(body);
    let mut bytes = vec![0u8; MAX_BLOCK];
    loop {
        let n = body.read(&mut bytes).await?;
        if n == 0 {
            return Ok(());
        }
        out.send(bytes[..n].to_vec()).await.map_err(|_| closed())?;
    }
}

async fn h2_upload_pump(
    mut send: h2::SendStream<H2Data>,
    mut rx: mpsc::Receiver<Upload>,
    progress: Arc<H2Progress>,
    ready: Option<CancellationToken>,
    finished: Option<CancellationToken>,
) -> io::Result<()> {
    while let Some(command) = rx.recv().await {
        match command {
            Upload::Data(chunk) => {
                bounded(h2_send_all(&mut send, &chunk, &progress)).await?;
                h2_flush(&progress).await?;
                if let Some(ready) = &ready {
                    ready.cancel();
                }
            }
            Upload::Flush(ack) => {
                h2_flush(&progress).await?;
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                send.send_data(H2Data::new(Bytes::new(), &progress), true)
                    .map_err(h2_error)?;
                h2_flush(&progress).await?;
                if let Some(finished) = &finished {
                    finished.cancel();
                }
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn h2_send_all(
    send: &mut h2::SendStream<H2Data>,
    data: &[u8],
    progress: &Arc<H2Progress>,
) -> io::Result<()> {
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining = data.len() - offset;
        if send.capacity() == 0 {
            send.reserve_capacity(remaining);
            match poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(0)) => continue,
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(h2_error(error)),
                None => return Err(closed()),
            }
        }
        let take = send.capacity().min(remaining).min(STREAM_CHUNK);
        if take == 0 {
            continue;
        }
        send.send_data(
            H2Data::new(
                Bytes::copy_from_slice(&data[offset..offset + take]),
                progress,
            ),
            false,
        )
        .map_err(h2_error)?;
        offset += take;
    }
    Ok(())
}

struct H2BodyReader {
    body: h2::RecvStream,
    current: Bytes,
    offset: usize,
}

impl H2BodyReader {
    fn new(body: h2::RecvStream) -> Self {
        Self {
            body,
            current: Bytes::new(),
            offset: 0,
        }
    }
}

impl AsyncRead for H2BodyReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.offset < this.current.len() {
                let take = buf.remaining().min(this.current.len() - this.offset);
                buf.put_slice(&this.current[this.offset..this.offset + take]);
                this.offset += take;
                // 归还窗口，否则长连接会在初始 64KiB 后停滞。
                this.body
                    .flow_control()
                    .release_capacity(take)
                    .map_err(h2_error)?;
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(this.body.poll_data(cx)) {
                Some(Ok(next)) => {
                    this.current = next;
                    this.offset = 0;
                }
                Some(Err(error)) => return Poll::Ready(Err(h2_error(error))),
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}
