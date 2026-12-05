//! XHTTP 客户端 HTTP/3 承载。

use super::*;

// ---------------------------------------------------------------------------
// HTTP/3
// ---------------------------------------------------------------------------

pub(super) type H3Sender = h3::client::SendRequest<OpenStreams, Bytes>;

pub(super) async fn h3_stream_one<S>(
    mut sender: H3Sender,
    options: &ClientOptions,
    shared: Arc<Shared>,
    lifetime: Lifetime,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>> {
    let request = h3_request(Method::POST, options, None, None)?;
    let stream = bounded(async { sender.send_request(request).await.map_err(h3_error) }).await?;
    let (send, mut recv) = stream.split();
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let (out, out_rx) = mpsc::channel(READ_QUEUE);
    spawn_io(tracker, &shared, h3_upload_pump(send, rx, None, None));
    spawn_io(tracker, &shared, async move {
        let response = bounded(async { recv.recv_response().await.map_err(h3_error) }).await?;
        ensure_ok("XHTTP/3", response.status())?;
        h3_download(recv, out).await
    });
    Ok(XhttpStream::new(
        out_rx,
        tx,
        KeepAlive::H3(sender),
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

pub(super) async fn h3_stream_up<S>(
    mut sender: H3Sender,
    options: &ClientOptions,
    downlink: Option<DownlinkStarter>,
    shared: Arc<Shared>,
    lifetime: Lifetime,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>> {
    let session = unique_session_id()?;
    let ready = CancellationToken::new();
    let upload = h3_start_upload(&mut sender, options, &session, tracker, &shared, &ready).await?;
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let (out, out_rx) = mpsc::channel(READ_QUEUE);
    spawn_io(
        tracker,
        &shared,
        h3_stream_up_manager(upload, rx, ready.clone()),
    );
    let get_options = options.clone();
    let get_sender = sender.clone();
    spawn_io(tracker, &shared, async move {
        ready.cancelled().await;
        if let Some(starter) = downlink {
            starter(session, out, true).await
        } else {
            h3_downlink_get(get_sender, &get_options, &session, out, true).await
        }
    });
    Ok(XhttpStream::new(
        out_rx,
        tx,
        KeepAlive::H3(sender),
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

type H3Upload = (
    RequestStream<H3SendStream<Bytes>, Bytes>,
    tokio::task::JoinHandle<io::Result<()>>,
    CancellationToken,
);

async fn h3_start_upload(
    sender: &mut H3Sender,
    options: &ClientOptions,
    session: &str,
    tracker: &TaskTracker,
    shared: &Arc<Shared>,
    ready: &CancellationToken,
) -> io::Result<H3Upload> {
    let request = h3_request(Method::POST, options, Some(session), None)?;
    let stream = bounded(async { sender.send_request(request).await.map_err(h3_error) }).await?;
    let (send, mut recv) = stream.split();
    let finished = CancellationToken::new();
    let response_finished = finished.clone();
    let ready = ready.clone();
    let task = spawn_response(tracker, shared, async move {
        let response = {
            let response = recv.recv_response();
            tokio::pin!(response);
            tokio::select! {
                result = &mut response => result.map_err(h3_error)?,
                _ = response_finished.cancelled() => bounded(async { response.await.map_err(h3_error) }).await?,
            }
        };
        ensure_ok("XHTTP/3上行", response.status())?;
        ready.cancel();
        let drain = h3_drain_post(&mut recv);
        tokio::pin!(drain);
        tokio::select! {
            result = &mut drain => result,
            _ = response_finished.cancelled() => bounded(drain).await,
        }
    });
    Ok((send, task, finished))
}

async fn h3_finish_upload(
    send: &mut RequestStream<H3SendStream<Bytes>, Bytes>,
    finished: &CancellationToken,
) -> io::Result<()> {
    bounded(async { send.finish().await.map_err(h3_error) }).await?;
    finished.cancel();
    Ok(())
}

pub(super) async fn h3_stream_up_manager(
    upload: H3Upload,
    mut rx: mpsc::Receiver<Upload>,
    ready: CancellationToken,
) -> io::Result<()> {
    let (mut send, response, finished) = upload;
    while let Some(command) = rx.recv().await {
        match command {
            Upload::Data(chunk) => {
                bounded(async { send.send_data(Bytes::from(chunk)).await.map_err(h3_error) })
                    .await?;
                ready.cancel();
            }
            Upload::Flush(ack) => {
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                h3_finish_upload(&mut send, &finished).await?;
                join_response(response).await?;
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    Ok(())
}

pub(super) fn h3_packet_up<S>(
    sender: H3Sender,
    options: &ClientOptions,
    downlink: Option<DownlinkStarter>,
    shared: Arc<Shared>,
    lifetime: Lifetime,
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
            h3_downlink_get(get_sender, &get_options, &get_session, out, false).await
        }
    });
    spawn_io(
        tracker,
        &shared,
        h3_packet_up_manager(sender.clone(), options.clone(), session, rx, started),
    );
    Ok(XhttpStream::new(
        out_rx,
        tx,
        KeepAlive::H3(sender),
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

pub(super) async fn h3_packet_up_manager(
    mut sender: H3Sender,
    options: ClientOptions,
    session: String,
    mut rx: mpsc::Receiver<Upload>,
    started: oneshot::Sender<()>,
) -> io::Result<()> {
    let mut seq = 0u64;
    let mut started = Some(started);
    while let Some(command) = rx.recv().await {
        match command {
            Upload::Data(payload) => {
                bounded(h3_post_block(&mut sender, &options, &session, seq, payload)).await?;
                seq = seq.checked_add(1).ok_or_else(|| invalid("XHTTP序号溢出"))?;
                if let Some(started) = started.take() {
                    let _ = started.send(());
                }
            }
            Upload::Flush(ack) => {
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn h3_post_block(
    sender: &mut H3Sender,
    options: &ClientOptions,
    session: &str,
    seq: u64,
    payload: Vec<u8>,
) -> io::Result<()> {
    let request = h3_request(Method::POST, options, Some(session), Some(seq))?;
    let mut stream = sender.send_request(request).await.map_err(h3_error)?;
    stream
        .send_data(Bytes::from(payload))
        .await
        .map_err(h3_error)?;
    stream.finish().await.map_err(h3_error)?;
    let response = stream.recv_response().await.map_err(h3_error)?;
    ensure_ok("XHTTP/3上行", response.status())?;
    h3_drain_post(&mut stream).await
}

async fn h3_drain_post<S: h3::quic::RecvStream>(
    stream: &mut RequestStream<S, Bytes>,
) -> io::Result<()> {
    let mut total = 0usize;
    while let Some(chunk) = stream.recv_data().await.map_err(h3_error)? {
        total += chunk.remaining();
        if total > MAX_POST_RESPONSE {
            return Err(invalid("XHTTP上行响应体过大"));
        }
    }
    stream.recv_trailers().await.map_err(h3_error)?;
    Ok(())
}

pub(super) async fn h3_downlink_get(
    mut sender: H3Sender,
    options: &ClientOptions,
    session: &str,
    out: mpsc::Sender<Vec<u8>>,
    retry: bool,
) -> io::Result<()> {
    for attempt in 0..8 {
        let request = h3_request(Method::GET, options, Some(session), None)?;
        let mut stream =
            bounded(async { sender.send_request(request).await.map_err(h3_error) }).await?;
        bounded(async { stream.finish().await.map_err(h3_error) }).await?;
        let response = bounded(async { stream.recv_response().await.map_err(h3_error) }).await?;
        if retry && response.status() == StatusCode::NOT_FOUND && attempt < 7 {
            bounded(h3_drain_post(&mut stream)).await?;
            tokio::time::sleep(Duration::from_millis(5 << attempt.min(5))).await;
            continue;
        }
        ensure_ok("XHTTP/3下行", response.status())?;
        let (_send, recv) = stream.split();
        return h3_download(recv, out).await;
    }
    Err(invalid("XHTTP下行重试耗尽"))
}

pub(super) async fn h3_download(
    recv: RequestStream<H3RecvStream, Bytes>,
    out: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut body = H3BodyReader::new(recv);
    let mut bytes = vec![0u8; MAX_BLOCK];
    loop {
        let n = body.read(&mut bytes).await?;
        if n == 0 {
            return Ok(());
        }
        out.send(bytes[..n].to_vec()).await.map_err(|_| closed())?;
    }
}

async fn h3_upload_pump(
    mut send: RequestStream<H3SendStream<Bytes>, Bytes>,
    mut rx: mpsc::Receiver<Upload>,
    ready: Option<CancellationToken>,
    finished: Option<CancellationToken>,
) -> io::Result<()> {
    while let Some(command) = rx.recv().await {
        match command {
            Upload::Data(chunk) => {
                // vendor的send_data会poll_ready到整个帧已写入Quinn，非仅本地排队。
                bounded(async { send.send_data(Bytes::from(chunk)).await.map_err(h3_error) })
                    .await?;
                if let Some(ready) = &ready {
                    ready.cancel();
                }
            }
            Upload::Flush(ack) => {
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                bounded(async { send.finish().await.map_err(h3_error) }).await?;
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

struct H3BodyReader {
    recv: RequestStream<H3RecvStream, Bytes>,
    current: Bytes,
    offset: usize,
}

impl H3BodyReader {
    fn new(recv: RequestStream<H3RecvStream, Bytes>) -> Self {
        Self {
            recv,
            current: Bytes::new(),
            offset: 0,
        }
    }
}

impl AsyncRead for H3BodyReader {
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
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(this.recv.poll_recv_data(cx)) {
                Ok(Some(mut next)) => {
                    let size = next.remaining();
                    if size > MAX_BLOCK {
                        return Poll::Ready(Err(invalid("XHTTP/3下行块超过64KiB")));
                    }
                    this.current = next.copy_to_bytes(size);
                    this.offset = 0;
                }
                Ok(None) => return Poll::Ready(Ok(())),
                Err(error) => return Poll::Ready(Err(h3_error(error))),
            }
        }
    }
}
