//! HTTP/2 与 HTTP/3 共享的 XHTTP 客户端静态分发状态机。
//!
//! 全路径使用泛型 `C: HxClient` 单态化，零 `Box<dyn Trait>` 与虚表开销。

use super::*;

pub(super) trait HxClient: Clone + Send + 'static {
    const LABEL: &'static str;
    const UPLOAD_LABEL: &'static str;
    const DOWNLINK_LABEL: &'static str;

    type Send: Send + 'static;
    type Recv: Send + 'static;
    type RespHandle: Send + 'static;

    fn into_keepalive(self) -> KeepAlive;

    fn open(
        &mut self,
        method: Method,
        options: &ClientOptions,
        session: Option<&str>,
        seq: Option<u64>,
        end_stream: bool,
    ) -> impl Future<Output = io::Result<(Self::RespHandle, Self::Send)>> + Send;

    fn wait_response(
        handle: Self::RespHandle,
    ) -> impl Future<Output = io::Result<(StatusCode, Self::Recv)>> + Send;

    fn send_chunk(
        &self,
        send: &mut Self::Send,
        data: Vec<u8>,
    ) -> impl Future<Output = io::Result<()>> + Send;

    fn end_send(&self, send: &mut Self::Send) -> impl Future<Output = io::Result<()>> + Send;

    fn flush_barrier(&self) -> impl Future<Output = io::Result<()>> + Send {
        std::future::ready(Ok(()))
    }

    fn recv_chunk(recv: &mut Self::Recv) -> impl Future<Output = io::Result<Option<Bytes>>> + Send;

    fn release_recv(_recv: &mut Self::Recv, _len: usize) -> io::Result<()> {
        Ok(())
    }

    fn drain_post(recv: &mut Self::Recv) -> impl Future<Output = io::Result<()>> + Send;
}

pub(super) async fn hx_connect<S, C: HxClient>(
    client: C,
    mode: Mode,
    options: &ClientOptions,
    downlink: Option<DownlinkStarter>,
    shared: Arc<Shared>,
    lifetime: Lifetime,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>> {
    match mode {
        Mode::StreamOne => hx_stream_one(client, options, shared, lifetime, tracker).await,
        Mode::StreamUp => hx_stream_up(client, options, downlink, shared, lifetime, tracker).await,
        Mode::PacketUp => hx_packet_up(client, options, downlink, shared, lifetime, tracker),
        Mode::Auto => unreachable!("auto已归一化"),
    }
}

async fn hx_stream_one<S, C: HxClient>(
    mut client: C,
    options: &ClientOptions,
    shared: Arc<Shared>,
    lifetime: Lifetime,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>> {
    let (resp, send) = client
        .open(Method::POST, options, None, None, false)
        .await?;
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let (out, out_rx) = mpsc::channel(READ_QUEUE);
    spawn_io(
        tracker,
        &shared,
        hx_upload_loop(client.clone(), send, rx, true, None, None),
    );
    spawn_io(tracker, &shared, async move {
        let (status, recv) = bounded(C::wait_response(resp)).await?;
        ensure_ok(C::LABEL, status)?;
        hx_download::<C>(recv, out).await
    });
    Ok(XhttpStream::new(
        out_rx,
        tx,
        client.into_keepalive(),
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

async fn hx_stream_up<S, C: HxClient>(
    mut client: C,
    options: &ClientOptions,
    downlink: Option<DownlinkStarter>,
    shared: Arc<Shared>,
    lifetime: Lifetime,
    tracker: &TaskTracker,
) -> io::Result<XhttpStream<S>> {
    let session = unique_session_id()?;
    let ready = CancellationToken::new();
    let (send, task, finished) =
        hx_start_upload(&mut client, options, &session, tracker, &shared, &ready).await?;
    let (tx, rx) = mpsc::channel(WRITE_QUEUE);
    let (out, out_rx) = mpsc::channel(READ_QUEUE);
    spawn_io(
        tracker,
        &shared,
        hx_upload_loop(
            client.clone(),
            send,
            rx,
            false,
            Some(ready.clone()),
            Some((task, finished)),
        ),
    );
    let get_client = client.clone();
    let get_options = options.clone();
    spawn_io(tracker, &shared, async move {
        ready.cancelled().await;
        if let Some(starter) = downlink {
            starter(session, out, true).await
        } else {
            hx_downlink_get(get_client, &get_options, &session, out, true).await
        }
    });
    Ok(XhttpStream::new(
        out_rx,
        tx,
        client.into_keepalive(),
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

async fn hx_start_upload<C: HxClient>(
    client: &mut C,
    options: &ClientOptions,
    session: &str,
    tracker: &TaskTracker,
    shared: &Arc<Shared>,
    ready: &CancellationToken,
) -> io::Result<(
    C::Send,
    tokio::task::JoinHandle<io::Result<()>>,
    CancellationToken,
)> {
    let (resp, send) = client
        .open(Method::POST, options, Some(session), None, false)
        .await?;
    let finished = CancellationToken::new();
    let response_finished = finished.clone();
    let ready = ready.clone();
    let task = spawn_response(tracker, shared, async move {
        let wait = C::wait_response(resp);
        tokio::pin!(wait);
        let (status, mut recv) = tokio::select! {
            result = &mut wait => result?,
            _ = response_finished.cancelled() => bounded(wait).await?,
        };
        ensure_ok(C::UPLOAD_LABEL, status)?;
        ready.cancel();
        let drain = C::drain_post(&mut recv);
        tokio::pin!(drain);
        tokio::select! {
            result = &mut drain => result,
            _ = response_finished.cancelled() => bounded(drain).await,
        }
    });
    Ok((send, task, finished))
}

/// stream-one（`flush_each = true`）与 stream-up（`flush_each = false`）共用上行循环。
async fn hx_upload_loop<C: HxClient>(
    client: C,
    mut send: C::Send,
    mut rx: mpsc::Receiver<Upload>,
    flush_each: bool,
    ready: Option<CancellationToken>,
    response: Option<(tokio::task::JoinHandle<io::Result<()>>, CancellationToken)>,
) -> io::Result<()> {
    while let Some(command) = rx.recv().await {
        match command {
            Upload::Data(chunk) => {
                bounded(client.send_chunk(&mut send, chunk)).await?;
                if flush_each {
                    client.flush_barrier().await?;
                }
                if let Some(ready) = &ready {
                    ready.cancel();
                }
            }
            Upload::Flush(ack) => {
                client.flush_barrier().await?;
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                bounded(client.end_send(&mut send)).await?;
                client.flush_barrier().await?;
                if let Some((task, finished)) = response {
                    finished.cancel();
                    join_response(task).await?;
                }
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    Ok(())
}

fn hx_packet_up<S, C: HxClient>(
    client: C,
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
    let get_client = client.clone();
    let get_options = options.clone();
    let get_session = session.clone();
    spawn_io(tracker, &shared, async move {
        wait_started.await.map_err(|_| closed())?;
        if let Some(starter) = downlink {
            starter(get_session, out, true).await
        } else {
            hx_downlink_get(get_client, &get_options, &get_session, out, false).await
        }
    });
    spawn_io(
        tracker,
        &shared,
        hx_packet_up_manager(client.clone(), options.clone(), session, rx, started),
    );
    Ok(XhttpStream::new(
        out_rx,
        tx,
        client.into_keepalive(),
        shared,
        lifetime,
        options.max_post_bytes,
    ))
}

async fn hx_packet_up_manager<C: HxClient>(
    mut client: C,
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
                bounded(hx_post_block(&mut client, &options, &session, seq, payload)).await?;
                seq = seq.checked_add(1).ok_or_else(|| invalid("XHTTP序号溢出"))?;
                if let Some(started) = started.take() {
                    let _ = started.send(());
                }
            }
            Upload::Flush(ack) => {
                client.flush_barrier().await?;
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                client.flush_barrier().await?;
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn hx_post_block<C: HxClient>(
    client: &mut C,
    options: &ClientOptions,
    session: &str,
    seq: u64,
    payload: Vec<u8>,
) -> io::Result<()> {
    let (resp, mut send) = client
        .open(Method::POST, options, Some(session), Some(seq), false)
        .await?;
    client.send_chunk(&mut send, payload).await?;
    client.end_send(&mut send).await?;
    let (status, mut recv) = C::wait_response(resp).await?;
    ensure_ok(C::UPLOAD_LABEL, status)?;
    C::drain_post(&mut recv).await
}

pub(super) async fn hx_downlink_get<C: HxClient>(
    mut client: C,
    options: &ClientOptions,
    session: &str,
    out: mpsc::Sender<Vec<u8>>,
    retry: bool,
) -> io::Result<()> {
    for attempt in 0..8 {
        let (resp, send) = client
            .open(Method::GET, options, Some(session), None, true)
            .await?;
        drop(send);
        let (status, mut recv) = bounded(C::wait_response(resp)).await?;
        if retry && status == StatusCode::NOT_FOUND && attempt < 7 {
            bounded(C::drain_post(&mut recv)).await?;
            tokio::time::sleep(Duration::from_millis(5 << attempt.min(5))).await;
            continue;
        }
        ensure_ok(C::DOWNLINK_LABEL, status)?;
        return hx_download::<C>(recv, out).await;
    }
    Err(invalid("XHTTP下行重试耗尽"))
}

async fn hx_download<C: HxClient>(mut recv: C::Recv, out: mpsc::Sender<Vec<u8>>) -> io::Result<()> {
    while let Some(chunk) = C::recv_chunk(&mut recv).await? {
        let len = chunk.len();
        if len == 0 {
            continue;
        }
        for piece in chunk.chunks(MAX_BLOCK) {
            out.send(piece.to_vec()).await.map_err(|_| closed())?;
        }
        C::release_recv(&mut recv, len)?;
    }
    Ok(())
}
