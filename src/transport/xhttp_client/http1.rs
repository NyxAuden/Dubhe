//! XHTTP 客户端 HTTP/1.1 承载与分块读写。

use super::*;

// ---------------------------------------------------------------------------
// HTTP/1.1
// ---------------------------------------------------------------------------

pub(super) struct H1ResponseHead {
    pub(super) status: StatusCode,
    pub(super) chunked: bool,
    pub(super) length: Option<usize>,
}

/// 经 `BufReader` 批量读取响应头并精确停在 `\r\n\r\n`，避免逐字节 syscall 且不吞掉后续正文。
pub(super) async fn read_h1_response_head<R: AsyncBufRead + Unpin>(
    read: &mut R,
) -> io::Result<H1ResponseHead> {
    // 允许少量 1xx 临时响应；其余状态原样返回给调用方判断。
    for _ in 0..4 {
        let mut raw = Vec::with_capacity(256);
        loop {
            let available = read.fill_buf().await.map_err(|error| {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "XHTTP 响应头被截断")
                } else {
                    error
                }
            })?;
            if available.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "XHTTP 响应头被截断",
                ));
            }
            let old_len = raw.len();
            let budget = (MAX_HEAD + 1).saturating_sub(old_len);
            let take = available.len().min(budget);
            raw.extend_from_slice(&available[..take]);
            let search_from = old_len.saturating_sub(3);
            if let Some(pos) = raw[search_from..]
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
            {
                let end = search_from + pos + 4;
                let consumed = end - old_len;
                raw.truncate(end);
                read.consume(consumed);
                if raw.len() > MAX_HEAD {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "XHTTP 响应头过长",
                    ));
                }
                break;
            }
            read.consume(take);
            if raw.len() > MAX_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XHTTP 响应头过长",
                ));
            }
        }
        let text = std::str::from_utf8(&raw)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP 响应头非 UTF8"))?;
        let mut lines = text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let mut parts = status_line.split_whitespace();
        let version = parts.next().unwrap_or("");
        if !version.starts_with("HTTP/1.") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP 响应状态行非法",
            ));
        }
        let status = parts
            .next()
            .and_then(|text| text.parse::<u16>().ok())
            .and_then(|code| StatusCode::from_u16(code).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "XHTTP 响应状态码非法"))?;

        let mut chunked = false;
        let mut length = None;
        let mut count = 0usize;
        for line in lines {
            if line.is_empty() {
                break;
            }
            count += 1;
            if count > 64 {
                return Err(invalid("XHTTP响应头数量超限"));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| invalid("XHTTP响应头非法"))?;
            http::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| invalid("响应头名称非法"))?;
            http::header::HeaderValue::from_str(value.trim())
                .map_err(|_| invalid("响应头值非法"))?;
            if name.eq_ignore_ascii_case("transfer-encoding") {
                if chunked || !value.trim().eq_ignore_ascii_case("chunked") {
                    return Err(invalid("XHTTP响应Transfer-Encoding非法"));
                }
                chunked = true;
            }
            if name.eq_ignore_ascii_case("content-length") {
                let parsed = value
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| invalid("响应长度非法"))?;
                if length.is_some() {
                    return Err(invalid("重复响应Content-Length"));
                }
                length = Some(parsed);
            }
        }
        if chunked && length.is_some() {
            return Err(invalid("响应同时声明长度和chunked"));
        }
        if status.is_informational() {
            if status == StatusCode::SWITCHING_PROTOCOLS {
                return Err(invalid("XHTTP不接受协议升级"));
            }
            continue;
        }
        return Ok(H1ResponseHead {
            status,
            chunked,
            length,
        });
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "XHTTP 临时响应过多",
    ))
}

pub(super) fn require_chunked(response: &H1ResponseHead) -> io::Result<()> {
    if response.chunked {
        Ok(())
    } else {
        Err(invalid("XHTTP/1.1下行响应不是chunked编码"))
    }
}

pub(super) async fn drain_h1_response<R: AsyncRead + Unpin>(
    read: R,
    response: H1ResponseHead,
) -> io::Result<()> {
    bounded(async move {
        // 不需要装箱，分别复用同一个有界排空器。
        if response.chunked {
            drain_small(H1BodyReader::new(read)).await
        } else if let Some(length) = response.length {
            if length > MAX_POST_RESPONSE {
                return Err(invalid("XHTTP上行响应体过大"));
            }
            let mut body = read.take(length as u64);
            let mut bytes = Vec::new();
            body.read_to_end(&mut bytes).await?;
            if bytes.len() != length {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "POST响应体截断",
                ));
            }
            Ok(())
        } else {
            drain_small(read).await
        }
    })
    .await
}

async fn drain_small<R: AsyncRead + Unpin>(mut read: R) -> io::Result<()> {
    let mut total = 0;
    let mut bytes = [0u8; 4096];
    loop {
        let n = read.read(&mut bytes).await?;
        if n == 0 {
            return Ok(());
        }
        total += n;
        if total > MAX_POST_RESPONSE {
            return Err(invalid("XHTTP上行响应体过大"));
        }
    }
}

/// 上行命令按序执行；Flush确认必须等到底层flush，不能只检查本地队列。
pub(super) async fn h1_upload_pump<W: AsyncWrite + Unpin>(
    mut write: W,
    mut rx: mpsc::Receiver<Upload>,
    mut started: Option<oneshot::Sender<()>>,
) -> io::Result<()> {
    while let Some(command) = rx.recv().await {
        match command {
            Upload::Data(chunk) => {
                bounded(async {
                    write
                        .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                        .await?;
                    write.write_all(&chunk).await?;
                    write.write_all(b"\r\n").await?;
                    write.flush().await
                })
                .await?;
                if let Some(started) = started.take() {
                    let _ = started.send(());
                }
            }
            Upload::Flush(ack) => {
                bounded(write.flush()).await?;
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                bounded(async {
                    write.write_all(b"0\r\n\r\n").await?;
                    write.flush().await?;
                    write.shutdown().await
                })
                .await?;
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    Ok(())
}

pub(super) async fn h1_downlink_pump<R: AsyncRead + Unpin>(
    mut body: H1BodyReader<R>,
    out: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut buffer = vec![0u8; MAX_BLOCK];
    loop {
        let n = body.read(&mut buffer).await?;
        if n == 0 {
            return Ok(());
        }
        out.send(buffer[..n].to_vec()).await.map_err(|_| closed())?;
    }
}

pub(super) async fn h1_downlink_get(
    opener: OpenStream,
    options: &ClientOptions,
    session: &str,
    out: mpsc::Sender<Vec<u8>>,
    retry: bool,
) -> io::Result<()> {
    for attempt in 0..8 {
        let mut stream = bounded(opener()).await?;
        let head = h1_request(Method::GET, options, Some(session), None, Some(0))?;
        bounded(async {
            stream.write_all(head.as_bytes()).await?;
            stream.flush().await
        })
        .await?;
        let mut stream = BufReader::with_capacity(4096, stream);
        let response = bounded(read_h1_response_head(&mut stream)).await?;
        if retry && response.status == StatusCode::NOT_FOUND && attempt < 7 {
            drop(stream);
            tokio::time::sleep(Duration::from_millis(5 << attempt.min(5))).await;
            continue;
        }
        ensure_ok("XHTTP/1.1下行", response.status)?;
        require_chunked(&response)?;
        return h1_downlink_pump(H1BodyReader::new(stream), out).await;
    }
    Err(invalid("XHTTP/1.1下行重试耗尽"))
}

/// 上传响应单独驱动；同一隧道最多一个POST响应任务，错误进入共享状态。
pub(super) fn spawn_response<F>(
    tracker: &TaskTracker,
    shared: &Arc<Shared>,
    future: F,
) -> tokio::task::JoinHandle<io::Result<()>>
where
    F: Future<Output = io::Result<()>> + Send + 'static,
{
    let shared = shared.clone();
    tracker.spawn(async move {
        tokio::select! {
            biased;
            _ = shared.cancel.cancelled() => Err(closed()),
            result = future => {
                if let Err(error) = &result {
                    shared.fail(io::Error::new(error.kind(), error.to_string()));
                }
                result
            }
        }
    })
}

pub(super) async fn join_response(task: tokio::task::JoinHandle<io::Result<()>>) -> io::Result<()> {
    bounded(async { task.await.map_err(io::Error::other)? }).await
}

pub(super) async fn h1_start_upload(
    mut stream: Upstream,
    options: &ClientOptions,
    session: &str,
    tracker: &TaskTracker,
    shared: &Arc<Shared>,
) -> io::Result<(
    tokio::io::WriteHalf<Upstream>,
    tokio::task::JoinHandle<io::Result<()>>,
    CancellationToken,
)> {
    let head = h1_request(Method::POST, options, Some(session), None, None)?;
    bounded(async {
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await
    })
    .await?;
    let (read, write) = tokio::io::split(stream);
    let finished = CancellationToken::new();
    let response_finished = finished.clone();
    let response = spawn_response(tracker, shared, async move {
        let mut read = BufReader::with_capacity(4096, read);
        let response = {
            let response = read_h1_response_head(&mut read);
            tokio::pin!(response);
            tokio::select! {
                result = &mut response => result?,
                _ = response_finished.cancelled() => bounded(response).await?,
            }
        };
        ensure_ok("XHTTP/1.1上行", response.status)?;
        drain_h1_response(read, response).await
    });
    Ok((write, response, finished))
}

// 上行管理器的固定句柄集合；拆分只会让生命周期更难表达。
#[allow(clippy::too_many_arguments)]
pub(super) async fn h1_stream_up_manager(
    initial: Upstream,
    _opener: OpenStream,
    options: ClientOptions,
    session: String,
    rx: mpsc::Receiver<Upload>,
    started: oneshot::Sender<()>,
    tracker: TaskTracker,
    shared: Arc<Shared>,
) -> io::Result<()> {
    let (write, response, finished) =
        h1_start_upload(initial, &options, &session, &tracker, &shared).await?;
    h1_upload_pump(write, rx, Some(started)).await?;
    finished.cancel();
    join_response(response).await
}

/// 每个POST独占连接；仅有一个顺序上传任务及一个GET任务，不按块派生任务。
pub(super) async fn h1_packet_up_manager(
    initial: Upstream,
    opener: OpenStream,
    options: ClientOptions,
    session: String,
    mut rx: mpsc::Receiver<Upload>,
    started: oneshot::Sender<()>,
) -> io::Result<()> {
    let mut initial = Some(initial);
    let mut started = Some(started);
    let mut seq = 0u64;
    while let Some(command) = rx.recv().await {
        match command {
            Upload::Data(payload) => {
                let mut stream = match initial.take() {
                    Some(stream) => stream,
                    None => bounded(opener()).await?,
                };
                let head = h1_request(
                    Method::POST,
                    &options,
                    Some(&session),
                    Some(seq),
                    Some(payload.len()),
                )?;
                bounded(async {
                    stream.write_all(head.as_bytes()).await?;
                    stream.write_all(&payload).await?;
                    stream.flush().await
                })
                .await?;
                let mut reader = BufReader::with_capacity(4096, stream);
                let response = bounded(read_h1_response_head(&mut reader)).await?;
                ensure_ok("XHTTP/1.1上行", response.status)?;
                drain_h1_response(reader, response).await?;
                seq = seq.checked_add(1).ok_or_else(|| invalid("XHTTP序号溢出"))?;
                if let Some(started) = started.take() {
                    let _ = started.send(());
                }
            }
            Upload::Flush(ack) => {
                let _ = ack.send(());
            }
            Upload::Shutdown(ack) => {
                // packet-up线上没有结束上传的保留帧；不能伪造空POST当作FIN。
                let _ = ack.send(());
                return Ok(());
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ChunkState {
    Size,
    Data,
    DataCrlf,
    Trailer,
    Done,
}

/// chunked 请求体的流式解码器；只缓冲元数据，块内容直接交给调用方。
pub(super) struct H1BodyReader<R> {
    inner: R,
    buffer: Vec<u8>,
    offset: usize,
    remaining: usize,
    state: ChunkState,
    eof: bool,
    trailer_bytes: usize,
}

impl<R> H1BodyReader<R> {
    pub(super) fn new(inner: R) -> Self {
        Self {
            inner,
            buffer: Vec::new(),
            offset: 0,
            remaining: 0,
            state: ChunkState::Size,
            eof: false,
            trailer_bytes: 0,
        }
    }

    fn compact(&mut self) {
        if self.offset == self.buffer.len() {
            self.buffer.clear();
            self.offset = 0;
        }
    }
}

impl<R: AsyncRead + Unpin> H1BodyReader<R> {
    fn read_more(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut chunk = [0u8; 4096];
        let mut read = ReadBuf::new(&mut chunk);
        std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read))?;
        let filled = read.filled();
        if filled.is_empty() {
            self.eof = true;
        } else {
            self.buffer.extend_from_slice(filled);
        }
        Poll::Ready(Ok(()))
    }

    fn take_line(&mut self) -> io::Result<Option<Vec<u8>>> {
        let Some(end) = self.buffer[self.offset..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|index| self.offset + index)
        else {
            return Ok(None);
        };
        if end - self.offset > MAX_HEAD {
            return Err(invalid("XHTTP chunk元数据行过长"));
        }
        let line = self.buffer[self.offset..end].to_vec();
        self.offset = end + 2;
        self.compact();
        Ok(Some(line))
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for H1BodyReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            let this = &mut *self;
            match this.state {
                ChunkState::Size => {
                    if let Some(line) = this.take_line()? {
                        let text = std::str::from_utf8(&line).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "chunk 长度非 ASCII")
                        })?;
                        let size =
                            usize::from_str_radix(text.split(';').next().unwrap_or("").trim(), 16)
                                .map_err(|_| {
                                    io::Error::new(io::ErrorKind::InvalidData, "非法 chunk 长度")
                                })?;
                        if size > MAX_DOWNLINK_CHUNK {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "XHTTP 下行块过大",
                            )));
                        }
                        if size == 0 {
                            this.state = ChunkState::Trailer;
                        } else {
                            this.remaining = size;
                            this.state = ChunkState::Data;
                        }
                        continue;
                    }
                    if this.eof {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunk 长度被截断",
                        )));
                    }
                    if this.buffer.len() - this.offset > MAX_HEAD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk 长度行过长",
                        )));
                    }
                    std::task::ready!(this.read_more(cx))?;
                }
                ChunkState::Data => {
                    if this.remaining == 0 {
                        this.state = ChunkState::DataCrlf;
                        continue;
                    }
                    let available = this.buffer.len() - this.offset;
                    if available > 0 {
                        let take = available.min(this.remaining).min(buf.remaining());
                        buf.put_slice(&this.buffer[this.offset..this.offset + take]);
                        this.offset += take;
                        this.remaining -= take;
                        this.compact();
                        return Poll::Ready(Ok(()));
                    }
                    if this.eof {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunk 正文被截断",
                        )));
                    }
                    std::task::ready!(this.read_more(cx))?;
                }
                ChunkState::DataCrlf => {
                    if this.buffer.len() - this.offset < 2 {
                        if this.eof {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "chunk 结尾被截断",
                            )));
                        }
                        std::task::ready!(this.read_more(cx))?;
                        continue;
                    }
                    if &this.buffer[this.offset..this.offset + 2] != b"\r\n" {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk 结尾非法",
                        )));
                    }
                    this.offset += 2;
                    this.compact();
                    this.state = ChunkState::Size;
                }
                ChunkState::Trailer => {
                    if let Some(line) = this.take_line()? {
                        this.trailer_bytes += line.len() + 2;
                        if this.trailer_bytes > MAX_HEAD {
                            return Poll::Ready(Err(invalid("XHTTP trailer总量超限")));
                        }
                        if line.is_empty() {
                            this.state = ChunkState::Done;
                        } else if !line.contains(&b':') {
                            return Poll::Ready(Err(invalid("XHTTP trailer格式非法")));
                        }
                        continue;
                    }
                    if this.eof {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunk trailer 被截断",
                        )));
                    }
                    if this.buffer.len() - this.offset > MAX_HEAD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk trailer 过长",
                        )));
                    }
                    std::task::ready!(this.read_more(cx))?;
                }
                ChunkState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}
