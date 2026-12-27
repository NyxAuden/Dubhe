use super::*;

/// 业务函数结束时异步完成HTTP流的最终帧（chunk结束或h2 END_STREAM）。
pub(super) struct FinishOnDrop<W: AsyncWrite + Unpin + Send + 'static> {
    pub(super) inner: Option<W>,
}

impl<W: AsyncWrite + Unpin + Send + 'static> FinishOnDrop<W> {
    pub(super) fn new(inner: W) -> Self {
        Self { inner: Some(inner) }
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static> AsyncWrite for FinishOnDrop<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_write(cx, buf),
            None => Poll::Ready(Err(closed())),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_flush(cx),
            None => Poll::Ready(Err(closed())),
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl<W: AsyncWrite + Unpin + Send + 'static> Drop for FinishOnDrop<W> {
    fn drop(&mut self) {
        if let (Some(mut inner), Ok(handle)) =
            (self.inner.take(), tokio::runtime::Handle::try_current())
        {
            handle.spawn(async move {
                let _ = inner.shutdown().await;
            });
        }
    }
}

/// 下行 chunked 编码；与 `ChunkedReader` 对称，流结束在 Drop 时补齐终止块。
pub(super) struct ChunkedReader<R> {
    pub(super) inner: R,
    pub(super) buffer: Vec<u8>,
    pub(super) offset: usize,
    pub(super) remaining: usize,
    pub(super) state: ChunkState,
    pub(super) eof: bool,
}

pub(super) enum ChunkState {
    Size,
    Data,
    DataCrlf,
    Trailer,
    Done,
}

impl<R> ChunkedReader<R> {
    pub(super) fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            inner,
            buffer: prefix,
            offset: 0,
            remaining: 0,
            state: ChunkState::Size,
            eof: false,
        }
    }

    pub(super) fn compact(&mut self) {
        if self.offset == self.buffer.len() {
            self.buffer.clear();
            self.offset = 0;
        }
    }
}

impl<R: AsyncRead + Unpin> ChunkedReader<R> {
    pub(super) fn read_more(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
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

    pub(super) fn take_line(&mut self) -> io::Result<Option<Vec<u8>>> {
        let Some(end) = self.buffer[self.offset..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|index| self.offset + index)
        else {
            return Ok(None);
        };
        let line = self.buffer[self.offset..end].to_vec();
        self.offset = end + 2;
        self.compact();
        Ok(Some(line))
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ChunkedReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match self.state {
                ChunkState::Size => {
                    if let Some(line) = self.take_line()? {
                        let text = std::str::from_utf8(&line).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidData, "chunk长度非ASCII")
                        })?;
                        let size =
                            usize::from_str_radix(text.split(';').next().unwrap_or("").trim(), 16)
                                .map_err(|_| {
                                    io::Error::new(io::ErrorKind::InvalidData, "非法chunk长度")
                                })?;
                        if size == 0 {
                            self.state = ChunkState::Trailer;
                        } else {
                            self.remaining = size;
                            self.state = ChunkState::Data;
                        }
                        continue;
                    }
                    if self.eof {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunk长度被截断",
                        )));
                    }
                    if self.buffer.len() - self.offset > MAX_HEAD {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk长度行过长",
                        )));
                    }
                    std::task::ready!(self.read_more(cx))?;
                }
                ChunkState::Data => {
                    if self.remaining == 0 {
                        self.state = ChunkState::DataCrlf;
                        continue;
                    }
                    let available = self.buffer.len() - self.offset;
                    if available > 0 {
                        let take = available.min(self.remaining).min(buf.remaining());
                        buf.put_slice(&self.buffer[self.offset..self.offset + take]);
                        self.offset += take;
                        self.remaining -= take;
                        self.compact();
                        return Poll::Ready(Ok(()));
                    }
                    if self.eof {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunk正文被截断",
                        )));
                    }
                    std::task::ready!(self.read_more(cx))?;
                }
                ChunkState::DataCrlf => {
                    if self.buffer.len() - self.offset < 2 {
                        if self.eof {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "chunk结尾被截断",
                            )));
                        }
                        std::task::ready!(self.read_more(cx))?;
                        continue;
                    }
                    if &self.buffer[self.offset..self.offset + 2] != b"\r\n" {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk结尾非法",
                        )));
                    }
                    self.offset += 2;
                    self.compact();
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailer => {
                    if let Some(line) = self.take_line()? {
                        if line.is_empty() {
                            self.state = ChunkState::Done;
                        }
                        continue;
                    }
                    if self.eof {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "chunk trailer被截断",
                        )));
                    }
                    std::task::ready!(self.read_more(cx))?;
                }
                ChunkState::Done => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// h1 请求体的两种原始流；h2 DATA 帧始终是原始字节。
pub(super) enum BodyReader<R> {
    Raw(PrefixReader<R>),
    Chunked(ChunkedReader<R>),
}

impl<R: AsyncRead + Unpin> AsyncRead for BodyReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Raw(reader) => Pin::new(reader).poll_read(cx, buf),
            Self::Chunked(reader) => Pin::new(reader).poll_read(cx, buf),
        }
    }
}

pub(crate) use crate::transport::h2_stream::{H2Reader, H2Writer, Tunnel};

/// 排队中的一段负载，连同它占用的字节预算 permit。
///
/// permit 随数据一起入队，整段读完后与缓冲一起释放。
pub(super) type QueuedChunk = (Vec<u8>, OwnedSemaphorePermit);

pub(super) struct ChannelReader {
    pub(super) rx: mpsc::Receiver<QueuedChunk>,
    pub(super) _on_drop: tokio_util::sync::DropGuard,
    pub(super) current: Vec<u8>,
    pub(super) current_budget: Option<OwnedSemaphorePermit>,
    pub(super) offset: usize,
}

impl ChannelReader {
    pub(super) fn new(rx: mpsc::Receiver<QueuedChunk>, lane: &Session) -> Self {
        Self {
            rx,
            _on_drop: lane.reader_closed.clone().drop_guard(),
            current: Vec::new(),
            current_budget: None,
            offset: 0,
        }
    }
}

impl AsyncRead for ChannelReader {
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
                if self.offset == self.current.len() {
                    self.current = Vec::new();
                    self.current_budget = None;
                    self.offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match std::task::ready!(self.rx.poll_recv(cx)) {
                Some((next, _)) if next.is_empty() => continue,
                Some((next, permit)) => {
                    self.current = next;
                    self.current_budget = Some(permit);
                    self.offset = 0;
                }
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

pub(crate) use dubhe_core::stream::PrefixReader;

pub(super) struct ChunkedWriter<W> {
    pub(super) inner: W,
    pub(super) pending: Vec<u8>,
    pub(super) offset: usize,
    pub(super) finished: bool,
}

impl<W> ChunkedWriter<W> {
    pub(super) fn new(inner: W) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            offset: 0,
            finished: false,
        }
    }
}

impl<W: AsyncWrite + Unpin> ChunkedWriter<W> {
    pub(super) fn flush_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.offset < self.pending.len() {
            match std::task::ready!(
                Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.offset..])
            ) {
                Ok(0) => return Poll::Ready(Err(closed())),
                Ok(n) => self.offset += n,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        self.pending.clear();
        self.offset = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ChunkedWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.finished {
            return Poll::Ready(Err(closed()));
        }
        if !this.pending.is_empty() {
            std::task::ready!(this.flush_pending(cx))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut frame = format!("{:x}\r\n", buf.len()).into_bytes();
        frame.extend_from_slice(buf);
        frame.extend_from_slice(b"\r\n");
        this.pending = frame;
        this.offset = 0;
        std::task::ready!(this.flush_pending(cx))?;
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        std::task::ready!(this.flush_pending(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        std::task::ready!(this.flush_pending(cx))?;
        if !this.finished {
            this.finished = true;
            this.pending = b"0\r\n\r\n".to_vec();
            this.offset = 0;
            std::task::ready!(this.flush_pending(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// `H2Reader` / `H2Writer` 已上提至 `crate::transport::h2_stream`。

#[derive(Default)]
pub(super) struct H2SendWake {
    pub(super) write: AtomicWaker,
    pub(super) reset: AtomicWaker,
}

impl Wake for H2SendWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.reset.wake();
        self.write.wake();
    }
}

#[derive(Clone)]
pub(super) struct CancellableH2Writer {
    pub(super) inner: Arc<Mutex<H2Writer>>,
    pub(super) wake: Arc<H2SendWake>,
}

impl CancellableH2Writer {
    pub(super) async fn cancelled(&self) {
        let waker = Waker::from(self.wake.clone());
        let _ = std::future::poll_fn(|cx| {
            self.wake.reset.register(cx.waker());
            crate::sync::locked(&self.inner)
                .send
                .poll_reset(&mut TaskContext::from_waker(&waker))
        })
        .await;
    }
}

impl AsyncWrite for CancellableH2Writer {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // h2 的 reset 和写额度共用一个唤醒槽；Mux 可能从另一个任务写入。
        self.wake.write.register(cx.waker());
        let waker = Waker::from(self.wake.clone());
        Pin::new(&mut *crate::sync::locked(&self.inner))
            .poll_write(&mut TaskContext::from_waker(&waker), buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *crate::sync::locked(&self.inner)).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *crate::sync::locked(&self.inner)).poll_shutdown(cx)
    }
}

pub(super) fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

pub(super) fn find_line_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(2).position(|w| w == b"\r\n")
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_parse_head(bytes: &[u8]) {
    let _ = parse_head(bytes);
}

pub(super) fn parse_head(bytes: &[u8]) -> io::Result<Head> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP请求头非法",
            ));
        }
    }
    let method = Method::from_bytes(request.method.unwrap_or("").as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP方法非法"))?;
    let target = request.path.unwrap_or("").to_owned();
    let mut map = HeaderMap::new();
    for header in request.headers {
        let name = http::header::HeaderName::from_bytes(header.name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP头名非法"))?;
        let value = http::header::HeaderValue::from_bytes(header.value)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP头值非法"))?;
        map.append(name, value);
    }
    let body = body_kind(&map)?;
    Ok(Head {
        method,
        target,
        headers: map,
        body,
    })
}

pub(super) fn body_kind(headers: &HeaderMap) -> io::Result<BodyKind> {
    if headers.get_all(http::header::CONTENT_LENGTH).iter().count() > 1
        || headers
            .get_all(http::header::TRANSFER_ENCODING)
            .iter()
            .count()
            > 1
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP重复关键头",
        ));
    }
    let length = headers.get(http::header::CONTENT_LENGTH);
    let transfer = headers.get(http::header::TRANSFER_ENCODING);
    if length.is_some() && transfer.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP同时声明长度与分块",
        ));
    }
    if let Some(value) = transfer {
        let text = value
            .to_str()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP传输编码非法"))?;
        if !text.eq_ignore_ascii_case("chunked") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP不支持该传输编码",
            ));
        }
        return Ok(BodyKind::Chunked);
    }
    match length {
        Some(value) => {
            let text = value
                .to_str()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP长度非法"))?;
            let length: usize = text
                .parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP长度非法"))?;
            Ok(BodyKind::Length(length))
        }
        None => Ok(BodyKind::None),
    }
}

pub(super) fn split_target(target: &str) -> (String, String) {
    match target.split_once('?') {
        Some((path, query)) => (path.to_owned(), query.to_owned()),
        None => (target.to_owned(), String::new()),
    }
}

pub(super) fn xhttp_config(config: &Inbound) -> io::Result<&Xhttp> {
    match &config.transport {
        Some(crate::config::InboundTransport::Xhttp(xhttp)) => Ok(xhttp),
        _ => Err(io::Error::other("入口不是XHTTP/HTTPUpgrade")),
    }
}

pub(super) fn extract_meta(
    xhttp: &Xhttp,
    path: &str,
    query: &str,
    headers: &HeaderMap,
) -> io::Result<(Option<String>, Option<u64>)> {
    let base = xhttp.path.trim_end_matches('/');
    if path != base && !path.starts_with(&format!("{base}/")) {
        return Err(io::Error::new(io::ErrorKind::NotFound, "XHTTP路径不匹配"));
    }
    let suffix = path[base.len()..].trim_start_matches('/');
    let mut parts = suffix.split('/').filter(|part| !part.is_empty());
    let mut session = match xhttp.session_id_placement.as_str() {
        "path" => parts.next().map(str::to_owned),
        "query" => query_value(query, xhttp.session_key().unwrap_or("x_session")),
        "header" => {
            header_value(headers, xhttp.session_key().unwrap_or("X-Session")).map(str::to_owned)
        }
        "cookie" => cookie_value(headers, xhttp.session_key().unwrap_or("x_session")),
        _ => None,
    };
    let mut seq = match xhttp.seq_placement.as_str() {
        "path" => parts.next().map(str::to_owned),
        "query" => query_value(query, xhttp.seq_key().unwrap_or("x_seq")),
        "header" => header_value(headers, xhttp.seq_key().unwrap_or("X-Seq")).map(str::to_owned),
        "cookie" => cookie_value(headers, xhttp.seq_key().unwrap_or("x_seq")),
        _ => None,
    };
    if parts.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP路径段过多",
        ));
    }
    // 默认 path 放置保留历史宽松回退：查询/头/Cookie 也可提供会话，
    // 以兼容本内核既有客户端；显式非 path 放置不跨位置回退。
    if session.is_none() && xhttp.session_id_placement == "path" {
        session = query_value(
            query,
            xhttp.session_id_key.as_deref().unwrap_or("x_session"),
        )
        .or_else(|| {
            header_value(
                headers,
                xhttp.session_id_key.as_deref().unwrap_or("x-session"),
            )
            .map(str::to_owned)
        })
        .or_else(|| {
            cookie_value(
                headers,
                xhttp.session_id_key.as_deref().unwrap_or("x_session"),
            )
        });
    }
    if seq.is_none() && xhttp.seq_placement == "path" {
        seq = query_value(query, xhttp.seq_key.as_deref().unwrap_or("x_seq"))
            .or_else(|| {
                header_value(headers, xhttp.seq_key.as_deref().unwrap_or("x-seq"))
                    .map(str::to_owned)
            })
            .or_else(|| cookie_value(headers, xhttp.seq_key.as_deref().unwrap_or("x_seq")));
    }
    if let Some(id) = &session
        && !valid_session_id(id)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP会话标识非法",
        ));
    }
    let seq = match seq {
        Some(text) => Some(
            text.parse::<u64>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "XHTTP序号非法"))?,
        ),
        None => None,
    };
    Ok((session, seq))
}

pub(super) fn valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|byte| {
            byte.is_ascii_graphic()
                && !matches!(byte, b'/' | b'?' | b'#' | b'&' | b'=' | b';' | b',' | b'"')
        })
}

pub(super) fn query_value(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| percent_decode(value))
    })
}

pub(super) fn cookie_value(headers: &HeaderMap, key: &str) -> Option<String> {
    let cookie = header_value(headers, "cookie")?;
    cookie.split(';').find_map(|pair| {
        let (name, value) = pair.trim().split_once('=')?;
        (name == key && !value.is_empty()).then(|| value.to_owned())
    })
}

pub(super) fn header_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// Xray 把 packet-up 数据按 `key-N` 头块 / `key_N` Cookie 块承载，
/// 每块是 URL-safe base64 无填充片段，拼接后整体解码。
pub(super) fn encoded_headers(xhttp: &Xhttp, headers: &HeaderMap) -> io::Result<String> {
    let key = xhttp.uplink_data_key().unwrap_or("X-Data");
    let max = xhttp.sc_max_each_post_bytes as usize;
    let mut encoded = String::new();
    for index in 0..=headers.len() {
        let name = format!("{key}-{index}");
        let Ok(name) = http::header::HeaderName::from_bytes(name.as_bytes()) else {
            break;
        };
        let Some(value) = headers.get(name) else {
            break;
        };
        let value = value
            .to_str()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "XHTTP上行头块非法"))?;
        if encoded.len() + value.len() > max.saturating_mul(2) {
            return Err(too_large());
        }
        encoded.push_str(value);
    }
    Ok(encoded)
}

pub(super) fn encoded_cookies(xhttp: &Xhttp, headers: &HeaderMap) -> io::Result<String> {
    let key = xhttp.uplink_data_key().unwrap_or("x_data");
    let max = xhttp.sc_max_each_post_bytes as usize;
    let Some(cookie) = header_value(headers, "cookie") else {
        return Ok(String::new());
    };
    let mut encoded = String::new();
    for index in 0..=4_096 {
        let name = format!("{key}_{index}");
        let Some(value) = cookie.split(';').find_map(|pair| {
            let (cookie_name, value) = pair.trim().split_once('=')?;
            (cookie_name == name && !value.is_empty()).then_some(value)
        }) else {
            break;
        };
        if encoded.len() + value.len() > max.saturating_mul(2) {
            return Err(too_large());
        }
        encoded.push_str(value);
    }
    Ok(encoded)
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_decode_uplink(encoded: &str) {
    let _ = decode_uplink_payload(encoded, 64 * 1024);
}

#[cfg(feature = "fuzzing")]
pub(super) fn decode_uplink_payload(encoded: &str, max: usize) -> io::Result<Vec<u8>> {
    if encoded.is_empty() {
        return Ok(Vec::new());
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "XHTTP上行数据base64非法"))?;
    if decoded.len() > max {
        return Err(too_large());
    }
    Ok(decoded)
}

pub(super) fn packet_error_status(error: &io::Error) -> io::Result<StatusCode> {
    Ok(match error.kind() {
        io::ErrorKind::InvalidData => StatusCode::PAYLOAD_TOO_LARGE,
        io::ErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
        io::ErrorKind::AlreadyExists => StatusCode::CONFLICT,
        io::ErrorKind::WouldBlock => StatusCode::SERVICE_UNAVAILABLE,
        _ => return Err(io::Error::new(error.kind(), error.to_string())),
    })
}

pub(super) fn percent_decode(value: &str) -> String {
    fn hex_nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && let (Some(hi), Some(lo)) =
                (hex_nibble(bytes[index + 1]), hex_nibble(bytes[index + 2]))
        {
            out.push((hi << 4) | lo);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn validate_host(
    xhttp: &Xhttp,
    headers: &HeaderMap,
    authority: Option<&str>,
) -> io::Result<()> {
    if headers.get_all("host").iter().count() > 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "XHTTP重复Host"));
    }
    let Some(expected) = &xhttp.host else {
        return Ok(());
    };
    // HTTP/2 与 HTTP/3 的主机名在 `:authority`，HTTP/1.1 在 Host 头。
    let host = header_value(headers, "host").or(authority).unwrap_or("");
    let host = host.split(':').next().unwrap_or("");
    if host.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "XHTTP Host不符",
        ))
    }
}

pub(super) fn padding(xhttp: &Xhttp, query: &str, headers: &HeaderMap) -> io::Result<()> {
    let range = xhttp.padding();
    if xhttp.x_padding_obfs_mode {
        // 与 Xray ExtractXPaddingFromRequest 的 obfs 分支一致：
        // Cookie -> Header（header 放置直接取值，其余按 URL 查询参数解析）-> 请求查询。
        let value = cookie_value(headers, &xhttp.x_padding_key)
            .or_else(|| {
                let header = header_value(headers, &xhttp.x_padding_header)?;
                if xhttp.x_padding_placement == "header" {
                    Some(header.to_owned())
                } else {
                    header
                        .split_once('?')
                        .and_then(|(_, query)| query_value(query, &xhttp.x_padding_key))
                }
            })
            .or_else(|| query_value(query, &xhttp.x_padding_key));
        let Some(value) = value else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP混淆padding缺失",
            ));
        };
        if value.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP混淆padding缺失",
            ));
        }
        return validate_padding_value(xhttp, &value);
    }
    // 非混淆模式保留上游 Referer 查询参数语义；Referer 存在时不再回退到
    // 请求查询串，避免把不同的 URL 混为一谈。
    let value = match header_value(headers, "referer") {
        Some(referer) => referer
            .split_once('?')
            .and_then(|(_, query)| query_value(query, "x_padding")),
        None => query_value(query, "x_padding"),
    };
    let Some(value) = value else {
        // 本内核允许空填充（旧客户端默认不发送）；Xray 客户端总会发送。
        return Ok(());
    };
    if value.is_empty() {
        return Ok(());
    }
    // 兼容两种上游写法：Xray 常发送按长度重复的原文（如 XXXX…），
    // 本内核旧客户端发送 URL-safe base64。任一解释落在允许范围即接受。
    let raw_ok = (range.from..=range.to).contains(&value.len());
    let decoded_ok = URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .is_ok_and(|decoded| (range.from..=range.to).contains(&decoded.len()));
    if raw_ok || decoded_ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP填充长度非法",
        ))
    }
}

pub(super) fn validate_padding_value(xhttp: &Xhttp, value: &str) -> io::Result<()> {
    let range = xhttp.padding();
    let valid = match xhttp.x_padding_method.as_str() {
        "repeat-x" => (range.from..=range.to).contains(&value.len()),
        // 配置校验已拒绝 tokenish；这里再次 fail closed。
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "XHTTP填充长度非法",
        ))
    }
}

/// 生成 `xhttp.padding()` 范围内的随机长度。
pub(super) fn random_padding_len(xhttp: &Xhttp) -> io::Result<usize> {
    let range = xhttp.padding();
    if range.from >= range.to {
        return Ok(range.from);
    }
    let mut selector = [0u8; 4];
    aws_lc_rs::rand::fill(&mut selector).map_err(|_| io::Error::other("随机数生成失败"))?;
    Ok(range.from + u32::from_be_bytes(selector) as usize % (range.to - range.from + 1))
}

/// 生成一段随机长度的全 `'X'` 保活填充字节。
pub(super) fn random_padding_bytes(xhttp: &Xhttp) -> io::Result<Vec<u8>> {
    Ok(vec![b'X'; random_padding_len(xhttp)?])
}

/// 为 `scStreamUpServerSecs` 选择一次随机等待间隔（至少 1 秒）。
pub(super) fn random_stream_up_interval(range: dubhe_config::XhttpRange) -> io::Result<Duration> {
    let from = range.from.max(1);
    let to = range.to.max(from);
    let secs = if from >= to {
        from
    } else {
        let mut selector = [0u8; 4];
        aws_lc_rs::rand::fill(&mut selector).map_err(|_| io::Error::other("随机数生成失败"))?;
        from + u32::from_be_bytes(selector) % (to - from + 1)
    };
    Ok(Duration::from_secs(u64::from(secs)))
}

/// 下行响应 padding；非混淆模式按上游固定发送 `X-Padding`。
pub(super) fn padding_response_headers(xhttp: &Xhttp) -> io::Result<Vec<(String, String)>> {
    let value = "X".repeat(random_padding_len(xhttp)?);
    if !xhttp.x_padding_obfs_mode {
        return Ok(vec![("X-Padding".to_owned(), value)]);
    }
    Ok(match xhttp.x_padding_placement.as_str() {
        "header" => vec![(xhttp.x_padding_header.clone(), value)],
        "queryInHeader" => vec![(
            xhttp.x_padding_header.clone(),
            format!("?{}={value}", xhttp.x_padding_key),
        )],
        "cookie" => vec![(
            "set-cookie".to_owned(),
            format!("{}={value}; Path=/", xhttp.x_padding_key),
        )],
        _ => Vec::new(),
    })
}

/// 是否为 CORS 预检请求（对齐 Xray `#7290` `e7a69fa`）。
///
/// 仅有非空 `Access-Control-Request-Method` 头时视为 CORS 预检；
/// 其余 `OPTIONS` 请求按 `POST` 上行方法处理。
pub(super) fn is_cors_preflight(method: &Method, headers: &HeaderMap) -> bool {
    *method == Method::OPTIONS
        && headers
            .get("access-control-request-method")
            .is_some_and(|value| !value.as_bytes().is_empty())
}

/// 是否为 XHTTP 上行方法（`POST` 或非预检 `OPTIONS`）。
pub(super) fn is_uplink_method(method: &Method, headers: &HeaderMap) -> bool {
    *method == Method::POST || (*method == Method::OPTIONS && !is_cors_preflight(method, headers))
}

pub(super) fn mode_allows(
    xhttp: &Xhttp,
    method: &Method,
    has_session: bool,
    has_seq: bool,
) -> bool {
    use crate::config::Mode;
    if *method != Method::POST && *method != Method::OPTIONS && *method != Method::GET {
        return false;
    }
    match xhttp.mode {
        Mode::Auto => true,
        Mode::StreamOne => !has_session && !has_seq,
        Mode::StreamUp => has_session && !has_seq,
        // packet-up 的下行 GET 只带会话、不带序号；带序号的是上行 POST/OPTIONS。
        Mode::PacketUp if *method == Method::GET => has_session && !has_seq,
        Mode::PacketUp => has_session && has_seq,
    }
}

pub(super) fn too_large() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "XHTTP请求体超限")
}

pub(super) fn cors_preflight_head(xhttp: &Xhttp) -> io::Result<Response<()>> {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("access-control-allow-origin", "*")
        .header("access-control-allow-methods", "GET, POST, OPTIONS")
        .header("access-control-allow-headers", "*");
    for (name, value) in padding_response_headers(xhttp)? {
        builder = builder.header(name.as_str(), value.as_str());
    }
    builder
        .body(())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "XHTTP 响应头非法"))
}

pub(super) async fn write_cors_preflight<W: AsyncWrite + Unpin>(
    writer: &mut W,
    xhttp: &Xhttp,
) -> io::Result<()> {
    let mut response = String::from(
        "HTTP/1.1 200 OK\r\naccess-control-allow-origin: *\r\naccess-control-allow-methods: GET, POST, OPTIONS\r\naccess-control-allow-headers: *\r\ncontent-length: 0\r\nconnection: close\r\n",
    );
    for (name, value) in padding_response_headers(xhttp)? {
        response.push_str(&name);
        response.push_str(": ");
        response.push_str(&value);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    writer.write_all(response.as_bytes()).await?;
    writer.flush().await
}

pub(super) async fn write_status<W: AsyncWrite + Unpin>(
    writer: &mut W,
    xhttp: &Xhttp,
    status: &str,
) -> io::Result<()> {
    let mut response = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\nconnection: close\r\n");
    for (name, value) in padding_response_headers(xhttp)? {
        response.push_str(&name);
        response.push_str(": ");
        response.push_str(&value);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    writer.write_all(response.as_bytes()).await?;
    writer.flush().await
}

pub(super) async fn write_stream_headers<W: AsyncWrite + Unpin>(
    writer: &mut W,
    xhttp: &Xhttp,
) -> io::Result<()> {
    let content_type = if xhttp.no_sse_header {
        ""
    } else {
        "content-type: text/event-stream\r\n"
    };
    let mut response = format!(
        "HTTP/1.1 200 OK\r\n{content_type}x-accel-buffering: no\r\ncache-control: no-store\r\ntransfer-encoding: chunked\r\n"
    );
    for (name, value) in &xhttp.headers {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    for (name, value) in padding_response_headers(xhttp)? {
        response.push_str(&name);
        response.push_str(": ");
        response.push_str(&value);
        response.push_str("\r\n");
    }
    response.push_str("\r\n");
    writer.write_all(response.as_bytes()).await?;
    writer.flush().await
}

pub(super) fn unique_session_id() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("s{now:x}{:x}", std::process::id())
}
