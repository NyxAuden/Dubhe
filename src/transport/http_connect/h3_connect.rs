//! `h3` 0.0.9 普通 CONNECT 首 HEADERS 适配：遵循 RFC 9114 §4.4，仅发送
//! `:method: CONNECT` 与 `:authority`，不发送 `:scheme` / `:path` / `:protocol`。
//!
//! 同时支持单流静态模式（`Connect::new`）与多流连接池动态模式（`Connect::new_dynamic`
//! 与 `HeaderSlot::arm`）：调用方在短临界区内装填当前请求编码后的首头帧，
//! `poll_open_bidi` 取出并绑定到对应新流，取消或出错时由 `HeaderGuard` 自动清理。

use std::{
    io,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::{Buf, Bytes, BytesMut};
use h3::quic::{self, SendStreamUnframed as _};

/// 将普通 H3 CONNECT 请求编码为带帧头的 HTTP/3 HEADERS 帧字节。
///
/// 对 `value.is_sensitive()` 的头部（如 `Proxy-Authorization`）按 RFC 9204 §4.5.6
/// 使用字面量不索引前缀 `0x30`（`0b0011_0000`, `N=1, H=0`），其余常规头使用 `0x20`
/// （`0b0010_0000`, `N=0, H=0`）。
pub(crate) fn encode_connect_headers(
    request: &http::Request<()>,
    label: &'static str,
) -> io::Result<Bytes> {
    if request.method() != http::Method::CONNECT
        || request.uri().scheme().is_some()
        || !request.uri().path().is_empty()
        || request.extensions().get::<h3::ext::Protocol>().is_some()
    {
        return Err(invalid(label));
    }
    let authority = request.uri().authority().ok_or_else(|| invalid(label))?;
    let mut block = vec![0, 0]; // required insert count=0, delta base=0（无动态表）。
    literal(&mut block, ":method", "CONNECT", false);
    literal(&mut block, ":authority", authority.as_str(), false);
    let mut section_size = 32 + 7 + 7 + 32 + 10 + authority.as_str().len();
    for (name, value) in request.headers() {
        let text = value.to_str().map_err(|_| invalid(label))?;
        if name.as_str().starts_with(':') {
            return Err(invalid(label));
        }
        section_size += name.as_str().len() + text.len() + 32;
        literal(&mut block, name.as_str(), text, value.is_sensitive());
    }
    if section_size > 8192 || block.len() >= 16384 {
        return Err(invalid(label));
    }
    let mut headers = Vec::with_capacity(3 + block.len());
    headers.push(1); // HTTP/3 HEADERS 帧类型。
    if block.len() < 64 {
        headers.push(block.len() as u8);
    } else {
        headers.extend_from_slice(&((block.len() as u16) | 0x4000).to_be_bytes());
    }
    headers.extend_from_slice(&block);
    Ok(headers.into())
}

#[derive(Clone)]
pub(crate) struct HeaderSlot(Arc<Mutex<Option<Bytes>>>);

impl HeaderSlot {
    fn new(initial: Option<Bytes>) -> Self {
        Self(Arc::new(Mutex::new(initial)))
    }

    /// 装填下一条 `poll_open_bidi` 将使用的首头帧；若在被取走前 drop 则自动清空。
    #[cfg(feature = "trusttunnel")]
    pub(crate) fn arm(&self, headers: Bytes) -> HeaderGuard {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(headers);
        HeaderGuard(self.0.clone())
    }

    fn take(&self) -> Option<Bytes> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

#[cfg(feature = "trusttunnel")]
pub(crate) struct HeaderGuard(Arc<Mutex<Option<Bytes>>>);

#[cfg(feature = "trusttunnel")]
impl Drop for HeaderGuard {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

pub(crate) struct Connect {
    inner: h3_quinn::Connection,
    next_headers: HeaderSlot,
    label: &'static str,
}

#[derive(Clone)]
pub(crate) struct Opener {
    inner: h3_quinn::OpenStreams,
    next_headers: HeaderSlot,
    label: &'static str,
}

pub(crate) struct Bidi {
    inner: h3_quinn::BidiStream<Bytes>,
    headers: Option<Bytes>,
    pending: Bytes,
    label: &'static str,
}

impl Connect {
    /// 单流模式：预先装填单次 CONNECT 首头。
    #[cfg(feature = "naive")]
    pub(crate) fn new(
        connection: quinn::Connection,
        request: &http::Request<()>,
        label: &'static str,
    ) -> io::Result<Self> {
        let headers = encode_connect_headers(request, label)?;
        Ok(Self {
            inner: h3_quinn::Connection::new(connection),
            next_headers: HeaderSlot::new(Some(headers)),
            label,
        })
    }

    /// 多流连接池模式：每条新流在调用 `send_request` 前通过 `HeaderSlot::arm` 装填首头。
    #[cfg(feature = "trusttunnel")]
    pub(crate) fn new_dynamic(connection: quinn::Connection, label: &'static str) -> Self {
        Self {
            inner: h3_quinn::Connection::new(connection),
            next_headers: HeaderSlot::new(None),
            label,
        }
    }

    #[cfg(feature = "trusttunnel")]
    pub(crate) fn header_slot(&self) -> HeaderSlot {
        self.next_headers.clone()
    }
}

fn invalid(label: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{label} 普通 CONNECT 首头无效或过大"),
    )
}

fn literal(block: &mut Vec<u8>, name: &str, value: &str, sensitive: bool) {
    // RFC 9204 §4.5.6: 0 | 0 | 1 | N | H | NameLen(3+)
    // N=1, H=0 -> 0x30；N=0, H=0 -> 0x20。
    let flags = if sensitive { 0x30 } else { 0x20 };
    integer(block, 3, flags, name.len());
    block.extend_from_slice(name.as_bytes());
    integer(block, 7, 0, value.len());
    block.extend_from_slice(value.as_bytes());
}

fn integer(bytes: &mut Vec<u8>, bits: u8, flags: u8, mut value: usize) {
    let mask = (1usize << bits) - 1;
    bytes.push(flags | value.min(mask) as u8);
    if value < mask {
        return;
    }
    value -= mask;
    while value >= 128 {
        bytes.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    bytes.push(value as u8);
}

/// 解码 QUIC varint（RFC 9000 §16），返回 `(value, consumed_len)`。
fn decode_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let len = 1usize << (first >> 6);
    if bytes.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &bytes[1..len] {
        val = (val << 8) | b as u64;
    }
    Some((val, len))
}

/// 替换首个 HEADERS 帧并保留其后可能存在的尾随字节。
fn replace_first_headers_frame(
    mut generated: impl Buf,
    replacement: Bytes,
    label: &'static str,
) -> io::Result<Bytes> {
    let total = generated.remaining();
    if total < 2 {
        return Err(invalid(label));
    }
    let raw = generated.copy_to_bytes(total);
    if raw[0] != 1 {
        return Err(invalid(label));
    }
    let (frame_len, len_bytes) = decode_varint(&raw[1..]).ok_or_else(|| invalid(label))?;
    let consumed = (1usize + len_bytes)
        .checked_add(usize::try_from(frame_len).map_err(|_| invalid(label))?)
        .ok_or_else(|| invalid(label))?;
    if consumed > raw.len() {
        return Err(invalid(label));
    }
    if consumed == raw.len() {
        return Ok(replacement);
    }
    let mut combined = BytesMut::with_capacity(replacement.len() + (raw.len() - consumed));
    combined.extend_from_slice(&replacement);
    combined.extend_from_slice(&raw[consumed..]);
    Ok(combined.freeze())
}

impl quic::Connection<Bytes> for Connect {
    type RecvStream = h3_quinn::RecvStream;
    type OpenStreams = Opener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, quic::ConnectionErrorIncoming>> {
        quic::Connection::<Bytes>::poll_accept_recv(&mut self.inner, cx)
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Bidi, quic::ConnectionErrorIncoming>> {
        let inner = std::task::ready!(quic::Connection::<Bytes>::poll_accept_bidi(
            &mut self.inner,
            cx
        ))?;
        Poll::Ready(Ok(Bidi {
            inner,
            headers: None,
            pending: Bytes::new(),
            label: self.label,
        }))
    }

    fn opener(&self) -> Opener {
        Opener {
            inner: quic::Connection::<Bytes>::opener(&self.inner),
            next_headers: self.next_headers.clone(),
            label: self.label,
        }
    }
}

macro_rules! impl_open_streams {
    () => {
        type BidiStream = Bidi;
        type SendStream = h3_quinn::SendStream<Bytes>;

        fn poll_open_bidi(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Result<Bidi, quic::StreamErrorIncoming>> {
            let inner = std::task::ready!(self.inner.poll_open_bidi(cx))?;
            Poll::Ready(Ok(Bidi {
                inner,
                headers: self.next_headers.take(),
                pending: Bytes::new(),
                label: self.label,
            }))
        }

        fn poll_open_send(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Poll<Result<Self::SendStream, quic::StreamErrorIncoming>> {
            self.inner.poll_open_send(cx)
        }

        fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
            quic::OpenStreams::<Bytes>::close(&mut self.inner, code, reason);
        }
    };
}

impl quic::OpenStreams<Bytes> for Connect {
    impl_open_streams!();
}

impl quic::OpenStreams<Bytes> for Opener {
    impl_open_streams!();
}

impl quic::RecvStream for Bidi {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, quic::StreamErrorIncoming>> {
        quic::RecvStream::poll_data(&mut self.inner, cx)
    }

    fn stop_sending(&mut self, code: u64) {
        quic::RecvStream::stop_sending(&mut self.inner, code);
    }

    fn recv_id(&self) -> quic::StreamId {
        quic::RecvStream::recv_id(&self.inner)
    }
}

impl quic::SendStream<Bytes> for Bidi {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), quic::StreamErrorIncoming>> {
        while self.pending.has_remaining() {
            std::task::ready!(self.inner.poll_send(cx, &mut self.pending))?;
        }
        self.inner.poll_ready(cx)
    }

    fn send_data<T: Into<quic::WriteBuf<Bytes>>>(
        &mut self,
        data: T,
    ) -> Result<(), quic::StreamErrorIncoming> {
        if let Some(headers) = self.headers.take() {
            let pending = replace_first_headers_frame(data.into(), headers, self.label)
                .map_err(|err| quic::StreamErrorIncoming::Unknown(Box::new(err)))?;
            self.pending = pending;
            Ok(())
        } else {
            self.inner.send_data(data)
        }
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), quic::StreamErrorIncoming>> {
        std::task::ready!(self.poll_ready(cx))?;
        self.inner.poll_finish(cx)
    }

    fn reset(&mut self, code: u64) {
        self.inner.reset(code);
    }

    fn send_id(&self) -> quic::StreamId {
        self.inner.send_id()
    }
}

impl quic::BidiStream<Bytes> for Bidi {
    type SendStream = h3_quinn::SendStream<Bytes>;
    type RecvStream = h3_quinn::RecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        debug_assert!(self.headers.is_none() && self.pending.is_empty());
        quic::BidiStream::<Bytes>::split(self.inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_header_uses_never_index_prefix_and_regular_uses_standard() {
        let mut auth = http::HeaderValue::from_static("Basic dTpw");
        auth.set_sensitive(true);
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("example.com:443")
            .header(http::header::PROXY_AUTHORIZATION, auth)
            .header("x-plain", "ok")
            .body(())
            .unwrap();
        let encoded = encode_connect_headers(&req, "test").unwrap();
        assert_eq!(encoded[0], 1);
        let (len, len_bytes) = decode_varint(&encoded[1..]).unwrap();
        let block = &encoded[1 + len_bytes..];
        assert_eq!(block.len(), len as usize);
        // 跳过 2 字节 QPACK prefix，检查各字面量前缀位。
        let mut pos = 2;
        let mut saw_auth_never_index = false;
        let mut saw_plain_indexable = false;
        while pos < block.len() {
            let first = block[pos];
            let name_len = (first & 0x07) as usize;
            assert_eq!(first & 0xe0, 0x20, "必须是字面量名称表示");
            assert_eq!(first & 0x08, 0, "H 位必须为 0（非 Huffman）");
            let mut cursor = pos + 1;
            let actual_name_len = if name_len == 7 {
                let mut acc = 7usize;
                let mut shift = 0;
                loop {
                    let b = block[cursor];
                    cursor += 1;
                    acc += ((b & 0x7f) as usize) << shift;
                    if b & 0x80 == 0 {
                        break;
                    }
                    shift += 7;
                }
                acc
            } else {
                name_len
            };
            let name = std::str::from_utf8(&block[cursor..cursor + actual_name_len]).unwrap();
            cursor += actual_name_len;
            let val_len = (block[cursor] & 0x7f) as usize;
            cursor += 1;
            let _val = &block[cursor..cursor + val_len];
            cursor += val_len;
            if name == "proxy-authorization" {
                assert_eq!(first & 0x10, 0x10, "敏感头必须设置 N=1 (0x30)");
                saw_auth_never_index = true;
            } else if name == "x-plain" {
                assert_eq!(first & 0x10, 0, "普通头不应设置 N=1 (0x20)");
                saw_plain_indexable = true;
            }
            pos = cursor;
        }
        assert!(saw_auth_never_index && saw_plain_indexable);
    }

    #[test]
    fn replace_first_headers_preserves_trailing_bytes() {
        let generated = Bytes::from_static(&[1, 3, 0, 0, 0xaa, 0x00, 0x02, b'h', b'i']);
        let replacement = Bytes::from_static(&[1, 2, 0, 0]);
        let out = replace_first_headers_frame(generated, replacement, "test").unwrap();
        assert_eq!(&out[..], &[1, 2, 0, 0, 0x00, 0x02, b'h', b'i']);
    }

    #[cfg(feature = "trusttunnel")]
    #[test]
    fn dynamic_header_slot_clears_on_guard_drop() {
        let slot = HeaderSlot::new(None);
        {
            let _guard = slot.arm(Bytes::from_static(b"abc"));
            // 未调用 take() 就 drop guard。
        }
        assert!(slot.take().is_none());
        let _guard = slot.arm(Bytes::from_static(b"xyz"));
        assert_eq!(slot.take().as_deref(), Some(&b"xyz"[..]));
    }
}
