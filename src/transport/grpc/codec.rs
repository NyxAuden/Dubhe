use std::io;
use std::sync::{Arc, Mutex};

use h2::{RecvStream, SendStream};
use http::{HeaderMap, HeaderValue};
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const MAX_MESSAGE: usize = 1 << 20;
pub(super) const MAX_TOP_LEVEL_FIELDS: usize = 1024;
pub(super) const MAX_MULTI_ITEMS: usize = 256;
const WRITE_CHUNK: usize = 16 * 1024;

#[derive(Clone, PartialEq, Message)]
struct Hunk {
    #[prost(bytes = "vec", tag = "1")]
    data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct MultiHunk {
    #[prost(bytes = "vec", repeated, tag = "1")]
    data: Vec<Vec<u8>>,
}

pub(super) async fn pump_in(
    mut body: RecvStream,
    out: &mut tokio::io::WriteHalf<DuplexStream>,
    multi: bool,
) -> io::Result<()> {
    let mut wire = Vec::new();
    let mut processed = 0usize;
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        let length = chunk.len();
        wire.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(length);
        loop {
            if wire.len() < 5 {
                break;
            }
            if wire[0] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "gRPC消息压缩标志不受支持",
                ));
            }
            let len = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
            if len > MAX_MESSAGE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "gRPC消息超过1MiB",
                ));
            }
            if wire.len() < 5 + len {
                break;
            }
            let payload = &wire[5..5 + len];
            let bytes = decode_payload(payload, multi)?;
            wire.drain(..5 + len);
            if !bytes.is_empty() {
                out.write_all(&bytes).await?;
            }
            // 每轮最多32条完成/空消息，避免连续空帧独占执行器。
            processed += 1;
            if processed == 32 {
                processed = 0;
                tokio::task::yield_now().await;
            }
        }
        if wire.len() > 5 + MAX_MESSAGE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gRPC消息累积超过上限",
            ));
        }
    }
    if !wire.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "gRPC消息在完整边界前结束",
        ));
    }
    out.shutdown().await
}

/// 有限顶层扫描后解码单个Hunk/MultiHunk；空项跳过，single取末值。
pub(super) fn decode_payload(payload: &[u8], multi: bool) -> io::Result<Vec<u8>> {
    scan_fields(payload)?;
    if multi {
        let message = MultiHunk::decode(payload).map_err(io::Error::other)?;
        if message.data.len() > MAX_MULTI_ITEMS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MultiHunk项数超过256",
            ));
        }
        Ok(message.data.concat())
    } else {
        Ok(Hunk::decode(payload).map_err(io::Error::other)?.data)
    }
}

fn scan_fields(payload: &[u8]) -> io::Result<()> {
    use bytes::Buf;
    use prost::encoding::{DecodeContext, decode_key, skip_field};

    let mut cursor = payload;
    let mut fields = 0usize;
    while cursor.has_remaining() {
        let (tag, wire_type) = decode_key(&mut cursor).map_err(io::Error::other)?;
        skip_field(wire_type, tag, &mut cursor, DecodeContext::default())
            .map_err(io::Error::other)?;
        fields += 1;
        if fields > MAX_TOP_LEVEL_FIELDS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "protobuf顶层字段超过1024",
            ));
        }
    }
    Ok(())
}

pub(super) async fn pump_out(
    mut input: tokio::io::ReadHalf<DuplexStream>,
    mut send: SendStream<bytes::Bytes>,
    multi: bool,
    upstream_failure: Arc<Mutex<Option<&'static str>>>,
) -> io::Result<()> {
    let mut buffer = vec![0u8; WRITE_CHUNK];
    loop {
        let read = match input.read(&mut buffer).await {
            Ok(read) => read,
            Err(error) => {
                send_failure_trailers(&mut send, grpc_status_for(&error));
                return Err(error);
            }
        };
        if read == 0 {
            break;
        }
        let payload = if multi {
            MultiHunk {
                data: vec![buffer[..read].to_vec()],
            }
            .encode_to_vec()
        } else {
            Hunk {
                data: buffer[..read].to_vec(),
            }
            .encode_to_vec()
        };
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.push(0);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&payload);
        if let Err(error) = send_message(&mut send, bytes::Bytes::from(frame)).await {
            send_failure_trailers(&mut send, grpc_status_for(&error));
            return Err(error);
        }
    }
    // 上行 pump 已失败时不能报成功：客户端只看 trailers 里的状态。
    let status = *upstream_failure
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let mut trailers = HeaderMap::new();
    trailers.insert(
        "grpc-status",
        HeaderValue::from_static(status.unwrap_or("0")),
    );
    send.send_trailers(trailers).map_err(io::Error::other)
}

/// 尽力把失败状态发给对端；发送本身失败时只能放弃。
fn send_failure_trailers(send: &mut SendStream<bytes::Bytes>, status: &'static str) {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static(status));
    let _ = send.send_trailers(trailers);
}

/// 把内部错误映射到 gRPC 状态码。
///
/// 只区分「协议/帧非法」与「内部错误」两类：前者是客户端问题（INTERNAL
/// 之外还应能定位），后者用 INTERNAL。非零状态即可让客户端停止把连接
/// 当作正常结束。
pub(super) fn grpc_status_for(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::InvalidData => "13",     // INTERNAL
        io::ErrorKind::BrokenPipe => "14",      // UNAVAILABLE
        io::ErrorKind::TimedOut => "4",         // DEADLINE_EXCEEDED
        io::ErrorKind::PermissionDenied => "7", // PERMISSION_DENIED
        _ => "2",                               // UNKNOWN
    }
}

async fn send_message(send: &mut SendStream<bytes::Bytes>, data: bytes::Bytes) -> io::Result<()> {
    let length = data.len();
    send.reserve_capacity(length);
    let capacity = std::future::poll_fn(|cx| send.poll_capacity(cx))
        .await
        .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "gRPC响应方向已关闭"))?
        .map_err(io::Error::other)?;
    if capacity == 0 {
        return Err(io::Error::new(io::ErrorKind::WouldBlock, "无可用发送容量"));
    }
    send.send_data(data, false).map_err(io::Error::other)
}
