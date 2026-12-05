use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use super::codec::{MAX_MULTI_ITEMS, MAX_TOP_LEVEL_FIELDS, decode_payload};
use super::guard::{END_HEADERS, FrameGuard, IoBudget, MAX_CONTROL_PER_SECOND};

fn guard() -> FrameGuard<()> {
    FrameGuard::new(
        (),
        IoBudget::new(),
        Arc::new(Mutex::new(BTreeMap::new())),
        Duration::from_secs(10),
        64,
        Arc::new(Mutex::new(None)),
    )
}

fn header(length: u32) -> [u8; 9] {
    [
        (length >> 16) as u8,
        (length >> 8) as u8,
        length as u8,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}

#[test]
fn decode_payload_enforces_field_and_item_bounds() {
    let empty = [0x0A, 0x00];
    let mut payload = Vec::new();
    for _ in 0..MAX_TOP_LEVEL_FIELDS {
        payload.extend_from_slice(&empty);
    }
    assert_eq!(decode_payload(&payload, false).unwrap(), Vec::<u8>::new());
    payload.extend_from_slice(&empty);
    assert!(decode_payload(&payload, false).is_err());

    let mut items = Vec::new();
    for _ in 0..=MAX_MULTI_ITEMS {
        items.extend_from_slice(&empty);
    }
    assert!(decode_payload(&items, true).is_err());
    items.truncate(MAX_MULTI_ITEMS * 2);
    assert!(decode_payload(&items, true).unwrap().is_empty());
}

#[test]
fn decode_payload_uses_last_singular_and_concatenates_repeated() {
    let mut payload = vec![0x0A, 3, b'a', b'b', b'c'];
    payload.extend_from_slice(&[0x0A, 2, b'd', b'e']);
    assert_eq!(decode_payload(&payload, false).unwrap(), b"de");
    assert_eq!(decode_payload(&payload, true).unwrap(), b"abcde");
}

#[test]
fn frame_guard_accepts_preface_and_settings_split_across_reads() {
    let mut guard = guard();
    guard.validate(&[0u8; 20]).unwrap();
    guard.validate(&[0u8; 4]).unwrap();
    let frame = header(0);
    guard.validate(&frame[..4]).unwrap();
    guard.validate(&frame[4..]).unwrap();
    assert_eq!(guard.payload_remaining, 0);
    assert_eq!(guard.header_len, 0);
}

#[test]
fn frame_guard_counts_payload_across_reads_and_headers() {
    let mut guard = guard();
    guard.validate(&[0u8; 24]).unwrap();
    let mut frame = header(5).to_vec();
    frame.extend_from_slice(b"hello");
    frame.extend_from_slice(&header(3));
    frame.extend_from_slice(b"abc");
    guard.validate(&frame[..10]).unwrap();
    guard.validate(&frame[10..]).unwrap();
    assert_eq!(guard.payload_remaining, 0);
}

#[test]
fn frame_guard_rejects_declared_length_above_16384() {
    let mut guard = guard();
    guard.validate(&[0u8; 24]).unwrap();
    let error = guard.validate(&header(16_385)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

fn frame_header(length: usize, kind: u8, flags: u8, stream: u32) -> [u8; 9] {
    [
        (length >> 16) as u8,
        (length >> 8) as u8,
        length as u8,
        kind,
        flags,
        (stream >> 24) as u8,
        (stream >> 16) as u8,
        (stream >> 8) as u8,
        stream as u8,
    ]
}

fn push_frame(out: &mut Vec<u8>, length: usize, kind: u8, flags: u8, stream: u32) {
    out.extend_from_slice(&frame_header(length, kind, flags, stream));
    out.resize(out.len() + length, 0);
}

fn framed_guard(
    duration: Duration,
    head_limit: usize,
    heads: Arc<Mutex<BTreeMap<u32, StdInstant>>>,
) -> FrameGuard<()> {
    FrameGuard::new(
        (),
        IoBudget::new(),
        heads,
        duration,
        head_limit,
        Arc::new(Mutex::new(None)),
    )
}

#[test]
fn frame_guard_rejects_ninth_head_block_frame() {
    let mut guard = guard();
    guard.validate(&[0u8; 24]).unwrap();
    let mut wire = Vec::new();
    push_frame(&mut wire, 0, 0x1, 0, 1);
    for _ in 0..7 {
        push_frame(&mut wire, 0, 0x9, 0, 1);
    }
    push_frame(&mut wire, 0, 0x9, END_HEADERS, 1);
    let error = guard.validate(&wire).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn frame_guard_rejects_head_block_over_16384_bytes() {
    let mut guard = guard();
    guard.validate(&[0u8; 24]).unwrap();
    let mut wire = Vec::new();
    push_frame(&mut wire, 9_000, 0x1, 0, 1);
    push_frame(&mut wire, 7_385, 0x9, END_HEADERS, 1);
    let error = guard.validate(&wire).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn frame_guard_rejects_frame_interleaved_into_head_block() {
    let mut guard = guard();
    guard.validate(&[0u8; 24]).unwrap();
    let mut wire = Vec::new();
    push_frame(&mut wire, 0, 0x1, 0, 1);
    push_frame(&mut wire, 0, 0x0, 0, 1);
    let error = guard.validate(&wire).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn frame_guard_limits_control_frame_rate() {
    let mut guard = guard();
    guard.validate(&[0u8; 24]).unwrap();
    let mut wire = Vec::new();
    for _ in 0..=MAX_CONTROL_PER_SECOND {
        push_frame(&mut wire, 8, 0x6, 0, 0);
    }
    let error = guard.validate(&wire).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn frame_guard_bounds_stream_start_records() {
    let heads = Arc::new(Mutex::new(BTreeMap::new()));
    let mut guard = framed_guard(Duration::from_secs(10), 64, heads.clone());
    guard.validate(&[0u8; 24]).unwrap();
    let mut wire = Vec::new();
    for index in 0..64u32 {
        push_frame(&mut wire, 0, 0x1, END_HEADERS, index * 2 + 1);
    }
    guard.validate(&wire).unwrap();
    assert_eq!(heads.lock().unwrap().len(), 64);
    let error = guard
        .validate(&frame_header(0, 0x1, END_HEADERS, 129))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn frame_guard_records_first_head_start_and_rst_removes_it() {
    let heads = Arc::new(Mutex::new(BTreeMap::new()));
    let mut guard = framed_guard(Duration::from_secs(10), 64, heads.clone());
    guard.validate(&[0u8; 24]).unwrap();
    guard
        .validate(&frame_header(0, 0x1, END_HEADERS, 3))
        .unwrap();
    assert!(heads.lock().unwrap().contains_key(&3));
    guard.validate(&frame_header(4, 0x3, 0, 3)).unwrap();
    assert!(!heads.lock().unwrap().contains_key(&3));
}

mod ack_io_tests {
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };

    use tokio::io::AsyncWrite;
    use tokio::sync::watch;

    use super::super::guard::AckIo;

    /// 记录写次数并按预设长度分片，用于模拟短写。
    struct Sink {
        /// 每次 poll_write 最多接受多少字节；`None` = 全部接受。
        limits: Vec<Option<usize>>,
        writes: Vec<usize>,
        fail: bool,
    }

    impl AsyncWrite for Sink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.fail {
                return Poll::Ready(Err(io::Error::other("sink 写失败")));
            }
            let limit = self.limits.get(self.writes.len()).copied().flatten();
            let n = limit.unwrap_or(buf.len()).min(buf.len());
            self.writes.push(n);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    const ACK: [u8; 9] = [0, 0, 0, 4, 1, 0, 0, 0, 0];

    /// 把字节写进 `AckIo`，返回底层收到的每次写入长度。
    async fn drive(
        ack: &watch::Sender<bool>,
        limits: Vec<Option<usize>>,
        chunks: &[&[u8]],
    ) -> (Vec<usize>, bool) {
        let sink = Sink {
            limits,
            writes: Vec::new(),
            fail: false,
        };
        let mut io = AckIo::new(sink, ack.clone());
        for chunk in chunks {
            let mut written = 0;
            while written < chunk.len() {
                match tokio::io::AsyncWriteExt::write(&mut io, &chunk[written..]).await {
                    Ok(0) => break,
                    Ok(n) => written += n,
                    Err(_) => break,
                }
            }
        }
        (io.inner.writes, *ack.borrow())
    }

    /// ACK 跨两次短写时必须仍能被识别。
    #[tokio::test]
    async fn ack_split_across_short_writes_is_detected() {
        let (tx, _rx) = watch::channel(false);
        // 第一次只接受 4 字节（ACK 前 4 字节），第二次接受余下部分。
        let (writes, acked) = drive(&tx, vec![Some(4), None], &[&ACK]).await;
        assert_eq!(writes, vec![4, 5], "应分两次写完 9 字节");
        assert!(acked, "跨短写的 ACK 必须被识别");
    }

    /// ACK 确认之后不再为每次写分配/扫描。
    ///
    /// 用「`tail` 在主路径上为空且不增长」间接验证：确认后写 1 MiB 数据，
    /// 底层收到的写入次数必须正好等于调用次数（不被 `AckIo` 拆分或合并）。
    #[tokio::test]
    async fn writes_after_ack_are_passed_through_unchanged() {
        let (tx, _rx) = watch::channel(false);
        let block = vec![0x5au8; 16 * 1024];
        let mut chunks: Vec<&[u8]> = vec![&ACK];
        for _ in 0..64 {
            chunks.push(&block);
        }
        let (writes, acked) = drive(&tx, vec![], &chunks).await;
        assert!(acked);
        assert_eq!(writes.len(), 65, "ACK 之后每次写只对应一次底层写");
        assert_eq!(writes[0], ACK.len());
        assert!(writes[1..].iter().all(|n| *n == block.len()));
    }

    /// 底层写失败时不能误报 ACK。
    #[tokio::test]
    async fn sink_failure_does_not_confirm_ack() {
        let (tx, _rx) = watch::channel(false);
        let sink = Sink {
            limits: Vec::new(),
            writes: Vec::new(),
            fail: true,
        };
        let mut io = AckIo::new(sink, tx.clone());
        let err = tokio::io::AsyncWriteExt::write(&mut io, &ACK)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(!*tx.borrow(), "写失败不得确认 ACK");
    }
}
