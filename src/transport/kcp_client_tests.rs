use super::*;
use std::{
    future::{pending, poll_fn},
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    config::{Kcp, KcpSecurity},
    transport::kcp::{
        prepare,
        segment::{AckSegment, CmdSegment, DataSegment},
    },
};

const WAIT: Duration = Duration::from_secs(3);
const CONV: u16 = 7;

fn raw_client() -> Client {
    Client::new(
        prepare(&Kcp {
            security: KcpSecurity::None,
            tti: 10,
            ..Kcp::default()
        })
        .unwrap(),
    )
}

fn data(conv: u16, payload: &[u8]) -> Segment {
    Segment::Data(DataSegment {
        conv,
        option: 0,
        timestamp: 0,
        number: 0,
        sending_next: 0,
        payload: payload.to_vec(),
    })
}

fn command(conv: u16, command: u8) -> Segment {
    Segment::Cmd(CmdSegment {
        conv,
        command,
        option: 0,
        sending_next: 1,
        receiving_next: 1,
        peer_rto: 100,
    })
}

async fn first_packet(peer: &UdpSocket) -> (SocketAddr, u16) {
    let mut buffer = vec![0; UDP_BUFFER];
    let (length, source) = timeout(WAIT, peer.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let segments = parse(&buffer[..length]);
    assert!(!segments.is_empty());
    (source, segments[0].conv())
}

async fn wait_tasks(tasks: &TaskTracker) {
    tasks.close();
    timeout(WAIT, tasks.wait())
        .await
        .expect("连接任务未按时回收");
    assert!(tasks.is_empty());
}

#[test]
fn whole_packet_validation_rejects_partial_mixed_and_unknown_segments() {
    let one = data(CONV, b"one").encode();
    let ping = command(CONV, COMMAND_PING).encode();
    let mut packet = one.clone();
    packet.extend(&ping);
    assert_eq!(checked_segments(&packet, CONV, 3).unwrap().len(), 2);
    assert!(checked_segments(&[], CONV, 3).is_none());
    assert!(checked_segments(&one, CONV, 2).is_none());
    assert!(checked_segments(&one, CONV + 1, 3).is_none());

    for tail in [
        vec![0],
        ping[..15].to_vec(),
        command(CONV + 1, COMMAND_TERMINATE).encode(),
    ] {
        let mut malformed = one.clone();
        malformed.extend(tail);
        assert!(checked_segments(&malformed, CONV, 3).is_none());
    }
    assert!(checked_segments(&one[..one.len() - 1], CONV, 3).is_none());
    assert!(checked_segments(&command(CONV, 255).encode(), CONV, 3).is_none());
    let mut reserved_option = command(CONV, COMMAND_TERMINATE).encode();
    reserved_option[3] = 2;
    assert!(checked_segments(&reserved_option, CONV, 3).is_none());
    let ack = Segment::Ack(AckSegment {
        conv: CONV,
        option: 0,
        receiving_window: 32,
        receiving_next: 0,
        timestamp: 0,
        numbers: vec![0; ACK_LIMIT + 1],
    });
    assert!(checked_segments(&ack.encode(), CONV, 3).is_none());
}

#[tokio::test]
async fn fatal_error_is_sticky_for_read_write_flush_and_shutdown() {
    let client = raw_client();
    let (inner, _, _) = start(&client.prepared);
    let lifecycle = Arc::new(Lifecycle::default());
    let mut stream = KcpClientStream {
        inner,
        stop: CancellationToken::new(),
        lifecycle: lifecycle.clone(),
        task: None,
    };
    lifecycle.fail(io::Error::new(
        io::ErrorKind::ConnectionReset,
        "first failure",
    ));
    lifecycle.fail(io::Error::other("must not replace first failure"));
    for _ in 0..2 {
        assert_eq!(
            stream.read(&mut [0]).await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            stream.write(b"data").await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            stream.flush().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            AsyncWriteExt::shutdown(&mut stream)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(
            stream.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }
}

#[tokio::test]
async fn flush_notifies_driver_without_waiting_for_an_ack() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut stream = raw_client()
        .connect(peer.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(stream.write(&[]).await.unwrap(), 0);
    stream.write_all(b"not acknowledged").await.unwrap();
    timeout(Duration::from_millis(100), stream.flush())
        .await
        .unwrap()
        .unwrap();
    AsyncWriteExt::shutdown(&mut stream).await.unwrap();
    assert!(
        !stream.stop.is_cancelled(),
        "AsyncWrite 关闭应保留内层排空流程"
    );
    stream.shutdown().await.unwrap();
}

#[tokio::test]
async fn receive_failure_cancels_driver_and_preserves_the_original_error() {
    let stop = CancellationToken::new();
    let lifecycle = Lifecycle::default();
    let driver = async { stop.cancelled().await };
    let receive = async {
        Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "receive failed",
        ))
    };
    run_connection(driver, receive, &stop, &lifecycle).await;
    assert!(stop.is_cancelled());
    for _ in 0..2 {
        assert_eq!(
            lifecycle.error().unwrap().kind(),
            io::ErrorKind::ConnectionReset
        );
    }
}

#[tokio::test]
async fn driver_natural_exit_reclaims_receiver_and_port_while_stream_is_alive() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tasks = TaskTracker::new();
    let mut stream = raw_client()
        .connect_tracked(peer.local_addr().unwrap(), tasks.clone())
        .await
        .unwrap();
    stream.write_all(b"probe").await.unwrap();
    let (source, conv) = first_packet(&peer).await;
    peer.send_to(&command(conv, COMMAND_TERMINATE).encode(), source)
        .await
        .unwrap();
    let mut buffer = [0];
    assert_eq!(
        timeout(WAIT, stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    // 保持应用流存活且不再发任何报文，任务也必须自然结束。
    wait_tasks(&tasks).await;
    let _rebound = UdpSocket::bind(source)
        .await
        .expect("自然退出后 UDP 端口仍被收包任务持有");
    assert_eq!(
        stream.write(b"closed").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn drop_sends_terminate_and_releases_outbound_port() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tasks = TaskTracker::new();
    let mut stream = raw_client()
        .connect_tracked(peer.local_addr().unwrap(), tasks.clone())
        .await
        .unwrap();
    stream.write_all(b"probe").await.unwrap();
    let (source, conv) = first_packet(&peer).await;
    drop(stream);
    timeout(WAIT, async {
        let mut buffer = vec![0; UDP_BUFFER];
        loop {
            let (length, from) = peer.recv_from(&mut buffer).await.unwrap();
            assert_eq!(from, source);
            if parse(&buffer[..length])
                .iter()
                .any(|segment| segment.conv() == conv && segment.command() == COMMAND_TERMINATE)
            {
                break;
            }
        }
    })
    .await
    .expect("Drop 后未收到 Terminate");
    wait_tasks(&tasks).await;
    let _rebound = UdpSocket::bind(source)
        .await
        .expect("Drop 后 UDP 端口未释放");
}

#[tokio::test]
async fn timed_out_handshake_owns_and_drops_the_stream() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tasks = TaskTracker::new();
    let mut stream = raw_client()
        .connect_tracked(peer.local_addr().unwrap(), tasks.clone())
        .await
        .unwrap();
    let handshake = timeout(Duration::from_millis(100), async move {
        stream.write_all(b"unanswered").await.unwrap();
        stream.read(&mut [0]).await
    });
    let (result, (source, _)) = tokio::join!(handshake, first_packet(&peer));
    assert!(result.is_err());
    wait_tasks(&tasks).await;
    let _rebound = UdpSocket::bind(source)
        .await
        .expect("超时取消握手后 UDP 端口未释放");
}

#[tokio::test]
async fn cancelled_shutdown_retains_handle_for_another_wait() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tasks = TaskTracker::new();
    let mut stream = raw_client()
        .connect_tracked(peer.local_addr().unwrap(), tasks.clone())
        .await
        .unwrap();
    let mut closing = Box::pin(stream.shutdown());
    let pending = poll_fn(|cx| Poll::Ready(closing.as_mut().poll(cx).is_pending())).await;
    assert!(pending, "首次关闭应等待尚未运行的连接任务");
    drop(closing);
    assert!(stream.task.is_some(), "取消关闭不能丢失清理句柄");
    timeout(WAIT, stream.shutdown()).await.unwrap().unwrap();
    wait_tasks(&tasks).await;
}

#[tokio::test]
async fn task_abort_wakes_pending_read_and_never_reopens_writes() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tasks = TaskTracker::new();
    let mut stream = raw_client()
        .connect_tracked(peer.local_addr().unwrap(), tasks.clone())
        .await
        .unwrap();
    let mut buffer = [0];
    let mut reading = Box::pin(stream.read(&mut buffer));
    assert!(poll_fn(|cx| Poll::Ready(reading.as_mut().poll(cx).is_pending())).await);
    drop(reading);
    stream.task.as_ref().unwrap().abort();
    // 不先等待 tracker：这一 read 必须由 Completion 的外层 waker 唤醒。
    assert!(
        timeout(WAIT, stream.read(&mut buffer))
            .await
            .unwrap()
            .is_err()
    );
    assert!(stream.read(&mut buffer).await.is_err());
    assert!(stream.write(b"never queued").await.is_err());
    assert!(stream.flush().await.is_err());
    wait_tasks(&tasks).await;
}

struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[tokio::test(start_paused = true)]
async fn stuck_driver_is_dropped_after_bounded_cancel_grace() {
    let flag = Arc::new(AtomicBool::new(false));
    let guard = Dropped(flag.clone());
    let driver = async move {
        let _guard = guard;
        pending::<()>().await;
    };
    let stop = CancellationToken::new();
    let lifecycle = Lifecycle::default();
    stop.cancel();
    // 使用永不返回的 future 模拟 driver 卡在 UDP 发送；不改动协议实现。
    run_connection(driver, pending::<io::Result<()>>(), &stop, &lifecycle).await;
    assert!(flag.load(Ordering::SeqCst));
    assert_eq!(lifecycle.error().unwrap().kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn foreign_source_and_malformed_control_cannot_close_a_stream() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tasks = TaskTracker::new();
    let mut stream = raw_client()
        .connect_tracked(peer.local_addr().unwrap(), tasks.clone())
        .await
        .unwrap();
    stream.write_all(b"probe").await.unwrap();
    let (source, conv) = first_packet(&peer).await;
    let terminate = command(conv, COMMAND_TERMINATE).encode();
    stranger.send_to(&terminate, source).await.unwrap();
    peer.send_to(
        &command(conv.wrapping_add(1), COMMAND_TERMINATE).encode(),
        source,
    )
    .await
    .unwrap();
    let mut truncated = terminate.clone();
    truncated.push(0);
    peer.send_to(&truncated, source).await.unwrap();
    peer.send_to(&command(conv, 254).encode(), source)
        .await
        .unwrap();
    let mut buffer = [0];
    assert!(
        timeout(Duration::from_millis(100), stream.read(&mut buffer))
            .await
            .is_err()
    );
    peer.send_to(&data(conv, b"valid").encode(), source)
        .await
        .unwrap();
    let mut received = [0; 5];
    timeout(WAIT, stream.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received, b"valid");
    stream.shutdown().await.unwrap();
    wait_tasks(&tasks).await;
}
