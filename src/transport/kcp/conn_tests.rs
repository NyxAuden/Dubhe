use super::*;
use std::{
    future::poll_fn,
    sync::atomic::{AtomicUsize, Ordering},
    task::Wake,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::{
    config::{Kcp, KcpHeader, KcpSecurity},
    transport::kcp::{prepare, segment::parse},
};

fn data(conv: u16, number: u32, size: usize) -> Segment {
    Segment::Data(DataSegment {
        conv,
        option: 0,
        timestamp: 0,
        number,
        sending_next: 0,
        payload: vec![number as u8; size],
    })
}

#[test]
fn packetizer_bounds_data_and_splits_acks_without_changing_wire_fields() {
    for limit in [21, 25, 256, 1350, 9000] {
        let mut segments: Vec<_> = (0..120)
            .map(|number| data(7, number, limit - super::super::segment::DATA_OVERHEAD))
            .collect();
        segments.push(Segment::Ack(AckSegment {
            conv: 7,
            option: 1,
            receiving_window: 800,
            receiving_next: 2,
            timestamp: 99,
            numbers: (0..257).collect(),
        }));
        segments.push(Segment::Cmd(CmdSegment {
            conv: 7,
            command: COMMAND_TERMINATE,
            option: 1,
            sending_next: 120,
            receiving_next: 2,
            peer_rto: 100,
        }));
        let packets = segment_packets(&segments, limit).unwrap();
        assert!(packets.len() >= 120);
        let mut data_numbers = Vec::new();
        let mut ack_numbers = Vec::new();
        let mut commands = Vec::new();
        for packet in packets {
            assert!(!packet.is_empty());
            assert!(packet.len() <= limit);
            let parsed = parse(&packet);
            assert_eq!(
                parsed
                    .iter()
                    .map(|segment| segment.encode().len())
                    .sum::<usize>(),
                packet.len()
            );
            for segment in parsed {
                match segment {
                    Segment::Data(data) => {
                        assert_eq!(data.payload, vec![data.number as u8; limit - 18]);
                        data_numbers.push(data.number);
                    }
                    Segment::Ack(ack) => {
                        assert_eq!(
                            (
                                ack.conv,
                                ack.option,
                                ack.receiving_window,
                                ack.receiving_next,
                                ack.timestamp
                            ),
                            (7, 1, 800, 2, 99)
                        );
                        assert!(ack.numbers.len() <= ACK_LIMIT);
                        ack_numbers.extend(ack.numbers);
                    }
                    command => commands.push(command),
                }
            }
        }
        assert_eq!(data_numbers, (0..120).collect::<Vec<_>>());
        assert_eq!(ack_numbers, (0..257).collect::<Vec<_>>());
        assert_eq!(commands, vec![segments.last().unwrap().clone()]);
    }
    assert!(segment_packets(&[data(7, 0, 4)], 21).is_err());
    assert!(segment_packets(&[ack_segment(7, 0, 0, 8, 0, vec![0])], 20).is_err());
    assert!(segment_packets(&[], 21).unwrap().is_empty());
}

#[tokio::test]
async fn mask_and_seed_are_inside_each_datagram_mtu_budget() {
    for mtu in [21, 256] {
        for (security, seed, header) in [
            (KcpSecurity::None, None, KcpHeader::None),
            (KcpSecurity::Legacy, None, KcpHeader::Srtp),
            (
                KcpSecurity::Legacy,
                Some("packet-seed".to_owned()),
                KcpHeader::Dtls,
            ),
            (
                KcpSecurity::Legacy,
                Some("packet-seed".to_owned()),
                KcpHeader::Dns {
                    domain: "kcp.example.com".to_owned(),
                },
            ),
        ] {
            let config = Kcp {
                mtu,
                tti: 10,
                max_sending_window: mtu * 128,
                security,
                seed,
                header,
                ..Kcp::default()
            };
            let prepared = prepare(&config).unwrap();
            let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (_, rx) = mpsc::channel(1);
            let driver = Driver {
                socket,
                dest: sink.local_addr().unwrap(),
                mask: prepared.mask.clone(),
                conv: 7,
                prepared: prepared.clone(),
                rx,
                stop: CancellationToken::new(),
                on_exit: None,
            };
            let mut segments: Vec<_> = (0..4).map(|number| data(7, number, prepared.mss)).collect();
            segments.push(ack_segment(7, 0, 0, 32, 12, (0..128).collect()));
            let overhead = prepared.mask.lock().unwrap().overhead();
            let expected_count = segment_packets(&segments, prepared.mtu).unwrap().len();
            let receiving = async {
                let mut count = 0;
                let mut buffer = vec![0; MAX_UDP_PAYLOAD + 1];
                for _ in 0..expected_count {
                    let length = timeout(Duration::from_secs(1), sink.recv(&mut buffer))
                        .await
                        .unwrap()
                        .unwrap();
                    assert!(length <= prepared.mtu + overhead);
                    let payload = prepared
                        .mask
                        .lock()
                        .unwrap()
                        .decode(&buffer[..length])
                        .unwrap();
                    assert!(payload.len() <= prepared.mtu);
                    assert_eq!(payload.len() + overhead, length);
                    count += parse(&payload)
                        .iter()
                        .filter(|segment| matches!(segment, Segment::Data(_)))
                        .count();
                }
                assert_eq!(count, 4);
            };
            let (sending, ()) = tokio::join!(driver.send_segments(&segments), receiving);
            sending.unwrap();
        }
    }
}

#[tokio::test]
async fn socket_send_error_stops_driver_and_is_sticky_for_stream_operations() {
    let prepared = prepare(&Kcp {
        security: KcpSecurity::None,
        tti: 10,
        ..Kcp::default()
    })
    .unwrap();
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // IPv4 socket 无法向 IPv6 目的发送；不依赖外网或 ICMP 行为。
    let dest = SocketAddr::new(
        std::net::Ipv6Addr::LOCALHOST.into(),
        sink.local_addr().unwrap().port(),
    );
    let (mut stream, shared, wake) = start(&prepared);
    stream.write_all(b"must not disappear").await.unwrap();
    let (_sender, rx) = mpsc::channel(1);
    let exited = Arc::new(AtomicUsize::new(0));
    let callback = exited.clone();
    let driver = Driver {
        socket,
        dest,
        mask: prepared.mask.clone(),
        conv: 7,
        prepared,
        rx,
        stop: CancellationToken::new(),
        on_exit: Some(Box::new(move || {
            callback.fetch_add(1, Ordering::SeqCst);
        })),
    };
    timeout(Duration::from_secs(2), driver.run(shared, wake))
        .await
        .unwrap();
    assert_eq!(exited.load(Ordering::SeqCst), 1);
    let first = stream.error().expect("发送失败必须记录到流").kind();
    for _ in 0..2 {
        assert_eq!(stream.read(&mut [0]).await.unwrap_err().kind(), first);
        assert_eq!(stream.write(b"new data").await.unwrap_err().kind(), first);
        assert_eq!(stream.flush().await.unwrap_err().kind(), first);
        assert_eq!(stream.shutdown().await.unwrap_err().kind(), first);
    }
}

#[tokio::test]
async fn unencodable_packet_is_fatal_instead_of_silently_dropped() {
    let mut prepared = prepare(&Kcp {
        security: KcpSecurity::None,
        tti: 10,
        ..Kcp::default()
    })
    .unwrap();
    // 人为注入超过 Prepared.mss 的共享发送段，模拟内部预算失配。
    let prepared_mut = Arc::get_mut(&mut prepared).unwrap();
    prepared_mut.mss = prepared_mut.mtu;
    let (mut stream, shared, wake) = start(&prepared);
    stream.write_all(&vec![1; prepared.mtu]).await.unwrap();
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (_sender, rx) = mpsc::channel(1);
    let driver = Driver {
        socket,
        dest: sink.local_addr().unwrap(),
        mask: prepared.mask.clone(),
        conv: 7,
        prepared,
        rx,
        stop: CancellationToken::new(),
        on_exit: None,
    };
    timeout(Duration::from_secs(2), driver.run(shared, wake))
        .await
        .unwrap();
    assert_eq!(stream.error().unwrap().kind(), io::ErrorKind::InvalidInput);
    assert!(stream.read(&mut [0]).await.is_err());
    assert!(stream.flush().await.is_err());
}

struct Woken(AtomicUsize);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn failure_wakes_both_blocked_halves_and_discards_buffered_plaintext() {
    let prepared = prepare(&Kcp {
        max_sending_window: 1350,
        ..Kcp::default()
    })
    .unwrap();
    let (mut stream, shared, _) = start(&prepared);
    stream.write_all(&vec![1; prepared.mss]).await.unwrap();
    let reader = Arc::new(Woken(AtomicUsize::new(0)));
    let writer = Arc::new(Woken(AtomicUsize::new(0)));
    let read_waker = Waker::from(reader.clone());
    let write_waker = Waker::from(writer.clone());
    let mut buffer = [0];
    let mut read_buf = ReadBuf::new(&mut buffer);
    assert!(
        Pin::new(&mut stream)
            .poll_read(&mut Context::from_waker(&read_waker), &mut read_buf)
            .is_pending()
    );
    assert!(
        Pin::new(&mut stream)
            .poll_write(&mut Context::from_waker(&write_waker), b"full")
            .is_pending()
    );
    {
        let mut shared = shared.lock().unwrap();
        shared.read_buf.extend(b"must not leak after failure");
        shared.fail(io::Error::new(io::ErrorKind::ConnectionReset, "fatal send"));
    }
    assert!(reader.0.load(Ordering::SeqCst) > 0);
    assert!(writer.0.load(Ordering::SeqCst) > 0);
    assert!(stream.read(&mut [0]).await.is_err());
    assert!(stream.write(b"never accepted").await.is_err());
    // 空写也不能在失败之后重新显示成功。
    assert!(stream.write(&[]).await.is_err());
    let result = poll_fn(|cx| Pin::new(&mut stream).poll_flush(cx)).await;
    assert!(result.is_err());
}

#[test]
fn serial_comparison_handles_wraparound() {
    assert!(serial_lt(1, 2));
    assert!(!serial_lt(2, 1));
    assert!(serial_lt(u32::MAX, 0));
    assert!(!serial_lt(0, u32::MAX));
    assert!(serial_lt(u32::MAX - 1, 1));
}

#[test]
fn rto_matches_xray_rfc6298_math() {
    let mut shared = Shared {
        min_rtt: 50,
        rto: 100,
        ..Shared::default()
    };
    shared.update_rtt(100);
    assert_eq!(shared.srtt, 100);
    assert_eq!(shared.rttvar, 50);
    // min_rtt(50) < 4*var(200) → rto = 100 + 200 = 300，再乘 5/4 = 375。
    assert_eq!(shared.rto, 375);
    shared.update_rtt(u32::MAX);
    assert_eq!(shared.rto, 375, "超过 0x7fffffff 的样本必须忽略");
}

#[test]
fn ack_removal_and_window_advance() {
    let mut shared = Shared::default();
    for number in 0..5 {
        shared.snd.push_back(Sent {
            number,
            payload: vec![0; 4],
            timeout: 0,
            transmit: 1,
        });
    }
    shared.next_number = 5;
    shared.refresh_first_unacked();
    let (maxack, removed) = shared.remove_acked(&[1, 2, 4]);
    assert!(removed);
    assert_eq!(maxack, 4);
    assert_eq!(
        shared
            .snd
            .iter()
            .map(|sent| sent.number)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    shared.clear_below(3);
    assert_eq!(shared.snd.len(), 1);
    assert_eq!(shared.first_unacked, 3);
}
