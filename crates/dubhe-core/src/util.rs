//! 多处协议实现共用的纯函数。
//!
//! 只放「语义固定、与协议无关、复制会漂移」的小工具；带协议状态的逻辑留在
//! 各自模块里。

/// FNV-1a 32 位哈希。
///
/// VMess 头部校验与 KCP 掩码都依赖这组常量；三处实现曾完全重复，收敛在此
/// 以免改常量时只改到其中一处。
pub fn fnv1a(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn fnv1a_matches_known_vectors() {
        assert_eq!(super::fnv1a(b""), 0x811c_9dc5);
        assert_eq!(super::fnv1a(b"a"), 0xe40c292c);
        assert_eq!(super::fnv1a(b"foobar"), 0xbf9cf968);
    }
}

/// 单个十六进制字符转数值；大小写等价。
pub fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 将偶数长度的十六进制字符串解码为字节数组；含非法字符或奇数长度返回 `None`。
pub fn decode_hex(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut output = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        output.push((high << 4) | low);
    }
    Some(output)
}

/// 合法最大 UDP 数据报负载对应的内核缓冲下限。
const MIN_UDP_SOCKET_BUFFER: usize = 65507;

/// QUIC 套接字推荐内核收发缓冲阶梯（4 MiB -> 2 MiB -> 1 MiB）。
/// 尽力调大以吸收高吞吐 QUIC 突发窗口、避免 `UdpRcvbufErrors` 丢包；绝不缩小已有缓冲。
const QUIC_UDP_SOCKET_BUFFER_STEPS: [usize; 3] = [4 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024];

/// macOS 默认 UDP 发送缓冲（9216B）不足一个合法最大报文；只调大本内核持有
/// 的 socket，不缩小平台已有缓冲，也不改动系统全局参数。
pub fn prepare_udp_buffers(socket: &tokio::net::UdpSocket) -> std::io::Result<()> {
    let socket = socket2::SockRef::from(socket);
    if socket.send_buffer_size()? < MIN_UDP_SOCKET_BUFFER {
        socket.set_send_buffer_size(MIN_UDP_SOCKET_BUFFER)?;
    }
    if socket.recv_buffer_size()? < MIN_UDP_SOCKET_BUFFER {
        socket.set_recv_buffer_size(MIN_UDP_SOCKET_BUFFER)?;
    }
    Ok(())
}

/// 为 QUIC（Hysteria2 / TUIC）UDP 套接字按阶梯尽力放大内核收发缓冲。
///
/// Linux 默认 `rmem_default` 仅 208 KiB，高带宽 QUIC 多流下行极易触发内核接收队列溢出
/// （`UdpRcvbufErrors`）；阶梯探测可在不同 `rmem_max`/`wmem_max` 环境下安全生效且永不失败启动。
pub fn prepare_quic_udp_buffers<'a>(socket: impl Into<socket2::SockRef<'a>>) {
    let sock = socket.into();
    let current_recv = sock.recv_buffer_size().unwrap_or(0);
    for &size in &QUIC_UDP_SOCKET_BUFFER_STEPS {
        if current_recv >= size {
            break;
        }
        if sock.set_recv_buffer_size(size).is_ok() {
            break;
        }
    }
    let current_send = sock.send_buffer_size().unwrap_or(0);
    for &size in &QUIC_UDP_SOCKET_BUFFER_STEPS {
        if current_send >= size {
            break;
        }
        if sock.set_send_buffer_size(size).is_ok() {
            break;
        }
    }
}

/// 终止 `JoinSet` 内所有未完成任务并真实等待其全部退出。
pub async fn abort_and_join<T: 'static>(tasks: &mut tokio::task::JoinSet<T>) {
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

/// 在缓冲区内查找 `\r\n\r\n`，返回结束位置（含分隔符）。
pub fn find_head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

/// 有界读取 HTTP/1.x 请求头，返回 `(缓冲区, 头部结束位置)`。
///
/// `label` 只用于错误文案，让不同入口的日志能区分来源。
pub async fn read_http_head<S>(
    io: &mut S,
    max_head: usize,
    read_chunk: usize,
    label: &str,
) -> std::io::Result<(Vec<u8>, usize)>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let mut buffer = Vec::with_capacity(read_chunk);
    loop {
        if let Some(end) = find_head_end(&buffer) {
            return Ok((buffer, end));
        }
        if buffer.len() >= max_head {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{label}请求头超长"),
            ));
        }
        let mut chunk = vec![0u8; read_chunk];
        let remaining = (max_head - buffer.len()).min(chunk.len());
        let read = io.read(&mut chunk[..remaining]).await?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("{label}请求头提前结束"),
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

#[cfg(test)]
mod head_tests {
    use super::*;
    use tokio::io::AsyncWriteExt as _;

    #[tokio::test]
    async fn read_http_head_returns_buffer_and_boundary() {
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\ntail")
                .await
                .unwrap();
        });
        let (buffer, end) = read_http_head(&mut server, 8192, 1024, "测试")
            .await
            .unwrap();
        assert_eq!(&buffer[..end], b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        assert_eq!(&buffer[end..], b"tail");
    }

    #[tokio::test]
    async fn read_http_head_rejects_oversized_and_truncated() {
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
            drop(client);
        });
        let error = read_http_head(&mut server, 8192, 1024, "测试")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);

        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            let _ = client.write_all(&[b'a'; 64]).await;
            std::future::pending::<()>().await;
        });
        let error = read_http_head(&mut server, 8, 16, "测试")
            .await
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}
