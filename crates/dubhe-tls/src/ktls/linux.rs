use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use rustls::{ServerConfig, kernel::KernelConnection, server::ServerConnectionData};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

use super::{KtlsCryptoInfo, ServerTlsStream, confidentiality_limit, handshake_unbuffered};

const TCP_ULP: libc::c_int = 31;
const SOL_TLS: libc::c_int = 282;
const TLS_TX: libc::c_int = 1;
const TLS_RX: libc::c_int = 2;
const TLS_SET_RECORD_TYPE: libc::c_int = 1;
const TLS_GET_RECORD_TYPE: libc::c_int = 2;

const TLS_RECORD_TYPE_ALERT: u8 = 21;
const TLS_RECORD_TYPE_HANDSHAKE: u8 = 22;
const TLS_RECORD_TYPE_DATA: u8 = 23;
const TLS_ALERT_CLOSE_NOTIFY: u8 = 0;
const TLS_HANDSHAKE_KEY_UPDATE: u8 = 24;

pub(super) fn try_attach_tcp_ulp(stream: &TcpStream) -> bool {
    use std::os::fd::AsRawFd;
    const ULP_TLS: &[u8] = b"tls\0";
    // SAFETY: `fd` 为当前有效 TCP 套接字，`ULP_TLS` 为以 NUL 结尾的常量字符串。
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            TCP_ULP,
            ULP_TLS.as_ptr().cast(),
            ULP_TLS.len() as libc::socklen_t,
        )
    };
    rc == 0
}

fn install_ktls_direction(
    fd: std::os::fd::RawFd,
    direction: libc::c_int,
    info: &KtlsCryptoInfo,
) -> io::Result<()> {
    let (ptr, len) = info.as_ptr_and_len();
    // SAFETY: `info` 满足 Linux `<linux/tls.h>` `#[repr(C)]` ABI 布局，指针在调用期间有效。
    let rc = unsafe { libc::setsockopt(fd, SOL_TLS, direction, ptr, len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) async fn accept_linux_ktls(
    mut stream: TcpStream,
    config: Arc<ServerConfig>,
) -> io::Result<ServerTlsStream> {
    use std::os::fd::AsRawFd;

    let extracted = handshake_unbuffered(&mut stream, config).await?;
    let fd = stream.as_raw_fd();
    install_ktls_direction(fd, TLS_TX, &extracted.tx)?;
    install_ktls_direction(fd, TLS_RX, &extracted.rx)?;
    let confidentiality_limit = confidentiality_limit(extracted.kernel.negotiated_cipher_suite());
    Ok(ServerTlsStream::Ktls(Box::new(KtlsStream {
        stream: Arc::new(stream),
        shared: Arc::new(std::sync::Mutex::new(KtlsShared {
            kernel: extracted.kernel,
            tx_records_est: 0,
            confidentiality_limit,
            key_updates: 0,
            pending_tx_key_update: false,
        })),
        prefix: extracted.prefix,
        prefix_offset: 0,
        peer_closed: extracted.peer_closed,
        sni: extracted.sni,
        alpn: extracted.alpn,
    })))
}

const MAX_KEY_UPDATES_PER_CONN: u32 = 64;

/// 按 `cmsghdr` 最小对齐要求对齐的控制消息缓冲区，避免 `CMSG_FIRSTHDR` 产生未对齐 UB。
#[repr(C, align(8))]
struct AlignedCmsgBuf([u8; 64]);

struct KtlsShared {
    kernel: KernelConnection<ServerConnectionData>,
    tx_records_est: u64,
    confidentiality_limit: u64,
    key_updates: u32,
    pending_tx_key_update: bool,
}

impl KtlsShared {
    /// 若此前收到 `KeyUpdate(request_update=1)` 且发送回复尚未完成，在任何 TX 应用写之前
    /// 持锁发送 `KeyUpdate(0)` 并原子切换内核 `TLS_TX` 密钥，彻底避免并发写竞态与 `WouldBlock` 失同步。
    fn flush_pending_tx_key_update(&mut self, fd: std::os::fd::RawFd) -> io::Result<()> {
        if !self.pending_tx_key_update {
            return Ok(());
        }
        let reply = [TLS_HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0];
        send_ktls_control_record(fd, TLS_RECORD_TYPE_HANDSHAKE, &reply)?;
        let version = self.kernel.protocol_version();
        let (tx_seq, tx_secret) = self.kernel.update_tx_secret().map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("kTLS TX 密钥更新失败: {err}"),
            )
        })?;
        let tx_info = KtlsCryptoInfo::from_rustls(version, tx_seq, tx_secret)?;
        install_ktls_direction(fd, TLS_TX, &tx_info)?;
        self.tx_records_est = 0;
        self.pending_tx_key_update = false;
        Ok(())
    }
    fn handle_control_record(
        &mut self,
        fd: std::os::fd::RawFd,
        record_type: u8,
        payload: &[u8],
    ) -> io::Result<bool> {
        match record_type {
            TLS_RECORD_TYPE_ALERT => {
                // TLS Alert 为 2 字节 [level, description]；description == 0 表示 close_notify。
                if payload.len() == 2 && payload[1] == TLS_ALERT_CLOSE_NOTIFY {
                    return Ok(true);
                }
                Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "kTLS 收到对端致命 TLS Alert",
                ))
            }
            TLS_RECORD_TYPE_HANDSHAKE => {
                // TLS 1.3 KeyUpdate 握手消息格式：[type=24, len_hi=0, len_mid=0, len_lo=1, request_update]
                if payload.len() == 5
                    && payload[0] == TLS_HANDSHAKE_KEY_UPDATE
                    && payload[1] == 0
                    && payload[2] == 0
                    && payload[3] == 1
                {
                    if self.key_updates >= MAX_KEY_UPDATES_PER_CONN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "kTLS 对端 TLS 1.3 KeyUpdate 次数超过上限",
                        ));
                    }
                    self.key_updates += 1;
                    let request_update = payload[4];
                    if request_update > 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "kTLS 收到非法 TLS 1.3 KeyUpdate 参数",
                        ));
                    }
                    let version = self.kernel.protocol_version();
                    let (rx_seq, rx_secret) = self.kernel.update_rx_secret().map_err(|err| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("kTLS RX 密钥更新失败: {err}"),
                        )
                    })?;
                    let rx_info = KtlsCryptoInfo::from_rustls(version, rx_seq, rx_secret)?;
                    install_ktls_direction(fd, TLS_RX, &rx_info)?;

                    if request_update == 1 {
                        // 标记待发送 TX KeyUpdate 并在锁内立即尝试刷出；若套接字写缓冲暂时满
                        // (`WouldBlock`)，留待下一次 TX 写前继续完成，绝不丢弃回复导致 TX 失同步。
                        self.pending_tx_key_update = true;
                        match self.flush_pending_tx_key_update(fd) {
                            Ok(()) => {}
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                            Err(err) => return Err(err),
                        }
                    }
                    return Ok(false);
                }
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kTLS 收到未预期的握手后消息",
                ))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "kTLS 收到未知 TLS 记录类型",
            )),
        }
    }

    fn check_and_account_tx(&mut self, bytes: usize) -> io::Result<()> {
        if bytes == 0 {
            return Ok(());
        }
        // Linux kTLS 按最高 16 KiB 分片生成 TLS 记录；估算记录计数并在触及
        // AEAD 保密上限前安全终止连接（避免 nonce/标签重用风险）。
        let est = (bytes as u64).div_ceil(16_384);
        self.tx_records_est = self.tx_records_est.saturating_add(est);
        if self.tx_records_est >= self.confidentiality_limit {
            return Err(io::Error::other(
                "kTLS 单连接接近密码套件保密上限，已安全断开",
            ));
        }
        Ok(())
    }
}

/// Linux 内核态 kTLS 流封装。
pub struct KtlsStream {
    stream: Arc<TcpStream>,
    shared: Arc<std::sync::Mutex<KtlsShared>>,
    prefix: Vec<u8>,
    prefix_offset: usize,
    peer_closed: bool,
    pub(super) sni: Option<String>,
    pub(super) alpn: Option<Vec<u8>>,
}

/// Linux kTLS 读半部（与写半部无 `BiLock` 锁竞争）。
pub struct KtlsReadHalf {
    stream: Arc<TcpStream>,
    shared: Arc<std::sync::Mutex<KtlsShared>>,
    prefix: Vec<u8>,
    prefix_offset: usize,
    peer_closed: bool,
}

/// Linux kTLS 写半部（与读半部无 `BiLock` 锁竞争）。
pub struct KtlsWriteHalf {
    stream: Arc<TcpStream>,
    shared: Arc<std::sync::Mutex<KtlsShared>>,
}

impl KtlsStream {
    pub fn into_split(self) -> (KtlsReadHalf, KtlsWriteHalf) {
        (
            KtlsReadHalf {
                stream: self.stream.clone(),
                shared: self.shared.clone(),
                prefix: self.prefix,
                prefix_offset: self.prefix_offset,
                peer_closed: self.peer_closed,
            },
            KtlsWriteHalf {
                stream: self.stream,
                shared: self.shared,
            },
        )
    }

    /// 供 Linux `splice(2)` 零拷贝转发路径访问底层已启用 kTLS 的 TCP 套接字。
    pub fn tcp_stream(&self) -> &TcpStream {
        &self.stream
    }

    /// 取出握手粘包前置明文（若存在），供进入 `splice(2)` 前先刷入对端。
    pub fn take_prefix(&mut self) -> Vec<u8> {
        if self.prefix_offset >= self.prefix.len() {
            self.prefix.clear();
            self.prefix_offset = 0;
            return Vec::new();
        }
        let rest = self.prefix[self.prefix_offset..].to_vec();
        self.prefix.clear();
        self.prefix_offset = 0;
        rest
    }

    pub fn peer_closed(&self) -> bool {
        self.peer_closed
    }

    /// 当 `splice(ktls_fd -> pipe)` 返回 `EIO` 时读取一条 TLS 控制记录（如 `close_notify`
    /// 或 TLS 1.3 `KeyUpdate`），返回：
    /// - `Ok(KtlsRxEvent::Eof)`：对端已发送 `close_notify` 或关闭连接；
    /// - `Ok(KtlsRxEvent::ControlHandled)`：已透明完成密钥更新，可继续 `splice`；
    /// - `Ok(KtlsRxEvent::Data(bytes))`：实际读出一段应用数据（极罕见竞态），调用方应写入目标。
    pub fn handle_rx_control(&self, scratch: &mut [u8]) -> io::Result<KtlsRxEvent> {
        use std::os::fd::AsRawFd;
        let fd = self.stream.as_raw_fd();
        let (n, record_type) = recv_ktls_record(fd, scratch)?;
        if n == 0 {
            return Ok(KtlsRxEvent::Eof);
        }
        if record_type == TLS_RECORD_TYPE_DATA {
            return Ok(KtlsRxEvent::Data(n));
        }
        let is_eof = self
            .shared
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .handle_control_record(fd, record_type, &scratch[..n])?;
        if is_eof {
            Ok(KtlsRxEvent::Eof)
        } else {
            Ok(KtlsRxEvent::ControlHandled)
        }
    }

    /// 在 `KtlsShared` 互斥锁保护下先刷新待发 TX `KeyUpdate`，再执行单步非阻塞写操作并计账，
    /// 保证 `splice(2)` 下行零拷贝写与 RX 触发的 TX 密钥切换严格串行。
    pub fn write_tx_locked<F>(&self, write_op: F) -> io::Result<usize>
    where
        F: FnOnce() -> io::Result<usize>,
    {
        use std::os::fd::AsRawFd;
        let fd = self.stream.as_raw_fd();
        let mut guard = self.shared.lock().unwrap_or_else(|err| err.into_inner());
        guard.flush_pending_tx_key_update(fd)?;
        let n = write_op()?;
        if n > 0 {
            guard.check_and_account_tx(n)?;
        }
        Ok(n)
    }

    /// 记录通过 `splice(pipe -> ktls_fd)` 发出的明文字节并校验 AEAD 保密上限。
    #[allow(dead_code)]
    pub fn account_tx(&self, bytes: usize) -> io::Result<()> {
        self.shared
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .check_and_account_tx(bytes)
    }

    /// 向对端发送 TLS `close_notify` 告警并关闭 TCP 写半部。
    pub fn shutdown_write(&self) {
        use std::os::fd::AsRawFd;
        let fd = self.stream.as_raw_fd();
        let mut guard = self.shared.lock().unwrap_or_else(|err| err.into_inner());
        let _ = guard.flush_pending_tx_key_update(fd);
        let _ = send_ktls_control_record(fd, TLS_RECORD_TYPE_ALERT, &[1, TLS_ALERT_CLOSE_NOTIFY]);
        // SAFETY: `fd` 为当前有效 TCP 套接字，`SHUT_WR` 仅半关闭写方向。
        unsafe {
            let _ = libc::shutdown(fd, libc::SHUT_WR);
        }
    }
}

/// `KtlsStream::handle_rx_control` 的处理结果。
pub enum KtlsRxEvent {
    Eof,
    ControlHandled,
    Data(usize),
}

#[cfg(all(target_os = "linux", target_env = "musl"))]
fn linux_cmsg_len(len: u32) -> libc::socklen_t {
    len
}

#[cfg(all(target_os = "linux", not(target_env = "musl")))]
fn linux_cmsg_len(len: u32) -> libc::size_t {
    len as libc::size_t
}

fn recv_ktls_record(fd: std::os::fd::RawFd, dst: &mut [u8]) -> io::Result<(usize, u8)> {
    let mut iov = libc::iovec {
        iov_base: dst.as_mut_ptr().cast(),
        iov_len: dst.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
    // SAFETY: 全零初始化符合 POSIX `msghdr` 要求，`AlignedCmsgBuf` 满足 `cmsghdr` 对齐要求。
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
    msg.msg_controllen = linux_cmsg_len(cmsg_buf.0.len() as u32);

    // SAFETY: `fd`、`iov`、`cmsg_buf` 指针及长度均有效。
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n == 0 {
        return Ok((0, TLS_RECORD_TYPE_DATA));
    }

    let mut record_type = TLS_RECORD_TYPE_DATA;
    // SAFETY: 使用标准 libc CMSG 宏遍历内核返回的辅助控制消息，并在解引用前校验载荷长度。
    unsafe {
        let min_len = linux_cmsg_len(libc::CMSG_LEN(1));
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == SOL_TLS
                && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE
                && (*cmsg).cmsg_len >= min_len
            {
                record_type = *libc::CMSG_DATA(cmsg);
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((n, record_type))
}

fn send_ktls_control_record(
    fd: std::os::fd::RawFd,
    record_type: u8,
    payload: &[u8],
) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast_mut().cast(),
        iov_len: payload.len(),
    };
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
    // SAFETY: 全零初始化符合 POSIX `msghdr` 与 CMSG 宏前置条件，`AlignedCmsgBuf` 满足对齐要求。
    unsafe {
        let cmsg_space = libc::CMSG_SPACE(1);
        if (cmsg_space as usize) > cmsg_buf.0.len() {
            return Err(io::Error::other("kTLS 控制消息缓冲不足"));
        }
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
        msg.msg_controllen = linux_cmsg_len(cmsg_space);

        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return Err(io::Error::other("kTLS 构造控制消息头失败"));
        }
        (*cmsg).cmsg_level = SOL_TLS;
        (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
        (*cmsg).cmsg_len = linux_cmsg_len(libc::CMSG_LEN(1));
        *libc::CMSG_DATA(cmsg) = record_type;

        let n = libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if (n as usize) != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "kTLS 控制消息未完整发送",
            ));
        }
    }
    Ok(())
}

fn poll_ktls_read(
    stream: &TcpStream,
    shared: &std::sync::Mutex<KtlsShared>,
    prefix: &mut Vec<u8>,
    prefix_offset: &mut usize,
    peer_closed: &mut bool,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    if *prefix_offset < prefix.len() {
        let remaining = &prefix[*prefix_offset..];
        let to_copy = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..to_copy]);
        *prefix_offset += to_copy;
        if *prefix_offset == prefix.len() {
            *prefix = Vec::new();
            *prefix_offset = 0;
        }
        return Poll::Ready(Ok(()));
    }
    if *peer_closed || buf.remaining() == 0 {
        return Poll::Ready(Ok(()));
    }

    loop {
        match stream.poll_read_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        let fd = stream.as_raw_fd();
        // 若调用方目标缓冲小于 64 字节（如 read_u8()），先读入 64 字节栈缓冲，避免截断 2B Alert / 5B KeyUpdate。
        if buf.remaining() < 64 {
            let mut small = [0u8; 64];
            match stream.try_io(Interest::READABLE, || recv_ktls_record(fd, &mut small)) {
                Ok((0, _)) => {
                    *peer_closed = true;
                    return Poll::Ready(Ok(()));
                }
                Ok((n, TLS_RECORD_TYPE_DATA)) => {
                    let take = n.min(buf.remaining());
                    buf.put_slice(&small[..take]);
                    if n > take {
                        *prefix = small[take..n].to_vec();
                        *prefix_offset = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok((n, record_type)) => {
                    let is_eof = shared
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .handle_control_record(fd, record_type, &small[..n])?;
                    if is_eof {
                        *peer_closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    continue;
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Poll::Ready(Err(err)),
            }
        }
        let unfilled = buf.initialize_unfilled();
        match stream.try_io(Interest::READABLE, || recv_ktls_record(fd, unfilled)) {
            Ok((0, _)) => {
                *peer_closed = true;
                return Poll::Ready(Ok(()));
            }
            Ok((n, TLS_RECORD_TYPE_DATA)) => {
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
            Ok((n, record_type)) => {
                let mut ctrl = [0u8; 64];
                let copy_len = n.min(ctrl.len());
                ctrl[..copy_len].copy_from_slice(&unfilled[..copy_len]);
                let is_eof = shared
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .handle_control_record(fd, record_type, &ctrl[..copy_len])?;
                if is_eof {
                    *peer_closed = true;
                    return Poll::Ready(Ok(()));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
}

fn poll_ktls_write(
    stream: &TcpStream,
    shared: &std::sync::Mutex<KtlsShared>,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<io::Result<usize>> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;
    let fd = stream.as_raw_fd();
    loop {
        match stream.poll_write_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        let write_res = stream.try_io(Interest::WRITABLE, || {
            let mut guard = shared.lock().unwrap_or_else(|err| err.into_inner());
            guard.flush_pending_tx_key_update(fd)?;
            let n = stream.try_write(buf)?;
            guard.check_and_account_tx(n)?;
            Ok(n)
        });
        match write_res {
            Ok(n) => return Poll::Ready(Ok(n)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
}

fn poll_ktls_write_vectored(
    stream: &TcpStream,
    shared: &std::sync::Mutex<KtlsShared>,
    cx: &mut Context<'_>,
    bufs: &[io::IoSlice<'_>],
) -> Poll<io::Result<usize>> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;
    let fd = stream.as_raw_fd();
    loop {
        match stream.poll_write_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        let write_res = stream.try_io(Interest::WRITABLE, || {
            let mut guard = shared.lock().unwrap_or_else(|err| err.into_inner());
            guard.flush_pending_tx_key_update(fd)?;
            let n = stream.try_write_vectored(bufs)?;
            guard.check_and_account_tx(n)?;
            Ok(n)
        });
        match write_res {
            Ok(n) => return Poll::Ready(Ok(n)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
}

fn poll_ktls_shutdown(
    stream: &TcpStream,
    shared: &std::sync::Mutex<KtlsShared>,
) -> Poll<io::Result<()>> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut guard = shared.lock().unwrap_or_else(|err| err.into_inner());
    let _ = guard.flush_pending_tx_key_update(fd);
    // 尽力发送 TLS close_notify 告警再半关闭 TCP 写方向，与标准 TLS 语义一致。
    let _ = send_ktls_control_record(fd, TLS_RECORD_TYPE_ALERT, &[1, TLS_ALERT_CLOSE_NOTIFY]);
    // SAFETY: `fd` 为当前有效 TCP 套接字。
    let rc = unsafe { libc::shutdown(fd, libc::SHUT_WR) };
    if rc == 0 {
        Poll::Ready(Ok(()))
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTCONN) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(err))
        }
    }
}

impl AsyncRead for KtlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_ktls_read(
            &this.stream,
            &this.shared,
            &mut this.prefix,
            &mut this.prefix_offset,
            &mut this.peer_closed,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for KtlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_ktls_write(&this.stream, &this.shared, cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_ktls_write_vectored(&this.stream, &this.shared, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_ktls_shutdown(&this.stream, &this.shared)
    }
}

impl AsyncRead for KtlsReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_ktls_read(
            &this.stream,
            &this.shared,
            &mut this.prefix,
            &mut this.prefix_offset,
            &mut this.peer_closed,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for KtlsWriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_ktls_write(&this.stream, &this.shared, cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_ktls_write_vectored(&this.stream, &this.shared, cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_ktls_shutdown(&this.stream, &this.shared)
    }
}
