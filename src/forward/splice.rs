//! Linux kTLS <-> 直连 TCP `splice(2)` 零拷贝双向中继。
//!
//! 仅在入站为已启用 Linux kTLS 的 [`crate::tls::ServerTlsStream`] 且出站为直连裸
//! [`tokio::net::TcpStream`] 时启用；其余场景自动走既有 `forward::relay` 用户态中继。
//!
//! 安全与正确性约束：
//! - 保留全部计数口径：全局 `Stats`、单连接 `Connection` 注册表、每用户 `UserCounters`；
//! - 保留管理接口强制断连检查（`Connection::is_closed`）与连接级 `idle_timeout`；
//! - 两个匿名管道均以 `O_NONBLOCK | O_CLOEXEC` 创建并由 `OwnedFd` RAII 托管，绝不泄漏 FD；
//! - `splice(ktls_fd -> pipe)` 遇 `EIO` 时通过 `KtlsStream::handle_rx_control` 处理
//!   `close_notify`（正常 EOF）与 TLS 1.3 `KeyUpdate`（内核态无缝轮换 RX/TX 密钥）；
//! - 在不支持 `tls_sw_splice_read` 的老内核（返回 `EINVAL`/`ENOSYS`）上，上行自动降级为
//!   用户态 `recvmsg` 读取，下行仍走零拷贝 `splice`，绝不中断连接。

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::Arc,
};

use tokio::{io::Interest, net::TcpStream};

use super::relay::RelayWatchdog;

use crate::{
    connections::Connection,
    telemetry::{Gauge, Stats, UserCounters},
    tls::ktls::{KtlsRxEvent, KtlsStream},
};

const PIPE_SIZE_BYTES: libc::c_int = 128 * 1024;
const UPLINK_SPLICE_CHUNK: usize = 64 * 1024;
const DOWNLINK_SPLICE_CHUNK: usize = 128 * 1024;
const SPLICE_FLAGS: libc::c_uint = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;

struct Pipe {
    rd: OwnedFd,
    wr: OwnedFd,
}

impl Pipe {
    fn new() -> io::Result<Self> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` 为有效可写 2 元素数组。
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe2` 成功返回一对全新且由本结构体独占的文件描述符。
        let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        // 尽力放大管道环形缓冲至 128 KiB；受 `/proc/sys/fs/pipe-max-size` 限制失败时忽略。
        // SAFETY: `wr` 有效，`F_SETPIPE_SZ` 接受单个 `c_int` 参数。
        unsafe {
            let _ = libc::fcntl(wr.as_raw_fd(), libc::F_SETPIPE_SZ, PIPE_SIZE_BYTES);
        }
        Ok(Self { rd, wr })
    }
}

fn splice_once(fd_in: RawFd, fd_out: RawFd, len: usize) -> io::Result<usize> {
    // SAFETY: 偏移量指针均为 NULL（流/管道），由调用方保证 fd 有效且 len > 0。
    let n = unsafe {
        libc::splice(
            fd_in,
            std::ptr::null_mut(),
            fd_out,
            std::ptr::null_mut(),
            len,
            SPLICE_FLAGS,
        )
    };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

fn shutdown_write_fd(fd: RawFd) {
    // SAFETY: `fd` 为当前有效 TCP 套接字，`SHUT_WR` 仅半关闭写方向。
    unsafe {
        let _ = libc::shutdown(fd, libc::SHUT_WR);
    }
}

fn check_session_open(session: Option<&Arc<Connection>>) -> io::Result<()> {
    if session.is_some_and(|conn| conn.is_closed()) {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "连接已被管理接口关闭",
        ));
    }
    Ok(())
}

async fn session_cancelled(session: Option<&Arc<Connection>>) {
    match session {
        Some(conn) => conn.cancelled().await,
        None => std::future::pending().await,
    }
}

async fn write_all_tcp(tcp: &TcpStream, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        tcp.writable().await?;
        match tcp.try_write(data) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "直连 TCP 前缀写入返回 0",
                ));
            }
            Ok(n) => data = &data[n..],
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// 执行 Linux kTLS <-> 直连 TCP 的零拷贝双向 `splice(2)` 中继。
pub(super) async fn relay_ktls_tcp(
    mut ktls: Box<KtlsStream>,
    sniff_prefix: Vec<u8>,
    target: TcpStream,
    session: Option<Arc<Connection>>,
    stats: Arc<Stats>,
    user: Option<Arc<UserCounters>>,
) -> io::Result<()> {
    let _flow = stats.enter(Gauge::Tcp);
    let _session_guard = session.clone();
    let idle = stats.idle_timeout();
    let uplink_only = stats.uplink_only_timeout();
    let downlink_only = stats.downlink_only_timeout();

    // 先将嗅探前缀与 kTLS 握手粘包前置明文按原始顺序刷给直连目标，保证记录边界完全对齐。
    let ktls_prefix = ktls.take_prefix();
    if !sniff_prefix.is_empty() {
        check_session_open(session.as_ref())?;
        write_all_tcp(&target, &sniff_prefix).await?;
        stats.add_bytes(true, sniff_prefix.len());
        if let Some(conn) = &session {
            conn.add_upload(sniff_prefix.len() as u64);
        }
        // `sniff_prefix` 已在调用方归入 `user`，这里不再重复加 `user`。
    }
    if !ktls_prefix.is_empty() {
        check_session_open(session.as_ref())?;
        write_all_tcp(&target, &ktls_prefix).await?;
        stats.add_bytes(true, ktls_prefix.len());
        if let Some(conn) = &session {
            conn.add_upload(ktls_prefix.len() as u64);
        }
        if let Some(counter) = &user {
            counter.add(true, ktls_prefix.len());
        }
    }

    let pipe_up = Pipe::new()?;
    let pipe_dn = Pipe::new()?;
    let watchdog = RelayWatchdog::new(idle);
    let ktls_ref: &KtlsStream = &ktls;
    let target_ref: &TcpStream = &target;

    let copy = async {
        let up = async {
            let res = splice_uplink(
                ktls_ref,
                target_ref,
                &pipe_up,
                session.as_ref(),
                &stats,
                user.as_ref(),
                &watchdog,
            )
            .await;
            if res.is_ok() {
                watchdog.tighten(downlink_only);
            }
            res
        };
        let dn = async {
            let res = splice_downlink(
                target_ref,
                ktls_ref,
                &pipe_dn,
                session.as_ref(),
                &stats,
                user.as_ref(),
                &watchdog,
            )
            .await;
            if res.is_ok() {
                watchdog.tighten(uplink_only);
            }
            res
        };
        tokio::try_join!(up, dn)?;
        Ok::<_, io::Error>(())
    };

    let has_timeout = idle.is_some() || uplink_only.is_some() || downlink_only.is_some();
    let watchdog_wait = watchdog.clone();
    let idle_fut = async move {
        if has_timeout {
            watchdog_wait.wait().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        biased;
        () = session_cancelled(session.as_ref()) => {
            Err(io::Error::new(io::ErrorKind::ConnectionAborted, "连接已被管理接口关闭"))
        }
        result = copy => result,
        () = idle_fut => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "中继空闲超时"))
        }
    }
}

async fn splice_uplink(
    ktls: &KtlsStream,
    target: &TcpStream,
    pipe: &Pipe,
    session: Option<&Arc<Connection>>,
    stats: &Stats,
    user: Option<&Arc<UserCounters>>,
    watchdog: &RelayWatchdog,
) -> io::Result<()> {
    let ktls_tcp = ktls.tcp_stream();
    let ktls_fd = ktls_tcp.as_raw_fd();
    let target_fd = target.as_raw_fd();
    let pipe_rd = pipe.rd.as_raw_fd();
    let pipe_wr = pipe.wr.as_raw_fd();

    let mut in_pipe = 0usize;
    let mut rx_splice_supported = true;
    let mut ctrl_scratch = Vec::new();

    if !ktls.peer_closed() {
        loop {
            check_session_open(session)?;
            if in_pipe == 0 {
                ktls_tcp.readable().await?;
                if rx_splice_supported {
                    match ktls_tcp.try_io(Interest::READABLE, || {
                        splice_once(ktls_fd, pipe_wr, UPLINK_SPLICE_CHUNK)
                    }) {
                        Ok(0) => break,
                        Ok(n) => {
                            in_pipe = n;
                            watchdog.mark_active();
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(err)
                            if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOSYS)) =>
                        {
                            // 旧内核不支持 `tls_sw_splice_read`，本方向降级为 `recvmsg` 读取。
                            rx_splice_supported = false;
                            continue;
                        }
                        Err(err) if err.raw_os_error() == Some(libc::EIO) => {
                            if ctrl_scratch.is_empty() {
                                ctrl_scratch.resize(16 * 1024, 0);
                            }
                            match ktls_tcp.try_io(Interest::READABLE, || {
                                ktls.handle_rx_control(&mut ctrl_scratch)
                            }) {
                                Ok(KtlsRxEvent::Eof) => break,
                                Ok(KtlsRxEvent::ControlHandled) => continue,
                                Ok(KtlsRxEvent::Data(n)) => {
                                    write_all_tcp(target, &ctrl_scratch[..n]).await?;
                                    watchdog.mark_active();
                                    stats.add_bytes(true, n);
                                    if let Some(conn) = session {
                                        conn.add_upload(n as u64);
                                    }
                                    if let Some(counter) = user {
                                        counter.add(true, n);
                                    }
                                    continue;
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                                Err(e) => return Err(e),
                            }
                        }
                        Err(err) => return Err(err),
                    }
                } else {
                    if ctrl_scratch.is_empty() {
                        ctrl_scratch.resize(32 * 1024, 0);
                    }
                    match ktls_tcp.try_io(Interest::READABLE, || {
                        ktls.handle_rx_control(&mut ctrl_scratch)
                    }) {
                        Ok(KtlsRxEvent::Eof) => break,
                        Ok(KtlsRxEvent::ControlHandled) => continue,
                        Ok(KtlsRxEvent::Data(n)) => {
                            write_all_tcp(target, &ctrl_scratch[..n]).await?;
                            watchdog.mark_active();
                            stats.add_bytes(true, n);
                            if let Some(conn) = session {
                                conn.add_upload(n as u64);
                            }
                            if let Some(counter) = user {
                                counter.add(true, n);
                            }
                            continue;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(e) => return Err(e),
                    }
                }
            }

            while in_pipe > 0 {
                check_session_open(session)?;
                target.writable().await?;
                match target.try_io(Interest::WRITABLE, || {
                    splice_once(pipe_rd, target_fd, in_pipe)
                }) {
                    Ok(0) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "直连 TCP splice 写入返回 0",
                        ));
                    }
                    Ok(n) => {
                        in_pipe -= n;
                        watchdog.mark_active();
                        stats.add_bytes(true, n);
                        if let Some(conn) = session {
                            conn.add_upload(n as u64);
                        }
                        if let Some(counter) = user {
                            counter.add(true, n);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Err(err),
                }
            }
        }
    }

    shutdown_write_fd(target_fd);
    Ok(())
}

async fn splice_downlink(
    target: &TcpStream,
    ktls: &KtlsStream,
    pipe: &Pipe,
    session: Option<&Arc<Connection>>,
    stats: &Stats,
    user: Option<&Arc<UserCounters>>,
    watchdog: &RelayWatchdog,
) -> io::Result<()> {
    let ktls_tcp = ktls.tcp_stream();
    let target_fd = target.as_raw_fd();
    let ktls_fd = ktls_tcp.as_raw_fd();
    let pipe_rd = pipe.rd.as_raw_fd();
    let pipe_wr = pipe.wr.as_raw_fd();

    let mut in_pipe = 0usize;
    loop {
        check_session_open(session)?;
        if in_pipe == 0 {
            target.readable().await?;
            match target.try_io(Interest::READABLE, || {
                splice_once(target_fd, pipe_wr, DOWNLINK_SPLICE_CHUNK)
            }) {
                Ok(0) => break,
                Ok(n) => {
                    in_pipe = n;
                    watchdog.mark_active();
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }

        while in_pipe > 0 {
            check_session_open(session)?;
            ktls_tcp.writable().await?;
            match ktls_tcp.try_io(Interest::WRITABLE, || {
                ktls.write_tx_locked(|| splice_once(pipe_rd, ktls_fd, in_pipe))
            }) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "kTLS splice 写入返回 0",
                    ));
                }
                Ok(n) => {
                    in_pipe -= n;
                    watchdog.mark_active();
                    stats.add_bytes(false, n);
                    if let Some(conn) = session {
                        conn.add_download(n as u64);
                    }
                    if let Some(counter) = user {
                        counter.add(false, n);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }

    ktls.shutdown_write();
    Ok(())
}

/// 执行裸 TCP <-> 直连 TCP 的零拷贝双向 `splice(2)` 中继（适用于 SOCKS5 / Dokodemo / 明文入站）。
pub(super) async fn relay_tcp_tcp(
    client: TcpStream,
    sniff_prefix: Vec<u8>,
    target: TcpStream,
    session: Option<Arc<Connection>>,
    stats: Arc<Stats>,
    user: Option<Arc<UserCounters>>,
) -> io::Result<()> {
    let _flow = stats.enter(Gauge::Tcp);
    let _session_guard = session.clone();
    let idle = stats.idle_timeout();
    let uplink_only = stats.uplink_only_timeout();
    let downlink_only = stats.downlink_only_timeout();

    if !sniff_prefix.is_empty() {
        check_session_open(session.as_ref())?;
        write_all_tcp(&target, &sniff_prefix).await?;
        stats.add_bytes(true, sniff_prefix.len());
        if let Some(conn) = &session {
            conn.add_upload(sniff_prefix.len() as u64);
        }
        // `sniff_prefix` 已在调用方归入 `user`，这里不再重复加 `user`。
    }

    let pipe_up = Pipe::new()?;
    let pipe_dn = Pipe::new()?;
    let watchdog = RelayWatchdog::new(idle);
    let client_ref: &TcpStream = &client;
    let target_ref: &TcpStream = &target;

    let copy = async {
        let up = async {
            let res = splice_tcp_dir(
                client_ref,
                target_ref,
                &pipe_up,
                true,
                session.as_ref(),
                &stats,
                user.as_ref(),
                &watchdog,
            )
            .await;
            if res.is_ok() {
                watchdog.tighten(downlink_only);
            }
            res
        };
        let dn = async {
            let res = splice_tcp_dir(
                target_ref,
                client_ref,
                &pipe_dn,
                false,
                session.as_ref(),
                &stats,
                user.as_ref(),
                &watchdog,
            )
            .await;
            if res.is_ok() {
                watchdog.tighten(uplink_only);
            }
            res
        };
        tokio::try_join!(up, dn)?;
        Ok::<_, io::Error>(())
    };

    let has_timeout = idle.is_some() || uplink_only.is_some() || downlink_only.is_some();
    let watchdog_wait = watchdog.clone();
    let idle_fut = async move {
        if has_timeout {
            watchdog_wait.wait().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        biased;
        () = session_cancelled(session.as_ref()) => {
            Err(io::Error::new(io::ErrorKind::ConnectionAborted, "连接已被管理接口关闭"))
        }
        result = copy => result,
        () = idle_fut => {
            Err(io::Error::new(io::ErrorKind::TimedOut, "中继空闲超时"))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn splice_tcp_dir(
    src: &TcpStream,
    dst: &TcpStream,
    pipe: &Pipe,
    uplink: bool,
    session: Option<&Arc<Connection>>,
    stats: &Stats,
    user: Option<&Arc<UserCounters>>,
    watchdog: &RelayWatchdog,
) -> io::Result<()> {
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let pipe_rd = pipe.rd.as_raw_fd();
    let pipe_wr = pipe.wr.as_raw_fd();

    let mut in_pipe = 0usize;
    loop {
        check_session_open(session)?;
        if in_pipe == 0 {
            src.readable().await?;
            match src.try_io(Interest::READABLE, || {
                splice_once(src_fd, pipe_wr, DOWNLINK_SPLICE_CHUNK)
            }) {
                Ok(0) => break,
                Ok(n) => {
                    in_pipe = n;
                    watchdog.mark_active();
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }

        while in_pipe > 0 {
            check_session_open(session)?;
            dst.writable().await?;
            match dst.try_io(Interest::WRITABLE, || splice_once(pipe_rd, dst_fd, in_pipe)) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "直连 TCP splice 写入返回 0",
                    ));
                }
                Ok(n) => {
                    in_pipe -= n;
                    watchdog.mark_active();
                    stats.add_bytes(uplink, n);
                    if let Some(conn) = session {
                        if uplink {
                            conn.add_upload(n as u64);
                        } else {
                            conn.add_download(n as u64);
                        }
                    }
                    if let Some(counter) = user {
                        counter.add(uplink, n);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }

    shutdown_write_fd(dst_fd);
    Ok(())
}
