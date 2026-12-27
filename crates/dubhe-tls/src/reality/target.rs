//! 固定目标的辅助连接与原始回落；绝对握手期限由调用方统一施加。
//!
//! 此处只解释有界 record 布局，不能解密或认证目标的加密握手消息。
//! Target 始终保留原 socket 和每次 read 得到的全部下行字节，包括取消时的半条 record。
use std::{
    io,
    net::{IpAddr, SocketAddr},
    ops::Range,
    time::Duration,
};

use rustls::server::reality::RecordPlan;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    time::{Instant, sleep_until, timeout},
};

use dubhe_core::{
    session::{Host, Target as Destination},
    stream::BoxFuture,
};

use crate::config::Reality;

/// REALITY 辅助目标拨号器：由宿主运行时注入 DNS 解析与逐地址建连预算，
/// 避免 `dubhe-tls` 反向依赖 `forward`/`dns`/`runtime`。
pub trait RealityDialer: Send + Sync {
    fn dial_timeout(&self) -> Duration;
    fn resolve<'a>(&'a self, target: &'a Destination)
    -> BoxFuture<'a, io::Result<Vec<SocketAddr>>>;
    fn dial_addresses<'a>(
        &'a self,
        addresses: &'a [SocketAddr],
    ) -> BoxFuture<'a, io::Result<TcpStream>>;
}

impl<T: RealityDialer + ?Sized> RealityDialer for std::sync::Arc<T> {
    fn dial_timeout(&self) -> Duration {
        (**self).dial_timeout()
    }

    fn resolve<'a>(
        &'a self,
        target: &'a Destination,
    ) -> BoxFuture<'a, io::Result<Vec<SocketAddr>>> {
        (**self).resolve(target)
    }

    fn dial_addresses<'a>(
        &'a self,
        addresses: &'a [SocketAddr],
    ) -> BoxFuture<'a, io::Result<TcpStream>> {
        (**self).dial_addresses(addresses)
    }
}

const MAX_CAPTURE: usize = 131_072;
const MAX_RECORDS: usize = 32;
const MAX_PAYLOAD: usize = 18_432;
const MAX_SERVER_HELLO: usize = 2048;
const READ_CHUNK: usize = 4096;
const COPY_BUFFER: usize = 16 * 1024;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "REALITY 目标模板无效或超限")
}

fn elapsed() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "REALITY 固定目标期限已到")
}

// 不派生 Debug：保存的原始报文不属于可公开的错误诊断。
pub struct Target {
    stream: TcpStream,
    capture: Capture,
    template_started: bool,
}

impl Target {
    /// 调用方持有 accepted/handshake 许可，并将此操作包在同一绝对握手期限内。
    /// 不调用业务路由/Counted，DNS 与逐地址拨号仍共享现有预算。
    pub async fn connect(
        config: &Reality,
        dialer: &dyn RealityDialer,
        listeners: &[SocketAddr],
        prefix: &[u8],
    ) -> io::Result<Self> {
        if prefix.len() > MAX_CAPTURE || config.target.port == 0 {
            return Err(invalid());
        }
        let destination = Destination {
            host: match config.target.host.parse::<IpAddr>() {
                Ok(ip) => Host::Ip(ip),
                Err(_) => Host::Domain(config.target.host.clone()),
            },
            port: config.target.port,
        };
        timeout(dialer.dial_timeout(), async {
            let addresses = dialer.resolve(&destination).await?;
            let local_ips = local_interface_ips();
            // 先检查整个解析结果，不能先拨一项后才发现其余项指向本 Server。
            for address in &addresses {
                check_address_with_locals(*address, listeners, &local_ips)?;
            }
            let mut stream = dialer.dial_addresses(&addresses).await?;
            // 建连后再校验一次对端地址与本端地址不重合，防止通配监听下经由网卡别名回环。
            if let (Ok(local), Ok(peer)) = (stream.local_addr(), stream.peer_addr())
                && canonical(local.ip()) == canonical(peer.ip())
                && listeners.iter().any(|listener| {
                    let listening_ip = canonical(listener.ip());
                    listener.port() == peer.port()
                        && (listening_ip.is_unspecified() || listening_ip == canonical(peer.ip()))
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "REALITY 固定目标不能指向本 Server 或未指定地址",
                ));
            }
            stream.write_all(prefix).await?;
            Ok(Self {
                stream,
                capture: Capture::default(),
                template_started: false,
            })
        })
        .await
        .map_err(|_| elapsed())?
    }

    /// 每个连接只采集一次；失败或 timeout 取消后仍可将 self 移入 fallback。
    /// 原始 SH 的套件/组/SID/扩展检查由受限 rustls hook 再执行。
    pub async fn template(&mut self) -> io::Result<(Vec<u8>, RecordPlan)> {
        if self.template_started {
            return Err(invalid());
        }
        self.template_started = true;
        collect_template(&mut self.stream, &mut self.capture).await
    }

    /// 消费原连接，先回放已读下行，再排空原始双向流；没有第二次目标拨号。
    /// 两向 pump 是同一 future 的子 future，不生成后台任务；外层 drop 即关闭两 socket。
    pub async fn fallback(self, mut client: TcpStream, config: &Reality) -> io::Result<()> {
        let mut stream = self.stream;
        fallback_relay(client.split(), stream.split(), &self.capture.bytes, config).await
    }
}

// 借用 TCP 半流，不增加任务或缓冲；测试可以用内存半流精确驱动两条期限。
async fn fallback_relay(
    (client_read, client_write): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    (target_read, target_write): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    captured: &[u8],
    config: &Reality,
) -> io::Result<()> {
    let idle = Duration::from_millis(config.fallback_idle_timeout_ms);
    let total = Duration::from_millis(config.fallback_max_duration_ms);
    if idle.is_zero() || total < idle {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "REALITY 回落期限无效",
        ));
    }
    let now = Instant::now();
    let deadline = now.checked_add(total).ok_or_else(elapsed)?;
    let (progress, mut observed) = watch::channel(now);
    let relay = async {
        tokio::try_join!(
            pump(client_read, target_write, &[], &progress),
            pump(target_read, client_write, captured, &progress),
        )?;
        Ok(())
    };
    tokio::pin!(relay);
    loop {
        let last = *observed.borrow_and_update();
        let idle_deadline = last.checked_add(idle).ok_or_else(elapsed)?;
        tokio::select! {
            biased;
            _ = sleep_until(deadline) => return Err(elapsed()),
            _ = sleep_until(idle_deadline) => {
                // 同一 poll 中另一方向可能刚推进，不能按旧快照误判 idle。
                if Instant::now().duration_since(*observed.borrow()) >= idle {
                    return Err(elapsed());
                }
            }
            result = &mut relay => return result,
            _ = observed.changed() => {}
        }
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    }
}

fn check_address_with_locals(
    address: SocketAddr,
    listeners: &[SocketAddr],
    local_ips: &[IpAddr],
) -> io::Result<()> {
    let ip = canonical(address.ip());
    if address.port() == 0
        || ip.is_unspecified()
        || listeners.iter().any(|listener| {
            let listening_ip = canonical(listener.ip());
            listener.port() == address.port()
                && (listening_ip == ip
                    || ((listening_ip.is_loopback() || listening_ip.is_unspecified())
                        && ip.is_loopback())
                    || (listening_ip.is_unspecified()
                        && local_ips.iter().any(|local| canonical(*local) == ip)))
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "REALITY 固定目标不能指向本 Server 或未指定地址",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn local_interface_ips() -> Vec<IpAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    let mut ips = Vec::new();
    let mut ifaddrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` allocates a linked list of interface addresses freed by `freeifaddrs`.
    if unsafe { libc::getifaddrs(&mut ifaddrs) } != 0 {
        return ips;
    }
    let mut cur = ifaddrs;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node from `getifaddrs`.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: `ifa_addr` points to a valid `sockaddr`.
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if family == libc::AF_INET {
                // SAFETY: `sa_family == AF_INET` guarantees `sockaddr_in` layout.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                ips.push(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    sin.sin_addr.s_addr,
                ))));
            } else if family == libc::AF_INET6 {
                // SAFETY: `sa_family == AF_INET6` guarantees `sockaddr_in6` layout.
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                ips.push(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)));
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `ifaddrs` was allocated by `getifaddrs`.
    unsafe { libc::freeifaddrs(ifaddrs) };
    ips
}

#[cfg(not(target_os = "linux"))]
fn local_interface_ips() -> Vec<IpAddr> {
    Vec::new()
}

#[derive(Default)]
struct Capture {
    bytes: Vec<u8>,
    cursor: usize,
    records: usize,
}

struct Record {
    typ: u8,
    payload: Range<usize>,
    total: usize,
}

impl Capture {
    async fn fill_to<S: AsyncRead + Unpin>(
        &mut self,
        stream: &mut S,
        end: usize,
    ) -> io::Result<()> {
        if end > MAX_CAPTURE {
            return Err(invalid());
        }
        while self.bytes.len() < end {
            let mut buffer = [0; READ_CHUNK];
            let remaining = MAX_CAPTURE - self.bytes.len();
            let n = stream
                .read(&mut buffer[..remaining.min(READ_CHUNK)])
                .await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "REALITY 目标模板截断",
                ));
            }
            // 必须在下一 await 前保存，不能先 read_exact 到局部 Vec 再追加。
            self.bytes.extend_from_slice(&buffer[..n]);
        }
        Ok(())
    }

    fn header(&self, start: usize) -> io::Result<(u8, usize)> {
        let header = self
            .bytes
            .get(start..start.checked_add(5).ok_or_else(invalid)?)
            .ok_or_else(invalid)?;
        if header[1..3] != [3, 3] {
            return Err(invalid());
        }
        let n = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let end = start
            .checked_add(5)
            .and_then(|v| v.checked_add(n))
            .ok_or_else(invalid)?;
        if n > MAX_PAYLOAD || end > MAX_CAPTURE {
            return Err(invalid());
        }
        Ok((header[0], end))
    }

    async fn record<S: AsyncRead + Unpin>(&mut self, stream: &mut S) -> io::Result<Record> {
        if self.records >= MAX_RECORDS {
            return Err(invalid());
        }
        let start = self.cursor;
        self.fill_to(stream, start.checked_add(5).ok_or_else(invalid)?)
            .await?;
        let (typ, end) = self.header(start)?;
        self.fill_to(stream, end).await?;
        self.cursor = end;
        self.records += 1;
        Ok(Record {
            typ,
            payload: start + 5..end,
            total: end - start,
        })
    }

    /// 只查看本次必需读取顺带取得的字节，不 read/peek/等待可选 record。
    /// 所有尾部仍保留给 fallback；局部 TLS 不会收到目标的 opaque 密文。
    fn optional_slot(&self) -> io::Result<Option<usize>> {
        let mut start = self.cursor;
        let mut records = self.records;
        let mut slot = None;
        while self.bytes.len() - start >= 5 {
            if records >= MAX_RECORDS {
                return Err(invalid());
            }
            let (typ, end) = self.header(start)?;
            records += 1;
            if end > self.bytes.len() {
                break;
            }
            if start == self.cursor && typ == 23 {
                slot = Some(end - start);
            }
            start = end;
        }
        if start < self.bytes.len() && records >= MAX_RECORDS {
            return Err(invalid());
        }
        Ok(slot)
    }
}

async fn collect_template<S: AsyncRead + Unpin>(
    stream: &mut S,
    capture: &mut Capture,
) -> io::Result<(Vec<u8>, RecordPlan)> {
    let mut raw_sh = Vec::new();
    let mut sh_records = 0;
    let sh_total = loop {
        let record = capture.record(stream).await?;
        if record.typ != 22
            || raw_sh
                .len()
                .checked_add(record.payload.len())
                .is_none_or(|n| n > MAX_SERVER_HELLO)
        {
            return Err(invalid());
        }
        raw_sh.extend_from_slice(&capture.bytes[record.payload]);
        sh_records += 1;
        if raw_sh.len() < 4 {
            continue;
        }
        if raw_sh[0] != 2 {
            return Err(invalid());
        }
        let n = ((usize::from(raw_sh[1]) << 16)
            | (usize::from(raw_sh[2]) << 8)
            | usize::from(raw_sh[3]))
        .checked_add(4)
        .ok_or_else(invalid)?;
        if n > MAX_SERVER_HELLO || raw_sh.len() > n {
            return Err(invalid());
        }
        if raw_sh.len() == n {
            // 可以收齐跨 record SH，当前本地输出计划不能表达它；保留原文回落。
            if sh_records != 1 {
                return Err(invalid());
            }
            break record.total;
        }
    };
    let next = capture.record(stream).await?;
    let (ccs_total, first) = if next.typ == 20 {
        if capture.bytes[next.payload] != [1] {
            return Err(invalid());
        }
        (next.total, capture.record(stream).await?)
    } else {
        (0, next)
    };
    if first.typ != 23 {
        return Err(invalid());
    }
    let mut encrypted = vec![first.total];
    if first.total <= 512 {
        for _ in 0..3 {
            let record = capture.record(stream).await?;
            if record.typ != 23 {
                return Err(invalid());
            }
            encrypted.push(record.total);
        }
    }
    let optional = capture.optional_slot()?;
    // 进一步应用 TLS1.3 可发送长度（比通用预读18432更严格）及七槽/flight上限。
    let plan = RecordPlan::new(sh_total, ccs_total, encrypted, optional).map_err(|_| invalid())?;
    Ok((raw_sh, plan))
}

async fn write_progress<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut bytes: &[u8],
    progress: &watch::Sender<Instant>,
) -> io::Result<()> {
    while !bytes.is_empty() {
        let n = writer.write(bytes).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "REALITY 回落写入无进展",
            ));
        }
        bytes = &bytes[n..];
        progress.send_replace(Instant::now());
    }
    Ok(())
}

async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
    initial: &[u8],
    progress: &watch::Sender<Instant>,
) -> io::Result<()> {
    write_progress(&mut writer, initial, progress).await?;
    let mut buffer = [0; COPY_BUFFER];
    loop {
        let n = reader.read(&mut buffer).await?;
        if n == 0 {
            writer.shutdown().await?;
            return Ok(());
        }
        progress.send_replace(Instant::now());
        write_progress(&mut writer, &buffer[..n], progress).await?;
    }
}

#[cfg(test)]
#[path = "target_tests.rs"]
mod tests;
