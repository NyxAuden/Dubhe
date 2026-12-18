//! 双向流中继、Linux kTLS/TCP `splice(2)` 分流与无系统调用空闲看门狗。

use super::*;

pub async fn relay<S, T>(client: S, target: T, stats: Arc<Stats>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (uplink, downlink) = relay_blocks();
    relay_sized(client, target, stats, uplink, downlink).await
}

/// 历史 8 KiB 基准（与 Tokio 的 `DEFAULT_BUF_SIZE` 一致）。
///
/// # 与上游实现的对照（2026-11，均为源码核实）
///
/// - **Xray v26.10.31**：分配单位 8 KiB，但同一 reader 可一次读 1–8 块
///   （最多 64 KiB），POSIX 上走 `readv`。
/// - **Nowhere v3.3.0**：每方向固定 32 KiB，方向开始租一块、循环复用。
/// - **sing-box v1.14.4**：普通构建从 32 KiB 起；单方向累计 512,000 B 后
///   升到 65,535 B。
///
/// dubhe 的 8 KiB 是四者中唯一「没有批量读、也没有增长」的组合，这是四流
/// 吞吐低于上游的结构性原因。
///
/// # 已实测的取舍（同机回环、VLESS、四流、同轮配对）
///
/// | 上行/下行 | 下载 | 上传 | 每连接增量 |
/// |---|---:|---:|---:|
/// | 8/8 KiB（当前默认） | 18.2–18.5 | 22.3–22.5 | 47.8–48.9 KiB |
/// | 1/12 KiB | 23.9–24.1 | **4.7–4.85** | 46.0–46.5 KiB |
/// | 16/32 KiB | 28.0–28.5 | 24.0 | 81.5–81.9 KiB |
///
/// 上传对**上行**块大小极敏感：1 KiB 时每 GiB 的成功写次数翻 8 倍，实测
/// CPU/GiB 从 0.63 s 升到 2.43 s。只放大下行（当前默认）是安全的；放大上行
/// 必须同时验证上传。
///
/// 尝试过的自适应实现两次都失败（半关闭、buffered writer 的 flush 时机），
/// 已回退。要重做时**不要重写复制语义**：沿用 Tokio 的
/// `copy_bidirectional_with_sizes`，只在段与段之间换块；上游也都是这么做的。
///
/// # 已核实的上限（不要重复调查）
///
/// - **TLS 读方向不是 16 KiB 天花板。** rustls 的
///   `DEFAULT_RECEIVED_PLAINTEXT_LIMIT = 16 KiB` 是接收明文队列的背压阈值；
///   `tokio_rustls::server::TlsStream::poll_read` 本身**会跨记录循环**，只要
///   调用方 ReadBuf 还有空间，就能在一次 poll 内填满更大的缓冲。因此把目标
///   方向调大是**真正生效**的，不存在「收益只有一半」。
/// - **裸 TCP 有向量读可用**：`TcpStream::try_read_vectored` 已存在，不必
///   自己注册 `AsyncFd`。但 `Upstream` 是 `Box<dyn AsyncStream>`，取不回具体
///   类型；要按 fd 批量读必须先把具体类型保留到装箱之前。
/// - **不要重写双向复制状态机。** 三次失败的教训：`read_done` 的判据是
///   「本次读到的 filled == 读之前的 cap」，不是「== buf.len()」；
///   短写后必须继续循环（`Ready(Ok(n))` 不登记唤醒）；读阻塞且
///   `pos == cap` 时必须先 flush；EOF 后要先 flush 再**持久化**进入
///   shutdown 阶段（重复从 flush 开始会卡住 H3 这类「flush 和 FIN 是两条
///   命令」的传输）。
///
/// 上行（client→target）中继块大小。
///
/// Linux ARM64 原生回环、VLESS+TLS、客户端固定 sing-box 1.11.15、交替 A/B、
/// 各 4 轮、4 秒窗口（Gbit/s）。**方向列按 `copy_bidirectional_with_sizes`
/// 的语义标注**：`iperf3` 不带 `-R` 是客户端发送，即上表「上行」列承载流量。
///
/// | 上行/下行 | 客户端发（uplink） | 客户端收（downlink） | 进程匿名内存增量 |
/// |---|---:|---:|---:|
/// | 8/8 KiB | 13.2 | 12.9 | 412 KB |
/// | 16/32 KiB | 15.5 | 17.6 | 470 KB |
/// | **32/64 KiB** | **18.9** | **18.2** | **516 KB** |
/// | 48/96 KiB | 20.4 | 17.3 | — |
/// | 64/128 KiB | 19.8 | 17.9 | — |
///
/// 32/64 已追平 sing-box（18.3/17.9），再放大只有一端略涨、另一端下降，却要
/// 双倍缓冲。
///
/// **内存列是「单次 iperf3 测试时服务端相对冷空载的 `Anonymous` 增量」，
/// 不是单条 relay 的成本。** iperf3 默认会建立控制连接与数据连接两条 TCP，
/// 而 relay 缓冲 8/8 只占 16 KiB、32/64 占 96 KiB——412 KB 里绝大部分是
/// 首次业务触碰的 worker 栈页、堆 arena 和握手期已释放但仍驻留的页，不能
/// 归给 relay。相邻两档的差（约 104 KiB）接近两条 relay 的名义容量差
/// （160 KiB），但不是等值关系，不要当预算用。
///
/// **此吞吐结论与更早的 macOS 数据相反**（那里 16/32 只到 28 Gbit/s）。
/// macOS 是 kqueue 单核回环，块大小收益被别的瓶颈吃掉；不要用 macOS 数字
/// 否决这项改动。目标平台是 Linux。
pub(crate) const RELAY_UPLINK: usize = 32 * 1024;

/// 下行（target→client）中继块大小；理由见 [`RELAY_UPLINK`]。
pub(crate) const RELAY_DOWNLINK: usize = 64 * 1024;

/// 实验用块大小覆盖：`DUBHE_RELAY_UP_KIB` / `DUBHE_RELAY_DOWN_KIB`。
///
/// 只为基准测试存在，**不是**配置项：生产部署不应依赖它。读完一次后缓存，
/// 热路径上只是一次原子读。
///
/// 已测结论（同机回环、VLESS、四流、同轮配对）：
///
/// | 上行/下行 | 下载 | 上传 | 每连接增量 |
/// |---|---:|---:|---:|
/// | 8/8 KiB（默认） | 18.2–18.5 | 22.3–22.5 | 47.8–48.9 KiB |
/// | 1/12 KiB | 23.9–24.1 | **4.7–4.85** | 46.0–46.5 KiB |
/// | 16/32 KiB | 28.0–28.5 | 24.0 | **81.5–81.9 KiB** |
///
/// 也就是说：`1/12` 用**上传掉 79%** 换来下载 +32%，绝不能当默认值；
/// `16/32` 能到 28 Gbit/s，但每连接多占约 33 KiB，会输掉内存优势。
/// 默认保持 8/8，除非将来能证明业务是纯下行。
fn relay_block_override(side: RelaySide) -> usize {
    use std::sync::OnceLock;
    static UP: OnceLock<usize> = OnceLock::new();
    static DOWN: OnceLock<usize> = OnceLock::new();
    let cell = match side {
        RelaySide::Uplink => &UP,
        RelaySide::Downlink => &DOWN,
    };
    *cell.get_or_init(|| {
        let name = match side {
            RelaySide::Uplink => "DUBHE_RELAY_UP_KIB",
            RelaySide::Downlink => "DUBHE_RELAY_DOWN_KIB",
        };
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|kib| (1..=1024).contains(kib))
            .map_or_else(
                || match side {
                    RelaySide::Uplink => RELAY_UPLINK,
                    RelaySide::Downlink => RELAY_DOWNLINK,
                },
                |kib| kib * 1024,
            )
    })
}

enum RelaySide {
    Uplink,
    Downlink,
}

/// 当前生效的（上行, 下行）中继块大小。
fn relay_blocks() -> (usize, usize) {
    (
        relay_block_override(RelaySide::Uplink),
        relay_block_override(RelaySide::Downlink),
    )
}

/// 服务端原始 TLS 流与出站的中继入口：
///
struct DirectUserCounted<S> {
    inner: S,
    counters: Arc<crate::telemetry::UserCounters>,
}

impl<S: AsyncRead + Unpin> AsyncRead for DirectUserCounted<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &res {
            self.counters.add(true, buf.filled().len() - before);
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DirectUserCounted<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &res {
            self.counters.add(false, *n);
        }
        res
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        let res = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = &res {
            self.counters.add(false, *n);
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// 在 Linux 上若入站为 kTLS 且出站为直连 TCP，自动走内核 `splice(2)` 零拷贝转发；
/// 其余场景透明回落至标准用户态 [`relay`]。
#[cfg_attr(not(any(feature = "trojan", feature = "vless")), allow(dead_code))]
pub(crate) async fn relay_server_tls(
    stream: crate::tls::ServerTlsStream,
    prefix: Vec<u8>,
    target: Upstream,
    stats: Arc<Stats>,
    user: Option<Arc<crate::telemetry::UserCounters>>,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let (stream, target) = match stream {
        crate::tls::ServerTlsStream::Ktls(ktls) => match target.try_into_direct_tcp() {
            Ok((tcp, session)) => {
                return splice::relay_ktls_tcp(ktls, prefix, tcp, session, stats, user).await;
            }
            Err(target) => (crate::tls::ServerTlsStream::Ktls(ktls), target),
        },
        userspace => (userspace, target),
    };

    match user {
        Some(counters) => {
            // `prefix` 在嗅探后已归入用户上行计数，因此 `Prefixed` 包裹在 `DirectUserCounted` 外层避免重复计数。
            let counted = DirectUserCounted {
                inner: stream,
                counters,
            };
            relay(crate::sniff::Prefixed::new(prefix, counted), target, stats).await
        }
        None => relay(crate::sniff::Prefixed::new(prefix, stream), target, stats).await,
    }
}

/// 在 Linux 上若入站为裸 TCP 且出站为直连 TCP，自动走内核 `splice(2)` 零拷贝转发；
/// 其余平台与代理出站透明回落至标准用户态 [`relay`]。
pub(crate) async fn relay_direct_tcp(
    stream: TcpStream,
    prefix: Vec<u8>,
    target: Upstream,
    stats: Arc<Stats>,
    user: Option<Arc<crate::telemetry::UserCounters>>,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let target = match target.try_into_direct_tcp() {
        Ok((tcp, session)) => {
            return splice::relay_tcp_tcp(stream, prefix, tcp, session, stats, user).await;
        }
        Err(target) => target,
    };

    match user {
        Some(counters) => {
            let counted = DirectUserCounted {
                inner: stream,
                counters,
            };
            relay(crate::sniff::Prefixed::new(prefix, counted), target, stats).await
        }
        None => relay(crate::sniff::Prefixed::new(prefix, stream), target, stats).await,
    }
}

/// 双向块大小不对称的中继：`uplink` 是 client→target，`downlink` 是 target→client。
///
/// 只给确有证据的协议使用。块越大，每条连接多占 `uplink + downlink - 16 KiB`
/// 的常驻缓冲；不要全局放大。
pub(crate) async fn relay_sized<S, T>(
    client: S,
    target: T,
    stats: Arc<Stats>,
    uplink: usize,
    downlink: usize,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let _flow = stats.enter(Gauge::Tcp);
    let idle = stats.idle_timeout();
    let uplink_only = stats.uplink_only_timeout();
    let downlink_only = stats.downlink_only_timeout();
    let client = Counted {
        inner: client,
        stats: stats.clone(),
        uplink: false,
    };
    let target = Counted {
        inner: target,
        stats,
        uplink: true,
    };
    copy_with_timeouts_sizes(
        client,
        target,
        idle,
        uplink_only,
        downlink_only,
        uplink,
        downlink,
    )
    .await
}

/// 带空闲超时的双向复制；供不经 `relay` 的中继路径复用同一语义。
pub async fn copy_with_idle<S, T>(client: S, target: T, idle: Option<Duration>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (uplink, downlink) = relay_blocks();
    copy_with_timeouts_sizes(client, target, idle, None, None, uplink, downlink).await
}

/// 支持双向空闲超时与单向半关闭收紧（`uplink_only` / `downlink_only`）的无系统调用看门狗。
///
/// 每次读写成功只置位原子活跃标志（已在位时仅做 Relaxed 读，零时钟系统调用）；
/// 一旦某个方向完成写端关闭（半关闭），看门狗立即切换至对应的更短空闲上限并重新起算窗口，
/// 只要剩余方向仍有字节持续流动就不会中断，彻底避免半关闭僵尸连接长占槽位。
pub(super) struct RelayWatchdog {
    active: std::sync::atomic::AtomicBool,
    limit_ms: std::sync::atomic::AtomicU64,
    notify: tokio::sync::Notify,
}

impl RelayWatchdog {
    pub(super) fn new(idle: Option<Duration>) -> Arc<Self> {
        let initial_ms = idle.map_or(0, duration_to_nonzero_ms);
        Arc::new(Self {
            active: std::sync::atomic::AtomicBool::new(false),
            limit_ms: std::sync::atomic::AtomicU64::new(initial_ms),
            notify: tokio::sync::Notify::new(),
        })
    }

    #[inline]
    pub(super) fn mark_active(&self) {
        if !self.active.load(std::sync::atomic::Ordering::Relaxed) {
            self.active
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// 某个方向已完成写端关闭（半关闭），将空闲上限收紧为 `half_close`（不放宽更严的既有上限）。
    pub(super) fn tighten(&self, half_close: Option<Duration>) {
        let Some(duration) = half_close else {
            return;
        };
        let next_ms = duration_to_nonzero_ms(duration);
        let mut current = self.limit_ms.load(std::sync::atomic::Ordering::Acquire);
        loop {
            if current != 0 && current <= next_ms {
                return;
            }
            match self.limit_ms.compare_exchange_weak(
                current,
                next_ms,
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.notify.notify_one();
                    return;
                }
                Err(actual) => current = actual,
            }
        }
    }

    pub(super) async fn wait(&self) {
        let mut last_active = Instant::now();
        loop {
            let limit_ms = self.limit_ms.load(std::sync::atomic::Ordering::Acquire);
            if limit_ms == 0 {
                self.notify.notified().await;
                self.active
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                last_active = Instant::now();
                continue;
            }
            let limit = Duration::from_millis(limit_ms);
            // 检查间隔取空闲上限的四分之一，兼顾及时性与定时器开销。
            let tick = (limit / 4).max(Duration::from_millis(1));
            tokio::select! {
                () = tokio::time::sleep(tick) => {
                    if self.active.swap(false, std::sync::atomic::Ordering::Relaxed) {
                        last_active = Instant::now();
                    } else if last_active.elapsed() >= limit {
                        return;
                    }
                }
                () = self.notify.notified() => {
                    self.active
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                    last_active = Instant::now();
                }
            }
        }
    }
}

fn duration_to_nonzero_ms(duration: Duration) -> u64 {
    let millis = duration.as_millis().min(u128::from(u64::MAX)) as u64;
    millis.max(1)
}

/// 同 [`copy_with_idle`]，支持不对称块大小以及单向半关闭空闲收紧。
async fn copy_with_timeouts_sizes<S, T>(
    client: S,
    target: T,
    idle: Option<Duration>,
    uplink_only: Option<Duration>,
    downlink_only: Option<Duration>,
    uplink: usize,
    downlink: usize,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    if idle.is_none() && uplink_only.is_none() && downlink_only.is_none() {
        let mut client = client;
        let mut target = target;
        tokio::io::copy_bidirectional_with_sizes(&mut client, &mut target, uplink, downlink)
            .await?;
        return Ok(());
    }
    let watchdog = RelayWatchdog::new(idle);
    let mut client = Activity {
        inner: client,
        watchdog: watchdog.clone(),
        // `client.poll_shutdown` 表示 target→client（下行）已结束，仅剩上行开放 → 收紧为 `uplink_only`。
        on_shutdown_timeout: uplink_only,
        shutdown_fired: false,
    };
    let mut target = Activity {
        inner: target,
        watchdog: watchdog.clone(),
        // `target.poll_shutdown` 表示 client→target（上行）已结束，仅剩下行开放 → 收紧为 `downlink_only`。
        on_shutdown_timeout: downlink_only,
        shutdown_fired: false,
    };
    tokio::select! {
        result = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut target, uplink, downlink) => {
            result?;
        }
        () = watchdog.wait() => {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "中继空闲超时"));
        }
    }
    Ok(())
}

/// 每次读写成功只置位原子活跃标志（零系统调用）；本侧写端完成关闭后通知看门狗收紧半关闭上限。
struct Activity<T> {
    inner: T,
    watchdog: Arc<RelayWatchdog>,
    on_shutdown_timeout: Option<Duration>,
    shutdown_fired: bool,
}

impl<T: AsyncRead + Unpin> AsyncRead for Activity<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &result
            && buf.filled().len() > before
        {
            self.watchdog.mark_active();
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Activity<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &result
            && *n > 0
        {
            self.watchdog.mark_active();
        }
        result
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_shutdown(cx);
        if let std::task::Poll::Ready(Ok(())) = &result
            && !self.shutdown_fired
        {
            self.shutdown_fired = true;
            self.watchdog.tighten(self.on_shutdown_timeout);
        }
        result
    }

    // 必须转发：默认实现会退化为非 vectored 写入，改变底层分块与时序，
    // 在 H2 流控窗口边界上会放大竞态。
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        let result = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(written)) = &result
            && *written > 0
        {
            self.watchdog.mark_active();
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
