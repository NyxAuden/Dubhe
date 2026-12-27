//! 出站 TCP Happy Eyeballs 拨号、TCP Keepalive 与 SOCKS5 UDP 中继建连。

use super::*;

pub async fn dial_addresses(
    addresses: &[std::net::SocketAddr],
    attempt: Duration,
) -> io::Result<TcpStream> {
    dial_addresses_with_bind(addresses, attempt, None).await
}

const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const HAPPY_EYEBALLS_MAX_IN_FLIGHT: usize = 4;
const OUTBOUND_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const OUTBOUND_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

fn configure_outbound_tcp(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(OUTBOUND_KEEPALIVE_TIME)
        .with_interval(OUTBOUND_KEEPALIVE_INTERVAL);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
    Ok(())
}

/// 按 RFC 8305 交错双栈候选地址，保留首个地址所在地址族的优先权。
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn interleave_address_families(
    addresses: &[std::net::SocketAddr],
) -> Vec<std::net::SocketAddr> {
    let Some(first) = addresses.first() else {
        return Vec::new();
    };
    let primary_is_v4 = first.is_ipv4();
    let mut primary = addresses
        .iter()
        .copied()
        .filter(|addr| addr.is_ipv4() == primary_is_v4);
    let mut secondary = addresses
        .iter()
        .copied()
        .filter(|addr| addr.is_ipv4() != primary_is_v4);
    let mut ordered = Vec::with_capacity(addresses.len());
    loop {
        let p = primary.next();
        let s = secondary.next();
        if let Some(addr) = p {
            ordered.push(addr);
        }
        if let Some(addr) = s {
            ordered.push(addr);
        }
        if p.is_none() && s.is_none() {
            break;
        }
    }
    ordered
}

async fn dial_single_address(
    address: std::net::SocketAddr,
    attempt: Duration,
    bind: Option<crate::route::DirectBind>,
) -> io::Result<TcpStream> {
    let stream = if let Some(direct_bind) = bind
        && address.is_ipv4() == direct_bind.address.is_ipv4()
    {
        connect_bound(address, attempt, direct_bind).await?
    } else {
        match timeout(attempt, TcpStream::connect(address)).await {
            Ok(result) => result?,
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "地址拨号超时")),
        }
    };
    configure_outbound_tcp(&stream)?;
    Ok(stream)
}

/// RFC 8305 Happy Eyeballs 错峰竞速拨号核心：
/// 单地址零额外开销直连；多地址按 `stagger` 错峰发起并发连接，
/// 任意尝试快速失败时立即补位，首个成功即中止其余在途尝试。
pub(super) async fn race_dial_with<T, F, Fut>(
    candidates: &[std::net::SocketAddr],
    stagger: Duration,
    max_in_flight: usize,
    dial: F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: Fn(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>> + Send + 'static,
{
    if candidates.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "无可用地址"));
    }
    if candidates.len() == 1 {
        return dial(candidates[0]).await;
    }

    let max_in_flight = max_in_flight.max(1);
    let mut tasks = tokio::task::JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err: Option<io::Error> = None;

    tasks.spawn(dial(candidates[next_idx]));
    next_idx += 1;

    let delay = tokio::time::sleep(stagger);
    tokio::pin!(delay);

    while !tasks.is_empty() || next_idx < candidates.len() {
        if tasks.is_empty() {
            tasks.spawn(dial(candidates[next_idx]));
            next_idx += 1;
            delay.as_mut().reset(tokio::time::Instant::now() + stagger);
        }

        let can_stagger = next_idx < candidates.len() && tasks.len() < max_in_flight;
        tokio::select! {
            biased;
            result = tasks.join_next() => {
                match result {
                    Some(Ok(Ok(stream))) => {
                        tasks.abort_all();
                        return Ok(stream);
                    }
                    Some(Ok(Err(err))) => {
                        last_err = Some(err);
                        if next_idx < candidates.len() && tasks.len() < max_in_flight {
                            tasks.spawn(dial(candidates[next_idx]));
                            next_idx += 1;
                            delay.as_mut().reset(tokio::time::Instant::now() + stagger);
                        }
                    }
                    Some(Err(join_err)) => {
                        last_err = Some(io::Error::other(format!("拨号任务异常结束: {join_err}")));
                    }
                    None => break,
                }
            }
            _ = &mut delay, if can_stagger => {
                tasks.spawn(dial(candidates[next_idx]));
                next_idx += 1;
                delay.as_mut().reset(tokio::time::Instant::now() + stagger);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "无可用地址")))
}

/// 按 RFC 8305 Happy Eyeballs 错峰竞速拨号 TCP，并在配置了 `DirectBind`
/// 且地址族匹配时绑定出口源 IP；建立连接后统一启用 `TCP_NODELAY` 与 TCP Keepalive。
///
/// 在 Linux 上若同时启用 `no_port`，会在 `bind(ip:0)` 之前设置 `IP_BIND_ADDRESS_NO_PORT`，
/// 由内核在 `connect()` 阶段按四元组分配临时端口，避免多出口/高并发场景端口枯竭。
pub async fn dial_addresses_with_bind(
    addresses: &[std::net::SocketAddr],
    attempt: Duration,
    bind: Option<crate::route::DirectBind>,
) -> io::Result<TcpStream> {
    if addresses.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "无可用地址"));
    }
    if addresses.len() == 1 {
        return dial_single_address(addresses[0], attempt, bind).await;
    }

    // 当配置了指定地址族的源 IP 时，先在同地址族内竞速拨号，全部失败后再回退其余地址族，
    // 避免慢响应的绑定出口被非绑定地址族提前抢占。
    if let Some(direct_bind) = bind {
        let mut same_family = Vec::new();
        let mut other_family = Vec::new();
        for &address in addresses {
            if address.is_ipv4() == direct_bind.address.is_ipv4() {
                same_family.push(address);
            } else {
                other_family.push(address);
            }
        }
        if !same_family.is_empty() {
            let err = match race_dial_with(
                &same_family,
                HAPPY_EYEBALLS_DELAY,
                HAPPY_EYEBALLS_MAX_IN_FLIGHT,
                move |addr| dial_single_address(addr, attempt, Some(direct_bind)),
            )
            .await
            {
                Ok(stream) => return Ok(stream),
                Err(err) => err,
            };
            if other_family.is_empty() {
                return Err(err);
            }
            return race_dial_with(
                &other_family,
                HAPPY_EYEBALLS_DELAY,
                HAPPY_EYEBALLS_MAX_IN_FLIGHT,
                move |addr| dial_single_address(addr, attempt, None),
            )
            .await;
        }
    }

    let ordered = interleave_address_families(addresses);
    race_dial_with(
        &ordered,
        HAPPY_EYEBALLS_DELAY,
        HAPPY_EYEBALLS_MAX_IN_FLIGHT,
        move |addr| dial_single_address(addr, attempt, bind),
    )
    .await
}

async fn connect_bound(
    address: std::net::SocketAddr,
    attempt: Duration,
    bind: crate::route::DirectBind,
) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    #[cfg(target_os = "linux")]
    if bind.no_port {
        use std::os::fd::AsRawFd;
        let enable: libc::c_int = 1;
        // Linux 4.2+ 支持在 SOL_IP 上设置 IP_BIND_ADDRESS_NO_PORT（适用于 IPv4/IPv6）
        // SAFETY: `socket` 为已创建且有效的 TCP 套接字；`enable` 在本次调用期间有效且按
        // `libc::c_int` 对齐，传入的指针长度与之严格匹配。
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_BIND_ADDRESS_NO_PORT,
                (&enable as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOPROTOOPT)
                && err.raw_os_error() != Some(libc::EINVAL)
            {
                return Err(err);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = bind.no_port;
    socket.bind(std::net::SocketAddr::new(bind.address, 0))?;
    match timeout(attempt, socket.connect(address)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "地址拨号超时")),
    }
}

/// 已建立的 SOCKS5 UDP 中继。
///
/// `control` 只是保活句柄：丢弃它即通知上游释放关联，因此必须与 `socket`
/// 一同存活。
pub struct UdpRelay {
    pub socket: Arc<tokio::net::UdpSocket>,
    /// 只用于保活；可能是明文 TCP，也可能是到上游的 TLS 流。
    #[allow(dead_code)]
    pub control: RelayControl,
}

#[doc(hidden)]
pub type RelayControl = Box<dyn AsyncStream>;

/// 连接上游并建立 UDP ASSOCIATE，返回已连接到中继地址的 UDP 套接字。
pub async fn dial_udp_relay(ctx: &Context, proxy: &ProxyOutbound) -> io::Result<UdpRelay> {
    let attempt = Duration::from_millis(ctx.limits.dial_attempt_timeout_ms);
    let addresses = ctx.dns.resolve(&proxy.endpoint).await?;
    let control = dial_addresses(&addresses, attempt).await?;
    let peer_ip = control.peer_addr()?.ip();
    let mut control: RelayControl = Box::new(control);
    if let Some(tls) = &proxy.tls {
        let connector = tokio_rustls::TlsConnector::from(tls.config.clone());
        control = Box::new(connector.connect(tls.server_name.clone(), control).await?);
    }
    let relay = crate::outbound::socks5_udp_associate(&mut control, proxy, peer_ip).await?;
    let socket = tokio::net::UdpSocket::bind(crate::udp::wildcard(relay.ip())).await?;
    crate::util::prepare_udp_buffers(&socket)?;
    socket.connect(relay).await?;
    Ok(UdpRelay {
        socket: Arc::new(socket),
        control,
    })
}
