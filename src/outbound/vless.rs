use super::*;

/// VLESS Vision 的 addons：字段 1、长度 16、`xtls-rprx-vision`。
#[cfg(feature = "vless")]
const VLESS_ADDONS_VISION: &[u8] = b"\x0a\x10xtls-rprx-vision";

/// VLESS v0 无 flow 的 TCP 请求头；所有流式承载都惰性消费应答头。
///
/// mKCP 也是流式承载：官方 Xray 服务端可能等目标产生首包时才写出 VLESS
/// 应答头，若客户端在返回 SOCKS 成功前同步读取，会与目标等待形成死锁。
/// 因此 mKCP 与 TCP/WS 等一样，把应答头的校验推迟到首次业务读取。
#[cfg(feature = "vless")]
pub(super) async fn vless_connect(
    stream: Upstream,
    proxy: &ProxyOutbound,
    target: &Target,
) -> io::Result<Upstream> {
    let uuid = proxy
        .driver::<drivers::VlessDriver>()
        .and_then(|d| d.uuid)
        .ok_or_else(|| protocol_error("VLESS 出站缺少 uuid"))?;
    let (mut inner, local_addr, session) = stream.into_parts();
    write_vless_request(&mut inner, uuid, 1, &[], target).await?;
    inner.flush().await?;
    Ok(Upstream::from_parts(
        Box::new(VlessResponse::new(inner)),
        local_addr,
        session,
    ))
}

/// 延迟消费 VLESS 应答头。
///
/// 官方 Xray 可能把应答头与首个目标数据合并，或等到有数据时才 flush；
/// 客户端若在返回前阻塞读取应答，会和服务端互相等待。此包装允许请求头
/// 发送后立即写业务数据，在首次读取时再跳过版本/addons。
#[cfg(feature = "vless")]
pub(super) struct VlessResponse<S> {
    inner: S,
    header_done: bool,
    pending: Vec<u8>,
    pending_offset: usize,
}

#[cfg(feature = "vless")]
impl<S> VlessResponse<S> {
    pub(super) fn new(inner: S) -> Self {
        Self {
            inner,
            header_done: false,
            pending: Vec::new(),
            pending_offset: 0,
        }
    }
}

#[cfg(feature = "vless")]
impl<S: AsyncRead + Unpin> AsyncRead for VlessResponse<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.pending_offset < this.pending.len() {
            let count = buf
                .remaining()
                .min(this.pending.len() - this.pending_offset);
            buf.put_slice(&this.pending[this.pending_offset..this.pending_offset + count]);
            this.pending_offset += count;
            if this.pending_offset == this.pending.len() {
                this.pending.clear();
                this.pending_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if !this.header_done {
            loop {
                let mut scratch = [0u8; 257];
                let mut read = ReadBuf::new(&mut scratch);
                std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
                let count = read.filled().len();
                if count == 0 {
                    return Poll::Ready(if this.pending.len() < 2 {
                        Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VLESS 出站应答头截断",
                        ))
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VLESS 出站应答 addons 截断",
                        ))
                    });
                }
                this.pending.extend_from_slice(&scratch[..count]);
                if this.pending.len() >= 2 {
                    if this.pending[0] != 0 {
                        return Poll::Ready(Err(protocol_error("VLESS 出站应答版本不匹配")));
                    }
                    let addons = usize::from(this.pending[1]);
                    let header_len = 2 + addons;
                    if this.pending.len() >= header_len {
                        this.pending.drain(..header_len);
                        this.header_done = true;
                        break;
                    }
                }
            }
            if this.pending.is_empty() {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            let count = buf.remaining().min(this.pending.len());
            buf.put_slice(&this.pending[..count]);
            this.pending_offset = count;
            if this.pending_offset == this.pending.len() {
                this.pending.clear();
                this.pending_offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

#[cfg(feature = "vless")]
impl<S: AsyncWrite + Unpin> AsyncWrite for VlessResponse<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

/// Vision 出站：受控 TLS 1.3、带 addons 的 VLESS 请求、原始应答，
/// 之后由 Vision 记录层接管业务字节。VLESS Encryption 位于 TLS 与 Vision 之间；
/// 此时 Vision 只帧化业务，不再切换 TLS 原始记录层。
#[cfg(feature = "vless")]
async fn vision_from_controlled<S>(
    mut controlled: crate::tls::controlled::Controlled<S>,
    proxy: &ProxyOutbound,
    uuid: [u8; 16],
    target: Option<&Target>,
    local_addr: Option<std::net::SocketAddr>,
    session: Option<Arc<crate::connections::Connection>>,
) -> io::Result<Upstream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static,
{
    if let Some(encryption) = proxy
        .driver::<drivers::VlessDriver>()
        .and_then(|d| d.encryption.as_ref())
    {
        let mut encrypted = encryption.connect(controlled).await.map_err(|error| {
            protocol_error(format!("Vision VLESS Encryption 握手失败: {error}"))
        })?;
        match target {
            Some(target) => {
                write_vless_request(&mut encrypted, uuid, 1, VLESS_ADDONS_VISION, target).await?
            }
            None => write_vless_reverse_request(&mut encrypted, uuid, VLESS_ADDONS_VISION).await?,
        }
        encrypted.flush().await?;
        let vision = crate::tls::vision::Vision::client_plain(VlessResponse::new(encrypted), uuid);
        return Ok(Upstream::from_parts(Box::new(vision), local_addr, session));
    }
    match target {
        Some(target) => {
            write_vless_request(&mut controlled, uuid, 1, VLESS_ADDONS_VISION, target).await?
        }
        None => write_vless_reverse_request(&mut controlled, uuid, VLESS_ADDONS_VISION).await?,
    }
    controlled.flush().await?;
    let vision = crate::tls::vision::Vision::client_lazy(controlled, uuid);
    Ok(Upstream::from_parts(Box::new(vision), local_addr, session))
}

#[cfg(feature = "vless")]
pub(super) async fn vless_vision_connect(
    stream: Upstream,
    proxy: &ProxyOutbound,
    target: &Target,
) -> io::Result<Upstream> {
    let uuid = proxy
        .driver::<drivers::VlessDriver>()
        .and_then(|d| d.uuid)
        .ok_or_else(|| protocol_error("VLESS 出站缺少 uuid"))?;
    let (inner, local_addr, session) = stream.into_parts();
    if let Some(reality) = &proxy.reality {
        let controlled = reality
            .connect_controlled(inner, None)
            .await
            .map_err(|error| protocol_error(format!("Vision REALITY 握手失败: {error}")))?;
        return vision_from_controlled(controlled, proxy, uuid, Some(target), local_addr, session)
            .await;
    }
    let tls = proxy
        .tls
        .as_deref()
        .ok_or_else(|| protocol_error("Vision 出站缺少 TLS 配置"))?;
    let controlled = crate::tls::controlled::Controlled::connect(
        inner,
        tls.config.clone(),
        tls.server_name.clone(),
    )
    .await
    .map_err(|error| protocol_error(format!("Vision TLS 握手失败: {error}")))?;
    vision_from_controlled(controlled, proxy, uuid, Some(target), local_addr, session).await
}

/// 反向 Mux Bridge：VLESS 命令 4（无目标字段），随后由调用方运行 Mux 服务端。
#[cfg(feature = "vless")]
pub(crate) async fn vless_reverse_connect(
    stream: Upstream,
    proxy: &ProxyOutbound,
) -> io::Result<Upstream> {
    let driver = proxy
        .driver::<drivers::VlessDriver>()
        .ok_or_else(|| protocol_error("VLESS 出站未初始化"))?;
    let uuid = driver
        .uuid
        .ok_or_else(|| protocol_error("VLESS 出站缺少 uuid"))?;
    if driver.flow == crate::config::VlessFlow::Vision {
        let (inner, local_addr, session) = stream.into_parts();
        if let Some(reality) = &proxy.reality {
            let controlled = reality
                .connect_controlled(inner, None)
                .await
                .map_err(|error| protocol_error(format!("Vision REALITY 握手失败: {error}")))?;
            return vision_from_controlled(controlled, proxy, uuid, None, local_addr, session)
                .await;
        }
        let tls = proxy
            .tls
            .as_deref()
            .ok_or_else(|| protocol_error("Vision 出站缺少 TLS 配置"))?;
        let controlled = crate::tls::controlled::Controlled::connect(
            inner,
            tls.config.clone(),
            tls.server_name.clone(),
        )
        .await
        .map_err(|error| protocol_error(format!("Vision TLS 握手失败: {error}")))?;
        return vision_from_controlled(controlled, proxy, uuid, None, local_addr, session).await;
    }
    let mut stream = wrap_vless_encryption(stream, proxy).await?;
    write_vless_reverse_request(&mut stream, uuid, &[]).await?;
    stream.flush().await?;
    read_vless_reply(&mut stream).await?;
    Ok(stream)
}

#[cfg(feature = "vless")]
async fn write_vless_reverse_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    uuid: [u8; 16],
    addons: &[u8],
) -> io::Result<()> {
    if addons.len() > 255 {
        return Err(protocol_error("VLESS 出站 addons 过长"));
    }
    let mut header = Vec::with_capacity(1 + 16 + 1 + addons.len() + 1);
    header.push(0);
    header.extend_from_slice(&uuid);
    header.push(addons.len() as u8);
    header.extend_from_slice(addons);
    header.push(4); // REVERSE
    stream.write_all(&header).await
}

/// 写入 VLESS 请求头；`command` 为 1（TCP）或 2（UDP）。
#[cfg(feature = "vless")]
pub(super) async fn write_vless_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    uuid: [u8; 16],
    command: u8,
    addons: &[u8],
    target: &Target,
) -> io::Result<()> {
    if addons.len() > 255 {
        return Err(protocol_error("VLESS 出站 addons 过长"));
    }
    let mut header = Vec::with_capacity(24 + addons.len() + 1 + 2 + 1 + 255);
    header.push(0);
    header.extend_from_slice(&uuid);
    header.push(addons.len() as u8);
    header.extend_from_slice(addons);
    header.push(command);
    header.extend_from_slice(&target.port.to_be_bytes());
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            header.push(1);
            header.extend_from_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            header.push(3);
            header.extend_from_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            if domain.is_empty()
                || domain.len() > 255
                || !domain.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(protocol_error("VLESS 出站目标域名无效"));
            }
            header.push(2);
            header.push(domain.len() as u8);
            header.extend_from_slice(domain.as_bytes());
        }
    }
    stream.write_all(&header).await
}

/// 读取 VLESS 应答头（版本 0、可选 addons）；业务字节留给调用方。
#[cfg(feature = "vless")]
pub(super) async fn read_vless_reply<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<()> {
    let version = stream.read_u8().await?;
    if version != 0 {
        return Err(protocol_error("VLESS 出站应答版本不匹配"));
    }
    let addons = usize::from(stream.read_u8().await?);
    if addons > 0 {
        let mut skip = vec![0u8; addons];
        stream.read_exact(&mut skip).await?;
    }
    Ok(())
}

/// VLESS UDP（命令 2）：写入目标头并读取服务器应答，随后流中为
/// `u16 长度 + 载荷` 的固定目标数据报。
/// 在 VLESS 协议层之前应用出站 Encryption；未配置时原样返回。
#[cfg(feature = "vless")]
pub(crate) async fn wrap_vless_encryption(
    stream: Upstream,
    proxy: &ProxyOutbound,
) -> io::Result<Upstream> {
    let Some(encryption) = proxy
        .driver::<drivers::VlessDriver>()
        .and_then(|d| d.encryption.as_ref())
    else {
        return Ok(stream);
    };
    let (inner, local_addr, session) = stream.into_parts();
    let encrypted = encryption
        .connect(inner)
        .await
        .map_err(|error| protocol_error(format!("VLESS Encryption 握手失败: {error}")))?;
    Ok(Upstream::from_parts(
        Box::new(encrypted),
        local_addr,
        session,
    ))
}

#[cfg(feature = "vless")]
pub(crate) async fn vless_udp_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proxy: &ProxyOutbound,
    target: &Target,
) -> io::Result<()> {
    let uuid = proxy
        .driver::<drivers::VlessDriver>()
        .and_then(|d| d.uuid)
        .ok_or_else(|| protocol_error("VLESS 出站缺少 uuid"))?;
    write_vless_request(stream, uuid, 2, &[], target).await?;
    stream.flush().await?;
    read_vless_reply(stream).await
}
