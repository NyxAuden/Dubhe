//! Detour `StreamHandler` 实现（取代原 6 路 Detour 枚举）。

use super::*;

#[cfg(feature = "shadowsocks")]
pub(in crate::runtime) struct ShadowsocksStreamHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) prepared: Arc<shadowsocks::Prepared>,
}

#[cfg(feature = "shadowsocks")]
impl StreamHandler for ShadowsocksStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let prepared = ctx
                .auth
                .snapshot()
                .shadowsocks(&self.tag)
                .cloned()
                .unwrap_or_else(|| self.prepared.clone());
            shadowsocks::serve_generic(stream, prepared, ctx, &self.tag, handshake).await
        })
    }
}

#[cfg(feature = "snell")]
#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(in crate::runtime) struct SnellStreamHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) prepared: Arc<snell::Prepared>,
}

#[cfg(feature = "snell")]
impl StreamHandler for SnellStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            snell::serve_stream(stream, self.prepared.clone(), ctx, &self.tag, handshake).await
        })
    }
}

#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(in crate::runtime) struct Socks5StreamHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Vec<crate::config::User>,
}

impl StreamHandler for Socks5StreamHandler {
    fn serve_stream<'a>(
        &'a self,
        stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            let users_arc = ctx.auth.snapshot().basic_users(&self.tag).cloned();
            let users = users_arc
                .as_deref()
                .map(Vec::as_slice)
                .unwrap_or(&self.users);
            serve_socks5_detoured(stream, &self.tag, users, ctx, deadline, handshake).await
        })
    }
}

#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(in crate::runtime) struct HttpStreamHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Vec<crate::config::User>,
}

impl StreamHandler for HttpStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            let users_arc = ctx.auth.snapshot().basic_users(&self.tag).cloned();
            let users = users_arc
                .as_deref()
                .map(Vec::as_slice)
                .unwrap_or(&self.users);
            serve_http(
                stream,
                &self.tag,
                users,
                None,
                ctx.clone(),
                deadline,
                handshake,
                ctx.shutdown.clone(),
                ctx.shutdown.clone(),
            )
            .await
        })
    }
}

#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(in crate::runtime) struct MixedStreamHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Vec<crate::config::User>,
}

impl StreamHandler for MixedStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        mut stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            let mut first = [0u8; 1];
            timeout(deadline, stream.read_exact(&mut first))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Mixed 首字节超时"))??;
            let stream = dubhe_core::stream::PrefixReader::new(first.to_vec(), stream);
            let users_arc = ctx.auth.snapshot().basic_users(&self.tag).cloned();
            let users = users_arc
                .as_deref()
                .map(Vec::as_slice)
                .unwrap_or(&self.users);
            if first[0] == 5 {
                serve_socks5_detoured(stream, &self.tag, users, ctx, deadline, handshake).await
            } else {
                serve_http(
                    stream,
                    &self.tag,
                    users,
                    None,
                    ctx.clone(),
                    deadline,
                    handshake,
                    ctx.shutdown.clone(),
                    ctx.shutdown.clone(),
                )
                .await
            }
        })
    }
}

#[cfg(feature = "vmess")]
#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub(in crate::runtime) struct PlainVmessStreamHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) prepared: Arc<vmess::Prepared>,
}

#[cfg(feature = "vmess")]
impl StreamHandler for PlainVmessStreamHandler {
    fn serve_stream<'a>(
        &'a self,
        mut stream: Box<dyn transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(ctx.limits.handshake_timeout_ms);
            let prepared = ctx
                .auth
                .snapshot()
                .vmess(&self.tag)
                .cloned()
                .unwrap_or_else(|| self.prepared.clone());
            let (stream, accepted) = timeout(deadline, async {
                let accepted = prepared.handshake(&mut stream, false).await?;
                Ok::<_, io::Error>((stream, accepted))
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "VMess 认证超时"))??;
            let allow_udp = prepared.allow_udp();
            drop(handshake);
            serve_vmess(stream, accepted, &self.tag, ctx, deadline, allow_udp).await
        })
    }
}
