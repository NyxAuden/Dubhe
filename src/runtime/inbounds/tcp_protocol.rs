//! 通用协议 TCP `TcpHandler` 实现（Snell / VMess / SOCKS5 / HTTP / Mixed / Shadowsocks / Trojan）。

use super::*;

#[cfg(feature = "snell")]
pub(in crate::runtime) struct SnellTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) prepared: Arc<snell::Prepared>,
}

#[cfg(feature = "snell")]
impl TcpHandler for SnellTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            snell::serve(
                stream,
                self.prepared.clone(),
                conn.ctx,
                &self.tag,
                conn.handshake,
            )
            .await
        })
    }
}

#[cfg(feature = "vmess")]
pub(in crate::runtime) struct VmessRealityTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) vmess: Arc<vmess::Prepared>,
    pub(in crate::runtime) reality: Arc<tls::reality::Prepared>,
}

#[cfg(feature = "vmess")]
impl TcpHandler for VmessRealityTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let vmess = conn
                .ctx
                .auth
                .snapshot()
                .vmess(&self.tag)
                .cloned()
                .unwrap_or_else(|| self.vmess.clone());
            handle_vmess_reality(
                stream,
                &self.tag,
                vmess,
                self.reality.clone(),
                conn.ctx,
                conn.handshake,
            )
            .await
        })
    }
}

#[cfg(feature = "vmess")]
pub(in crate::runtime) struct VmessTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) tls: Option<tls::ServerTls>,
    pub(in crate::runtime) vmess: Arc<vmess::Prepared>,
}

#[cfg(feature = "vmess")]
impl TcpHandler for VmessTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let vmess = conn
                .ctx
                .auth
                .snapshot()
                .vmess(&self.tag)
                .cloned()
                .unwrap_or_else(|| self.vmess.clone());
            handle_vmess(
                stream,
                &self.tag,
                self.tls.clone(),
                vmess,
                conn.ctx,
                conn.handshake,
            )
            .await
        })
    }
}

pub(in crate::runtime) struct Socks5TcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Vec<crate::config::User>,
}

impl TcpHandler for Socks5TcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let users_arc = conn.ctx.auth.snapshot().basic_users(&self.tag).cloned();
            let users = users_arc
                .as_deref()
                .map(Vec::as_slice)
                .unwrap_or(&self.users);
            serve_socks5(stream, &self.tag, users, conn.ctx, deadline, conn.handshake).await
        })
    }
}

pub(in crate::runtime) struct HttpTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Vec<crate::config::User>,
    pub(in crate::runtime) tls: Option<tls::ServerTls>,
}

impl TcpHandler for HttpTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let users_arc = conn.ctx.auth.snapshot().basic_users(&self.tag).cloned();
            let users = users_arc
                .as_deref()
                .map(Vec::as_slice)
                .unwrap_or(&self.users);
            serve_http_tcp(
                stream,
                &self.tag,
                users,
                self.tls.clone(),
                conn.ctx,
                deadline,
                conn.handshake,
                conn.stop,
                conn.force,
            )
            .await
        })
    }
}

pub(in crate::runtime) struct MixedTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Vec<crate::config::User>,
    pub(in crate::runtime) tls: Option<tls::ServerTls>,
}

impl TcpHandler for MixedTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let absolute = tokio::time::Instant::now() + deadline;
            let (stream, socks5): (Box<dyn tls::Io>, bool) = match self.tls.clone() {
                Some(tls) => {
                    let mut stream: Box<dyn tls::Io> = Box::new(
                        tokio::time::timeout_at(absolute, tls.accept_tcp(stream))
                            .await
                            .map_err(|_| {
                                io::Error::new(io::ErrorKind::TimedOut, "Mixed TLS 握手超时")
                            })??,
                    );
                    let mut first = [0u8; 1];
                    tokio::time::timeout_at(absolute, stream.read_exact(&mut first))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "Mixed 首字节超时")
                        })??;
                    let stream = dubhe_core::stream::PrefixReader::new(first.to_vec(), stream);
                    (Box::new(stream), first[0] == 5)
                }
                None => {
                    let mut first = [0u8; 1];
                    tokio::time::timeout_at(absolute, stream.peek(&mut first))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "Mixed 首字节超时")
                        })??;
                    (Box::new(stream), first[0] == 5)
                }
            };
            let users_arc = conn.ctx.auth.snapshot().basic_users(&self.tag).cloned();
            let users = users_arc
                .as_deref()
                .map(Vec::as_slice)
                .unwrap_or(&self.users);
            if socks5 {
                serve_socks5_stream(stream, &self.tag, users, conn.ctx, deadline, conn.handshake)
                    .await
            } else {
                serve_http(
                    stream,
                    &self.tag,
                    users,
                    None,
                    conn.ctx,
                    deadline,
                    conn.handshake,
                    conn.stop,
                    conn.force,
                )
                .await
            }
        })
    }
}

#[cfg(feature = "shadowsocks")]
pub(in crate::runtime) struct ShadowsocksTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) prepared: Arc<shadowsocks::Prepared>,
}

#[cfg(feature = "shadowsocks")]
impl TcpHandler for ShadowsocksTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let prepared = conn
                .ctx
                .auth
                .snapshot()
                .shadowsocks(&self.tag)
                .cloned()
                .unwrap_or_else(|| self.prepared.clone());
            shadowsocks::serve_tcp(stream, prepared, conn.ctx, &self.tag, conn.handshake).await
        })
    }
}

#[cfg(feature = "trojan")]
pub(in crate::runtime) struct TrojanTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Arc<trojan::PreparedUsers>,
    pub(in crate::runtime) fallbacks: Vec<crate::config::Fallback>,
    pub(in crate::runtime) tls: tls::ServerTls,
}

#[cfg(feature = "trojan")]
impl TcpHandler for TrojanTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let users = conn
                .ctx
                .auth
                .snapshot()
                .trojan(&self.tag)
                .cloned()
                .unwrap_or_else(|| self.users.clone());
            let (stream, request, handshake) = match crate::fallback::accept_tls_with_fallback(
                stream,
                conn.peer,
                &self.tls,
                &self.fallbacks,
                &conn.ctx,
                conn.handshake,
                deadline,
                "Trojan 认证失败",
                async |recording| {
                    if self.fallbacks.is_empty() {
                        trojan::handshake_prepared(recording, &users).await
                    } else {
                        trojan::read_request_prepared(recording, &users).await
                    }
                },
            )
            .await?
            {
                crate::fallback::TlsAuthOutcome::Authenticated {
                    stream,
                    value,
                    handshake,
                } => (stream, value, handshake),
                crate::fallback::TlsAuthOutcome::Fallback => return Ok(()),
            };
            drop(handshake);
            drop(users);
            match request.command {
                Command::Connect => {
                    serve_trojan_connect_tls(stream, &self.tag, conn.ctx, &request).await
                }
                Command::UdpAssociate => {
                    super::super::udp::trojan(
                        stream,
                        conn.ctx,
                        self.tag.clone(),
                        request.user.as_deref(),
                    )
                    .await
                }
                Command::Bind => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "该协议不支持 BIND",
                )),
            }
        })
    }
}

#[cfg(feature = "trojan")]
pub(in crate::runtime) struct TrojanRealityTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Arc<trojan::PreparedUsers>,
    pub(in crate::runtime) reality: Arc<tls::reality::Prepared>,
}

#[cfg(feature = "trojan")]
impl TcpHandler for TrojanRealityTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let users = conn
                .ctx
                .auth
                .snapshot()
                .trojan(&self.tag)
                .cloned()
                .unwrap_or_else(|| self.users.clone());
            serve_trojan_reality(
                stream,
                &self.tag,
                &users,
                self.reality.clone(),
                conn.ctx,
                conn.handshake,
                deadline,
            )
            .await
        })
    }
}
