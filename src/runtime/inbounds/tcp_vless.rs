//! VLESS 与 VLESS REALITY TCP `TcpHandler` 实现。

use super::*;

#[cfg(feature = "vless")]
async fn vless_accept<S>(
    mut stream: S,
    tag: &str,
    users: &vless::PreparedUsers,
    xudp: bool,
    ctx: Arc<Context>,
    deadline: Duration,
    handshake: HandshakePermits,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let accepted = timeout(
        deadline,
        vless::handshake_with_xudp_prepared(&mut stream, users, xudp),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "认证超时"))??;
    drop(handshake);
    serve_plain_vless(stream, accepted, tag, ctx, deadline, xudp).await
}

#[cfg(feature = "vless")]
pub(in crate::runtime) struct VlessTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Arc<vless::PreparedUsers>,
    pub(in crate::runtime) xudp: bool,
    pub(in crate::runtime) fallbacks: Vec<crate::config::Fallback>,
    pub(in crate::runtime) tls: Option<tls::ServerTls>,
    pub(in crate::runtime) vless_encryption:
        Option<Arc<crate::transport::vless_encryption::Prepared>>,
}

#[cfg(feature = "vless")]
impl TcpHandler for VlessTcpHandler {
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
                .vless(&self.tag)
                .cloned()
                .unwrap_or_else(|| self.users.clone());
            let has_vision = users.has_vision();
            let Some(acceptor) = &self.tls else {
                if let Some(decryption) = &self.vless_encryption {
                    let stream: Box<dyn tls::Io> = Box::new(
                        timeout(deadline, decryption.accept(stream))
                            .await
                            .map_err(|_| {
                                io::Error::new(io::ErrorKind::TimedOut, "VLESS Encryption 握手超时")
                            })??,
                    );
                    return vless_accept(
                        stream,
                        &self.tag,
                        &users,
                        self.xudp,
                        conn.ctx,
                        deadline,
                        conn.handshake,
                    )
                    .await;
                }
                let mut stream = stream;
                let request = timeout(
                    deadline,
                    vless::handshake_with_xudp_prepared(&mut stream, &users, self.xudp),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "认证超时"))??;
                drop(conn.handshake);
                drop(users);
                return serve_plain_vless_tcp(
                    stream, request, &self.tag, conn.ctx, deadline, self.xudp,
                )
                .await;
            };
            if has_vision {
                if let Some(decryption) = &self.vless_encryption {
                    let tls_config = acceptor.config().clone();
                    let (stream, accepted) = timeout(deadline, async {
                        let controlled =
                            tls::controlled::Controlled::accept(stream, tls_config).await?;
                        let tls13 =
                            controlled.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
                        let mut encrypted = decryption.accept(controlled).await?;
                        let accepted = vless::handshake_with_flow_prepared(
                            &mut encrypted,
                            &users,
                            self.xudp,
                            tls13,
                        )
                        .await?;
                        Ok::<_, io::Error>((encrypted, accepted))
                    })
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS/认证超时"))??;
                    drop(conn.handshake);
                    drop(users);
                    return serve_plain_vision_vless(
                        stream, accepted, &self.tag, conn.ctx, deadline, self.xudp,
                    )
                    .await;
                }
                let (stream, accepted) = timeout(deadline, async {
                    let mut stream =
                        tls::controlled::Controlled::accept(stream, acceptor.config().clone())
                            .await?;
                    let tls13 = stream.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
                    let accepted =
                        vless::handshake_with_flow_prepared(&mut stream, &users, self.xudp, tls13)
                            .await?;
                    Ok::<_, io::Error>((stream, accepted))
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS/认证超时"))??;
                drop(conn.handshake);
                drop(users);
                return serve_controlled_vless(
                    stream, accepted, &self.tag, conn.ctx, deadline, self.xudp,
                )
                .await;
            }
            if let Some(decryption) = &self.vless_encryption {
                let tls_stream = timeout(deadline, acceptor.accept_tcp(stream))
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS超时"))??;
                let mut stream = timeout(deadline, decryption.accept(tls_stream))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "VLESS Encryption 握手超时")
                    })??;
                let request = timeout(
                    deadline,
                    vless::handshake_with_xudp_prepared(&mut stream, &users, self.xudp),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "认证超时"))??;
                drop(conn.handshake);
                drop(users);
                return serve_plain_vless(
                    stream, request, &self.tag, conn.ctx, deadline, self.xudp,
                )
                .await;
            }
            let absolute = tokio::time::Instant::now() + deadline;
            let (stream, request, handshake) = match crate::fallback::accept_tls_with_fallback(
                stream,
                conn.peer,
                acceptor,
                &self.fallbacks,
                &conn.ctx,
                conn.handshake,
                absolute,
                "VLESS 认证失败",
                async |recording| {
                    if self.fallbacks.is_empty() {
                        vless::handshake_with_xudp_prepared(recording, &users, self.xudp).await
                    } else {
                        vless::read_plain_request_prepared(recording, &users, self.xudp).await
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
            serve_plain_vless_tls(stream, request, &self.tag, conn.ctx, deadline, self.xudp).await
        })
    }
}

#[cfg(feature = "vless")]
pub(in crate::runtime) struct VlessRealityTcpHandler {
    pub(in crate::runtime) tag: String,
    pub(in crate::runtime) users: Arc<vless::PreparedUsers>,
    pub(in crate::runtime) xudp: bool,
    pub(in crate::runtime) reality: Arc<tls::reality::Prepared>,
}

#[cfg(feature = "vless")]
impl TcpHandler for VlessRealityTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            let absolute = tokio::time::Instant::now() + deadline;
            let users = conn
                .ctx
                .auth
                .snapshot()
                .vless(&self.tag)
                .cloned()
                .unwrap_or_else(|| self.users.clone());
            let has_vision = users.has_vision();
            let outer = Box::pin(self.reality.accept(stream, &conn.ctx, absolute)).await?;
            let (stream, accepted) = match outer {
                tls::reality::Accepted::Fallback { client, target } => {
                    drop(conn.handshake);
                    return self.reality.fallback(client, target).await;
                }
                tls::reality::Accepted::Local(stream) => {
                    let stream = *stream;
                    if has_vision && let Some(decryption) = conn.ctx.vless_encryption(&self.tag) {
                        let mut encrypted =
                            tokio::time::timeout_at(absolute, decryption.accept(stream))
                                .await
                                .map_err(|_| {
                                    io::Error::new(
                                        io::ErrorKind::TimedOut,
                                        "REALITY/VLESS Encryption 超时",
                                    )
                                })??;
                        let accepted = tokio::time::timeout_at(
                            absolute,
                            vless::handshake_with_flow_prepared(
                                &mut encrypted,
                                &users,
                                self.xudp,
                                true,
                            ),
                        )
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "REALITY/VLESS 认证超时")
                        })??;
                        drop(conn.handshake);
                        drop(users);
                        return serve_plain_vision_vless(
                            encrypted, accepted, &self.tag, conn.ctx, deadline, self.xudp,
                        )
                        .await;
                    }
                    if let Some(prepared) = conn.ctx.vless_encryption(&self.tag) {
                        return Box::pin(serve_reality_encrypted(
                            prepared,
                            stream,
                            &users,
                            self.xudp,
                            &self.tag,
                            conn.ctx,
                            deadline,
                            absolute,
                            conn.handshake,
                        ))
                        .await;
                    }
                    let mut stream = stream;
                    let accepted = tokio::time::timeout_at(
                        absolute,
                        vless::handshake_with_flow_prepared(&mut stream, &users, self.xudp, true),
                    )
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "REALITY/VLESS 认证超时")
                    })??;
                    (stream, accepted)
                }
            };
            drop(conn.handshake);
            drop(users);
            serve_controlled_vless(stream, accepted, &self.tag, conn.ctx, deadline, self.xudp).await
        })
    }
}
