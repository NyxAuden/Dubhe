//! 传输层 / 外层承载 TCP `TcpHandler` 实现。

use super::*;

#[cfg(feature = "transport-http")]
pub(in crate::runtime) struct GrpcTcpHandler {
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) security: Option<tls::InboundSecurity>,
    pub(in crate::runtime) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for GrpcTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::grpc::serve(
            stream,
            self.config.clone(),
            self.security.clone(),
            self.vmess.clone(),
            conn.ctx,
            conn.handshake,
            conn.grpc_slots,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "naive")]
pub(in crate::runtime) struct NaiveTcpHandler {
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) tls: Option<tls::ServerTls>,
}

#[cfg(feature = "naive")]
impl TcpHandler for NaiveTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::naive::serve(
            stream,
            self.config.clone(),
            self.tls.clone(),
            conn.ctx,
            conn.handshake,
            conn.grpc_slots,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "trusttunnel")]
pub(in crate::runtime) struct TrustTunnelTcpHandler {
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) tls: Option<tls::ServerTls>,
}

#[cfg(feature = "trusttunnel")]
impl TcpHandler for TrustTunnelTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::trusttunnel::h2::serve(
            stream,
            self.config.clone(),
            self.tls.clone(),
            conn.ctx,
            conn.handshake,
            conn.grpc_slots,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "sudoku")]
pub(in crate::runtime) struct SudokuTcpHandler {
    pub(in crate::runtime) prepared: Arc<crate::protocol::sudoku::PreparedInbound>,
    pub(in crate::runtime) tls: Option<tls::ServerTls>,
}

#[cfg(feature = "sudoku")]
impl TcpHandler for SudokuTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::protocol::sudoku::server::serve(
            stream,
            conn.peer,
            self.prepared.clone(),
            self.tls.clone(),
            conn.ctx,
            conn.handshake,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "anytls")]
pub(in crate::runtime) struct AnyTlsTcpHandler {
    pub(in crate::runtime) prepared: Arc<crate::transport::anytls::Prepared>,
    pub(in crate::runtime) tls: Option<tls::ServerTls>,
}

#[cfg(feature = "anytls")]
impl TcpHandler for AnyTlsTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::anytls::serve(
            stream,
            conn.peer,
            self.prepared.clone(),
            self.tls.clone(),
            conn.ctx,
            conn.handshake,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "transport-http")]
pub(in crate::runtime) struct HttpUpgradeTcpHandler {
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) security: Option<tls::InboundSecurity>,
    pub(in crate::runtime) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for HttpUpgradeTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::httpupgrade::serve(
            stream,
            self.config.clone(),
            self.security.clone(),
            self.vmess.clone(),
            conn.ctx,
            conn.handshake,
            conn.stop,
            conn.force,
        ))
    }
}

pub(in crate::runtime) struct DokodemoTcpHandler {
    pub(in crate::runtime) config: Arc<Inbound>,
}

impl TcpHandler for DokodemoTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let deadline = tokio::time::Instant::now()
                + Duration::from_millis(conn.ctx.limits.handshake_timeout_ms);
            crate::transport::dokodemo::serve(
                stream,
                self.config.clone(),
                conn.ctx,
                conn.handshake,
                deadline,
            )
            .await
        })
    }
}

#[cfg(feature = "transport-http")]
pub(in crate::runtime) struct V2rayHttpTcpHandler {
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) tls: Option<tls::ServerTls>,
    pub(in crate::runtime) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for V2rayHttpTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::v2ray_http::serve(
            stream,
            self.config.clone(),
            self.tls.clone(),
            self.vmess.clone(),
            conn.ctx,
            conn.handshake,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "transport-http")]
pub(in crate::runtime) struct XhttpTcpHandler {
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) security: Option<tls::InboundSecurity>,
    pub(in crate::runtime) vmess: Option<Arc<vmess::Prepared>>,
    pub(in crate::runtime) pool: Arc<crate::transport::xhttp::Pool>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for XhttpTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(crate::transport::xhttp::serve(
            stream,
            self.config.clone(),
            self.security.clone(),
            self.vmess.clone(),
            conn.ctx,
            self.pool.clone(),
            conn.handshake,
            conn.stop,
            conn.force,
        ))
    }
}

#[cfg(feature = "transport-http")]
pub(in crate::runtime) struct WsTcpHandler {
    pub(in crate::runtime) config: Arc<Inbound>,
    pub(in crate::runtime) security: Option<tls::InboundSecurity>,
    pub(in crate::runtime) vmess: Option<Arc<vmess::Prepared>>,
}

#[cfg(feature = "transport-http")]
impl TcpHandler for WsTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            handle_websocket(
                stream,
                &self.config,
                self.security.clone(),
                self.vmess.clone(),
                conn.ctx,
                conn.handshake,
            )
            .await
        })
    }
}

#[cfg(feature = "shadowtls")]
pub(in crate::runtime) struct ShadowTlsTcpHandler {
    pub(in crate::runtime) prepared: Arc<crate::transport::shadowtls::Prepared>,
    pub(in crate::runtime) detour: Arc<dyn StreamHandler>,
}

#[cfg(feature = "shadowtls")]
impl TcpHandler for ShadowTlsTcpHandler {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            match crate::transport::shadowtls::accept(
                stream,
                self.prepared.clone(),
                conn.ctx.clone(),
                conn.handshake,
            )
            .await?
            {
                crate::transport::shadowtls::AuthOutcome::Authenticated {
                    stream,
                    permit,
                    user,
                } => {
                    let ctx = conn.ctx;
                    ctx.run_for_user(
                        &self.prepared.tag,
                        Some(&user),
                        self.detour
                            .serve_stream(Box::new(stream), ctx.clone(), permit),
                    )
                    .await
                }
                crate::transport::shadowtls::AuthOutcome::Fallback => Ok(()),
            }
        })
    }
}
