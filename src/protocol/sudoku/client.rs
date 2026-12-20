//! Sudoku 出站驱动（支持 TCP / Multiplex `on` / UoT UDP 及 HTTPMask `disable/legacy/stream/poll/auto/ws`）。

use std::{any::Any, fmt, io, sync::Arc};

use tokio::sync::Mutex;

use crate::{
    config::SudokuOutbound,
    forward::{AsyncStream, Context, OpenStream, Upstream},
    plugin::{BoxFuture, OutboundDriver},
    protocol::sudoku::{
        ed25519::{canonical_aead_seed, kip_user_hash},
        httpmask::{ClientTunnelOptions, TunnelMode, dial_tunnel, write_random_request_header},
        kip::{
            EarlyClientState, HandshakeParams, KIP_FEAT_ALL, KIP_TYPE_OPEN_TCP, KIP_TYPE_START_MUX,
            KIP_TYPE_START_UOT, client_handshake, pick_client_table, write_kip_message,
        },
        record::AeadMethod,
        session::{MuxSession, encode_address},
        table::{Table, build_client_tables},
    },
    route::ProxyOutbound,
    session::Target,
};

pub(crate) struct SudokuDriver {
    seed: String,
    user_hash: [u8; 8],
    params: HandshakeParams,
    tables: Vec<Arc<Table>>,
    disable_httpmask: bool,
    httpmask_mode: TunnelMode,
    httpmask_path_root: String,
    httpmask_tls: bool,
    httpmask_host: Option<String>,
    multiplex_on: bool,
    mux_session: Mutex<Option<Arc<MuxSession>>>,
}

impl fmt::Debug for SudokuDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SudokuDriver")
            .field("seed", &"[REDACTED]")
            .field("aead_method", &self.params.method)
            .field("httpmask_mode", &self.httpmask_mode)
            .field("disable_httpmask", &self.disable_httpmask)
            .field("multiplex_on", &self.multiplex_on)
            .finish()
    }
}

impl SudokuDriver {
    pub(crate) fn from_config(cfg: &SudokuOutbound) -> anyhow::Result<Self> {
        let seed = canonical_aead_seed(&cfg.key.0);
        let user_hash = kip_user_hash(&cfg.key.0);
        let method = AeadMethod::parse(&cfg.aead_method)?;
        let tables = build_client_tables(
            &seed,
            &cfg.table_type,
            cfg.custom_table.as_deref(),
            &cfg.custom_tables,
        )?;
        let (
            disable_httpmask,
            httpmask_mode,
            httpmask_path_root,
            httpmask_tls,
            httpmask_host,
            hm_mux,
        ) = match &cfg.httpmask {
            Some(hm) => (
                hm.disable,
                TunnelMode::parse(&hm.mode),
                hm.path_root.clone().unwrap_or_default(),
                hm.tls,
                hm.host.clone(),
                hm.multiplex.clone(),
            ),
            None => (false, TunnelMode::Legacy, String::new(), false, None, None),
        };
        let mux_str = hm_mux
            .as_deref()
            .or(cfg.multiplex.as_deref())
            .unwrap_or("off")
            .trim()
            .to_ascii_lowercase();
        let multiplex_on = mux_str == "on";
        Ok(Self {
            seed: seed.clone(),
            user_hash,
            params: HandshakeParams {
                seed,
                method,
                padding_min: cfg.padding_min,
                padding_max: cfg.padding_max,
                pure_downlink: cfg.enable_pure_downlink,
            },
            tables,
            disable_httpmask,
            httpmask_mode,
            httpmask_path_root,
            httpmask_tls,
            httpmask_host,
            multiplex_on,
            mux_session: Mutex::new(None),
        })
    }

    pub(crate) async fn dial_and_handshake(
        &self,
        ctx: &Context,
        proxy: &ProxyOutbound,
    ) -> io::Result<Box<dyn AsyncStream>> {
        if !self.disable_httpmask && self.httpmask_mode.uses_http_tunnel() {
            let (table, hint) = pick_client_table(&self.tables)?;
            let mut early =
                EarlyClientState::new(self.params.clone(), table, hint, self.user_hash).await?;
            let server_address = match &proxy.endpoint.host {
                crate::session::Host::Ip(std::net::IpAddr::V6(v6)) => {
                    format!("[{v6}]:{}", proxy.endpoint.port)
                }
                crate::session::Host::Ip(ip) => format!("{ip}:{}", proxy.endpoint.port),
                crate::session::Host::Domain(d) => format!("{d}:{}", proxy.endpoint.port),
            };
            let tls_enabled = self.httpmask_tls || proxy.tls.is_some();
            let tls_connector = proxy.tls_connector.clone();
            let server_name = self
                .httpmask_host
                .clone()
                .or_else(|| match &proxy.endpoint.host {
                    crate::session::Host::Ip(ip) => Some(ip.to_string()),
                    crate::session::Host::Domain(d) => Some(d.clone()),
                });
            let opts = ClientTunnelOptions {
                mode: self.httpmask_mode,
                server_address,
                host_override: self.httpmask_host.clone(),
                path_root: self.httpmask_path_root.clone(),
                tls_enabled,
                tls_connector,
                server_name,
                seed: self.seed.clone(),
            };
            let dns = ctx.dns.clone();
            let proxy_endpoint = proxy.endpoint.clone();
            let proxy_timeout = std::time::Duration::from_millis(ctx.limits.dial_timeout_ms);
            let attempt_timeout =
                std::time::Duration::from_millis(ctx.limits.dial_attempt_timeout_ms);
            let raw = dial_tunnel(
                opts,
                move || {
                    let dns_inner = dns.clone();
                    let ep = proxy_endpoint.clone();
                    async move {
                        let addresses = dns_inner.resolve(&ep).await?;
                        let stream = tokio::time::timeout(
                            proxy_timeout,
                            crate::forward::dial_addresses(&addresses, attempt_timeout),
                        )
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "sudoku dial timeout")
                        })??;
                        let _ = stream.set_nodelay(true);
                        Ok(Box::new(stream) as Box<dyn AsyncStream>)
                    }
                },
                Some(&mut early),
            )
            .await?;
            if early.is_ready() {
                let wrapped = early.wrap_stream(raw)?;
                return Ok(Box::new(wrapped));
            }
            let rc = client_handshake(raw, &self.tables, &self.params, self.user_hash).await?;
            return Ok(Box::new(rc));
        }

        let mut stream = ctx.dial_proxy_transport(proxy, false).await?;
        if !self.disable_httpmask && self.httpmask_mode == TunnelMode::Legacy {
            let host = match &proxy.endpoint.host {
                crate::session::Host::Ip(std::net::IpAddr::V6(v6)) => {
                    format!("[{v6}]:{}", proxy.endpoint.port)
                }
                crate::session::Host::Ip(ip) => format!("{ip}:{}", proxy.endpoint.port),
                crate::session::Host::Domain(d) => format!("{d}:{}", proxy.endpoint.port),
            };
            write_random_request_header(&mut stream, &host, &self.httpmask_path_root).await?;
        }
        let rc = client_handshake(stream, &self.tables, &self.params, self.user_hash).await?;
        Ok(Box::new(rc))
    }

    pub(crate) async fn open_uot(
        &self,
        ctx: &Context,
        proxy: &ProxyOutbound,
    ) -> io::Result<Box<dyn AsyncStream>> {
        let mut stream = self.dial_and_handshake(ctx, proxy).await?;
        write_kip_message(&mut stream, KIP_TYPE_START_UOT, &[]).await?;
        Ok(stream)
    }

    async fn get_or_open_mux(
        &self,
        ctx: &Context,
        proxy: &ProxyOutbound,
    ) -> io::Result<Arc<MuxSession>> {
        let mux_timeout = std::time::Duration::from_millis(
            ctx.limits
                .dial_timeout_ms
                .saturating_add(ctx.limits.handshake_timeout_ms)
                .max(10_000),
        );
        let mut guard = self.mux_session.lock().await;
        if let Some(sess) = guard.as_ref()
            && !sess.is_closed()
        {
            return Ok(sess.clone());
        }
        let stream = tokio::time::timeout(mux_timeout, async {
            let mut s = self.dial_and_handshake(ctx, proxy).await?;
            write_kip_message(&mut s, KIP_TYPE_START_MUX, &[]).await?;
            Ok::<_, io::Error>(s)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "sudoku mux handshake timeout"))??;
        let sess = MuxSession::new_client(stream);
        *guard = Some(sess.clone());
        Ok(sess)
    }
}

impl OutboundDriver for SudokuDriver {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn manages_own_tls(&self) -> bool {
        !self.disable_httpmask && self.httpmask_mode.uses_http_tunnel()
    }

    fn alpn_override(&self) -> Option<&'static [u8]> {
        Some(b"http/1.1")
    }

    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let _ = KIP_FEAT_ALL;
            if self.multiplex_on {
                let sess = self.get_or_open_mux(ctx, proxy).await?;
                let stream = sess.open_stream(target).await?;
                return Ok(Upstream::new_send(stream, None));
            }
            let mut stream = self.dial_and_handshake(ctx, proxy).await?;
            let addr = encode_address(target)?;
            write_kip_message(&mut stream, KIP_TYPE_OPEN_TCP, &addr).await?;
            Ok(Upstream::from_parts(stream, None, None))
        })
    }

    fn handshake_prepared<'a>(
        &'a self,
        stream: Upstream,
        _proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let (inner, local, session) = stream.into_parts();
            let mut rc =
                client_handshake(inner, &self.tables, &self.params, self.user_hash).await?;
            let addr = encode_address(target)?;
            write_kip_message(&mut rc, KIP_TYPE_OPEN_TCP, &addr).await?;
            Ok(Upstream::from_parts(Box::new(rc), local, session))
        })
    }

    fn connect_via_hop<'a>(
        &'a self,
        previous: OpenStream,
        hop: &'a ProxyOutbound,
        target: &'a Target,
        _handshake: std::time::Duration,
        _tracker: crate::forward::TaskTracker,
        _stop: tokio_util::sync::CancellationToken,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let stream = previous().await?;
            self.handshake_prepared(stream, hop, target).await
        })
    }
}
