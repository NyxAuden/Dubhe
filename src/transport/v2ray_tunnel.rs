//! V2Ray 族传输（WS / gRPC / XHTTP / HTTPUpgrade / HTTP / QUIC / mKCP）共用的
//! 协议认证与业务分派。
//!
//! 所有承载层只负责把一条双向字节流送到这里，之后统一完成可选 VLESS Encryption、
//! VLESS/VMess/Trojan 认证、超时控制、握手名额归还以及业务流分派。

use std::{io, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::{Instant, timeout_at},
};

use crate::forward::Lease;
#[cfg(feature = "trojan")]
use crate::protocol::trojan;
#[cfg(feature = "vless")]
use crate::protocol::vless;
#[cfg(feature = "vmess")]
use crate::protocol::vmess;
#[cfg(feature = "trojan")]
use crate::session::Command;
use crate::{config::Inbound, forward::Context};

/// VLESS 认证失败时的关闭策略：
/// - `Handshake`：普通流/mKCP/QUIC/HTTP 沿用旧关闭策略（`handshake_with_xudp`）；
/// - `PlainRequest`：整体可丢弃承载（WS / gRPC / XHTTP / HTTPUpgrade）直接关闭，不等待对端 Close。
#[derive(Clone, Copy)]
pub(crate) enum VlessAuthMode {
    Handshake,
    PlainRequest,
}

/// 传输出口交给统一分派器的行为参数。
pub(crate) struct DispatchOptions {
    pub(crate) label: &'static str,
    pub(crate) tls_enabled: bool,
    pub(crate) vless_mode: VlessAuthMode,
    pub(crate) count_reject: bool,
    pub(crate) lease: Option<Lease>,
}

/// 统一在已验证的传输流上完成 VLESS / VMess / Trojan 认证并转入业务转发。
///
/// `on_auth` 在认证成功瞬间调用，用于释放握手名额或通知上行会话进入转发阶段。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_stream<S>(
    stream: S,
    config: &Inbound,
    #[cfg(feature = "vmess")] vmess: Option<Arc<vmess::Prepared>>,
    #[cfg(not(feature = "vmess"))] vmess: Option<Arc<()>>,
    ctx: Arc<Context>,
    deadline: Instant,
    options: DispatchOptions,
    on_auth: impl FnOnce() + Send,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut on_auth = Some(on_auth);
    let mut invoke = || {
        if let Some(callback) = on_auth.take() {
            callback();
        }
    };
    dispatch_stream_boxed(
        Box::new(stream),
        config,
        vmess,
        ctx,
        deadline,
        options,
        &mut invoke,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_stream_boxed(
    #[cfg_attr(
        not(any(feature = "vless", feature = "vmess", feature = "trojan")),
        allow(unused_mut, unused_variables)
    )]
    mut stream: Box<dyn crate::tls::Io>,
    config: &Inbound,
    #[cfg(feature = "vmess")] vmess: Option<Arc<vmess::Prepared>>,
    #[cfg(not(feature = "vmess"))] _vmess: Option<Arc<()>>,
    #[cfg_attr(
        not(any(feature = "vless", feature = "vmess", feature = "trojan")),
        allow(unused_variables)
    )]
    ctx: Arc<Context>,
    #[cfg_attr(
        not(any(feature = "vless", feature = "vmess", feature = "trojan")),
        allow(unused_variables)
    )]
    deadline: Instant,
    #[cfg_attr(
        not(any(feature = "vless", feature = "vmess", feature = "trojan")),
        allow(unused_variables)
    )]
    options: DispatchOptions,
    #[cfg_attr(
        not(any(feature = "vless", feature = "vmess", feature = "trojan")),
        allow(unused_variables)
    )]
    on_auth: &mut (dyn FnMut() + Send),
) -> io::Result<()> {
    #[cfg(any(feature = "vless", feature = "vmess"))]
    let duration = Duration::from_millis(ctx.limits.handshake_timeout_ms);
    #[cfg(any(feature = "vless", feature = "vmess", feature = "trojan"))]
    let tag = &config.tag;
    #[cfg(any(feature = "vless", feature = "vmess", feature = "trojan"))]
    let label = options.label;
    match &config.spec {
        #[cfg(feature = "vless")]
        crate::config::InboundSpec::Vless(vless) => {
            let mut stream: Box<dyn crate::tls::Io> = match ctx.vless_encryption(tag) {
                Some(prepared) => Box::new(
                    timeout_at(deadline, prepared.accept(stream))
                        .await
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::TimedOut,
                                format!("{label}/VLESS Encryption 超时"),
                            )
                        })??,
                ),
                None => stream,
            };
            let prepared_users = ctx
                .auth
                .snapshot()
                .vless(tag)
                .cloned()
                .unwrap_or_else(|| Arc::new(vless::PreparedUsers::new(&vless.users)));
            let auth_result = match options.vless_mode {
                VlessAuthMode::Handshake => timeout_at(
                    deadline,
                    vless::handshake_with_xudp_prepared(&mut stream, &prepared_users, vless.xudp),
                )
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, format!("{label}/VLESS 认证超时"))
                })
                .and_then(|result| result),
                VlessAuthMode::PlainRequest => timeout_at(
                    deadline,
                    vless::read_plain_request_prepared(&mut stream, &prepared_users, vless.xudp),
                )
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, format!("{label}/VLESS 认证超时"))
                })
                .and_then(|result| result),
            };
            drop(prepared_users);
            let accepted = match auth_result {
                Ok(accepted) => accepted,
                Err(error) => {
                    if options.count_reject {
                        ctx.stats.reject();
                    }
                    return Err(error);
                }
            };
            on_auth();
            crate::runtime::serve_plain_vless_scoped(
                stream,
                accepted,
                tag,
                ctx,
                duration,
                vless.xudp,
                options.lease,
            )
            .await
        }
        #[cfg(feature = "vmess")]
        crate::config::InboundSpec::Vmess(_) => {
            let prepared = ctx
                .auth
                .snapshot()
                .vmess(tag)
                .cloned()
                .or(vmess)
                .ok_or_else(|| io::Error::other("VMess 未准备"))?;
            let accepted = match timeout_at(
                deadline,
                prepared.handshake(&mut stream, options.tls_enabled),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{label}/VMess 认证超时")))
            .and_then(|result| result)
            {
                Ok(accepted) => accepted,
                Err(error) => {
                    if options.count_reject {
                        ctx.stats.reject();
                    }
                    return Err(error);
                }
            };
            let allow_udp = prepared.allow_udp();
            on_auth();
            crate::runtime::serve_vmess_scoped(
                stream,
                accepted,
                tag,
                ctx,
                duration,
                allow_udp,
                options.lease,
            )
            .await
        }
        #[cfg(feature = "trojan")]
        crate::config::InboundSpec::Trojan(trojan) => {
            let prepared_users = ctx
                .auth
                .snapshot()
                .trojan(tag)
                .cloned()
                .unwrap_or_else(|| Arc::new(trojan::PreparedUsers::new(&trojan.users)));
            let request = match timeout_at(
                deadline,
                trojan::read_request_prepared(&mut stream, &prepared_users),
            )
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, format!("{label}/Trojan 认证超时"))
            })
            .and_then(|result| result)
            {
                Ok(request) => request,
                Err(error) => {
                    if options.count_reject {
                        ctx.stats.reject();
                    }
                    return Err(error);
                }
            };
            drop(prepared_users);
            on_auth();
            match request.command {
                Command::Connect => {
                    crate::runtime::serve_trojan_connect(stream, tag, ctx, &request).await
                }
                Command::UdpAssociate => {
                    crate::udp::trojan_scoped(
                        stream,
                        ctx,
                        tag.clone(),
                        options.lease,
                        request.user.as_deref(),
                    )
                    .await
                }
                Command::Bind => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "该协议不支持 BIND",
                )),
            }
        }
        _ => Err(io::Error::other(format!("{label} 入口类型无效"))),
    }
}

/// V2Ray HTTP/QUIC 承载的便捷分派入口。
#[cfg(feature = "transport-http")]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch<S>(
    stream: S,
    config: Arc<Inbound>,
    #[cfg(feature = "vmess")] vmess: Option<Arc<vmess::Prepared>>,
    #[cfg(not(feature = "vmess"))] vmess: Option<Arc<()>>,
    tls_enabled: bool,
    ctx: Arc<Context>,
    deadline: Instant,
    handshake: Option<&crate::admission::AuthSlot>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    dispatch_stream(
        stream,
        &config,
        vmess,
        ctx,
        deadline,
        DispatchOptions {
            label: "V2Ray 传输",
            tls_enabled,
            vless_mode: VlessAuthMode::Handshake,
            count_reject: true,
            lease: None,
        },
        || {
            if let Some(auth) = handshake {
                auth.release();
            }
        },
    )
    .await
}
