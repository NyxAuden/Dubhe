//! Sudoku 入站服务端（可选 TLS、HTTPMask、KIP 握手、热重载用户白名单、Fallback、TCP/UoT/Mux）。

use std::{io, net::SocketAddr, sync::Arc, time::Duration};

use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, BufReader},
    net::TcpStream,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::{
    admission::HandshakePermits,
    fallback::{self, Recording},
    forward::{AsyncStream, Context},
    plugin::TcpConnectionContext,
    protocol::sudoku::{
        PreparedInbound, PreparedUser,
        httpmask::{
            HandleOutcome, PreBufferedStream, consume_legacy_header, looks_like_http_request_start,
        },
        kip::{
            KIP_TYPE_KEEP_ALIVE, KIP_TYPE_OPEN_TCP, KIP_TYPE_START_MUX, KIP_TYPE_START_UOT,
            ServerHandshakeError, read_kip_message, server_handshake,
        },
        session::{decode_address, serve_mux, serve_uot},
    },
};

pub(crate) async fn serve(
    tcp: TcpStream,
    prepared: Arc<PreparedInbound>,
    tls: Option<crate::tls::ServerTls>,
    conn: TcpConnectionContext,
) -> io::Result<()> {
    let TcpConnectionContext {
        ctx,
        peer,
        handshake,
        stop,
        force,
        ..
    } = conn;
    let local = tcp.local_addr()?;
    let hs_timeout = prepared.handshake_timeout;

    let (stream, sni, alpn): (Box<dyn AsyncStream>, Option<String>, Option<String>) = match tls {
        Some(acceptor) => {
            let tls_stream = timeout(hs_timeout, acceptor.accept_tcp(tcp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Sudoku TLS 握手超时"))??;
            let sni = tls_stream.server_name().map(str::to_owned);
            let alpn = tls_stream
                .alpn_protocol()
                .map(<[u8]>::to_vec)
                .and_then(|v| String::from_utf8(v).ok());
            (Box::new(tls_stream), sni, alpn)
        }
        None => (Box::new(tcp), None, None),
    };

    let mut handshake = Some(handshake);
    if let Some(tunnel_server) = &prepared.tunnel_server {
        match tunnel_server.handle_conn(stream, &mut handshake).await? {
            HandleOutcome::Done => return Ok(()),
            HandleOutcome::PassThrough {
                stream,
                recorded,
                rejected,
            } => {
                if rejected
                    || (!prepared.fallbacks.is_empty() && looks_like_http_request_start(&recorded))
                {
                    drop(handshake.take());
                    return replay_fallback(
                        stream,
                        recorded,
                        &prepared,
                        peer,
                        local,
                        &ctx,
                        sni.as_deref(),
                        alpn.as_deref(),
                    )
                    .await;
                }
                // 非 HTTP 隧道请求：尝试裸 KIP 握手（失败后若配置了 fallbacks 会通过归还的底层流完整回放）
                let tunneled_timeout = hs_timeout.max(Duration::from_secs(15));
                return finish_kip_and_dispatch(
                    Box::new(stream),
                    Vec::new(),
                    recorded,
                    tunneled_timeout,
                    peer,
                    local,
                    sni,
                    alpn,
                    prepared,
                    ctx,
                    handshake.take(),
                    stop,
                    force,
                )
                .await;
            }
            HandleOutcome::StartTunnel { stream, early } => {
                if let Some(early_state) = early {
                    let user_hash = early_state.user_hash;
                    let wrapped = early_state.wrap_stream(stream)?;
                    drop(handshake.take());
                    return dispatch_session(wrapped, user_hash, prepared, ctx, stop, force).await;
                }
                let tunneled_timeout = hs_timeout.max(Duration::from_secs(15));
                return finish_kip_and_dispatch(
                    stream,
                    Vec::new(),
                    Vec::new(),
                    tunneled_timeout,
                    peer,
                    local,
                    sni,
                    alpn,
                    prepared,
                    ctx,
                    handshake.take(),
                    stop,
                    force,
                )
                .await;
            }
        }
    }

    // Legacy HTTPMask 或禁用 HTTPMask
    if prepared.legacy_httpmask {
        let mut stream = stream;
        let mut first = [0u8; 4];
        let mut got = 0usize;
        let read_res = timeout(hs_timeout, async {
            while got < 4 {
                let n = stream.read(&mut first[got..]).await?;
                if n == 0 {
                    break;
                }
                got += n;
            }
            Ok::<(), io::Error>(())
        })
        .await;
        match read_res {
            Ok(Ok(())) => {}
            _ => {
                ctx.stats.reject();
                return Ok(());
            }
        }
        let pre = PreBufferedStream::new(stream, first[..got].to_vec());
        if got == 4 && looks_like_http_request_start(&first) {
            let mut br2 = BufReader::new(pre);
            match timeout(hs_timeout, consume_legacy_header(&mut br2)).await {
                Ok(Ok(consumed)) => {
                    let buffered = br2.buffer().to_vec();
                    let raw = br2.into_inner().inner;
                    return finish_kip_and_dispatch(
                        raw,
                        buffered,
                        consumed,
                        hs_timeout,
                        peer,
                        local,
                        sni,
                        alpn,
                        prepared,
                        ctx,
                        handshake.take(),
                        stop,
                        force,
                    )
                    .await;
                }
                Ok(Err((_err, consumed))) => {
                    let buffered = br2.buffer().to_vec();
                    let raw = br2.into_inner().inner;
                    let mut recorded = consumed;
                    recorded.extend_from_slice(&buffered);
                    drop(handshake.take());
                    return replay_fallback(
                        raw,
                        recorded,
                        &prepared,
                        peer,
                        local,
                        &ctx,
                        sni.as_deref(),
                        alpn.as_deref(),
                    )
                    .await;
                }
                Err(_) => {
                    ctx.stats.reject();
                    return Ok(());
                }
            }
        } else {
            return finish_kip_and_dispatch(
                pre.inner,
                first[..got].to_vec(),
                Vec::new(),
                hs_timeout,
                peer,
                local,
                sni,
                alpn,
                prepared,
                ctx,
                handshake.take(),
                stop,
                force,
            )
            .await;
        }
    }

    finish_kip_and_dispatch(
        stream,
        Vec::new(),
        Vec::new(),
        hs_timeout,
        peer,
        local,
        sni,
        alpn,
        prepared,
        ctx,
        handshake.take(),
        stop,
        force,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_kip_and_dispatch(
    stream: Box<dyn AsyncStream>,
    pre_read: Vec<u8>,
    http_prefix: Vec<u8>,
    hs_timeout: Duration,
    peer: SocketAddr,
    local: SocketAddr,
    sni: Option<String>,
    alpn: Option<String>,
    prepared: Arc<PreparedInbound>,
    ctx: Arc<Context>,
    mut handshake: Option<HandshakePermits>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()> {
    let res = timeout(
        hs_timeout,
        server_handshake(
            stream,
            pre_read,
            http_prefix,
            &prepared.tables,
            &prepared.params,
            &prepared.replay,
        ),
    )
    .await;

    let out = match res {
        Ok(Ok(out)) => out,
        Ok(Err(ServerHandshakeError::Failed {
            err,
            stream,
            recorded,
            overflow,
        })) => {
            drop(handshake.take());
            if !overflow && !prepared.fallbacks.is_empty() {
                return replay_fallback(
                    stream,
                    recorded,
                    &prepared,
                    peer,
                    local,
                    &ctx,
                    sni.as_deref(),
                    alpn.as_deref(),
                )
                .await;
            }
            ctx.stats.reject();
            return Err(err);
        }
        Ok(Err(ServerHandshakeError::Plain(err))) => {
            ctx.stats.reject();
            return Err(err);
        }
        Err(_) => {
            ctx.stats.reject();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Sudoku KIP 握手超时",
            ));
        }
    };

    drop(handshake.take());
    dispatch_session(out.stream, out.user_hash, prepared, ctx, stop, force).await
}

fn match_user<'a>(users: &'a [PreparedUser], hash: &[u8; 8]) -> Option<&'a str> {
    let mut matched: Option<&'a str> = None;
    for user in users {
        let eq: bool = user.user_hash.ct_eq(hash).into();
        if eq && matched.is_none() {
            matched = Some(user.name.as_str());
        }
    }
    matched
}

async fn dispatch_session<S>(
    mut stream: S,
    user_hash: [u8; 8],
    prepared: Arc<PreparedInbound>,
    ctx: Arc<Context>,
    stop: CancellationToken,
    force: CancellationToken,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let tag = prepared.tag.as_str();
    let snapshot = ctx.auth.snapshot();
    let users_opt = snapshot.sudoku(tag).cloned();
    let active_users = users_opt
        .as_deref()
        .map(Vec::as_slice)
        .unwrap_or(&prepared.users);

    let user_name: Option<String> = if active_users.is_empty() {
        None
    } else {
        match match_user(active_users, &user_hash) {
            Some(name) => Some(name.to_owned()),
            None => {
                ctx.stats.reject();
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Sudoku 用户不在白名单或已被吊销",
                ));
            }
        }
    };
    drop(snapshot);
    drop(users_opt);

    if !ctx.stats.admit_user(tag, user_name.as_deref()) {
        ctx.stats.reject();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Sudoku 用户并发/配额超限",
        ));
    }

    let first_msg = loop {
        let msg = read_kip_message(&mut stream).await?;
        if msg.msg_type == KIP_TYPE_KEEP_ALIVE {
            continue;
        }
        break msg;
    };

    match first_msg.msg_type {
        KIP_TYPE_START_UOT => {
            ctx.run_for_user(tag, user_name.as_deref(), async {
                let counted = ctx.stats.count_user(tag, user_name.as_deref(), stream);
                serve_uot(
                    counted,
                    ctx.clone(),
                    tag.to_owned(),
                    user_name.clone(),
                    stop,
                    force,
                )
                .await
            })
            .await
        }
        KIP_TYPE_START_MUX => {
            ctx.run_for_user(tag, user_name.as_deref(), async {
                serve_mux(
                    stream,
                    ctx.clone(),
                    tag.to_owned(),
                    user_name.clone(),
                    stop,
                    force,
                )
                .await
            })
            .await
        }
        KIP_TYPE_OPEN_TCP => {
            let target = decode_address(&first_msg.payload)?;
            ctx.run_for_user(tag, user_name.as_deref(), async {
                let upstream = ctx.connect(tag, &target).await?;
                let counted = ctx.stats.count_user(tag, user_name.as_deref(), stream);
                crate::forward::relay_sized(counted, upstream, ctx.stats.clone(), 32 * 1024, 65_507)
                    .await
            })
            .await
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown kip message: {other}"),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn replay_fallback<S>(
    stream: S,
    recorded: Vec<u8>,
    prepared: &PreparedInbound,
    peer: SocketAddr,
    local: SocketAddr,
    ctx: &Context,
    sni: Option<&str>,
    alpn: Option<&str>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if prepared.fallbacks.is_empty() {
        ctx.stats.reject();
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Sudoku 主动探测拒绝",
        ));
    }
    let pre = PreBufferedStream::new(stream, recorded);
    let rec = Recording::new(pre);
    match fallback::relay(rec, &prepared.fallbacks, peer, local, ctx, sni, alpn).await {
        Ok(()) => Ok(()),
        Err(_) => {
            ctx.stats.reject();
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Sudoku 主动探测拒绝",
            ))
        }
    }
}
