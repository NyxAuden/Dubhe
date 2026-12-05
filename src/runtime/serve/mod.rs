//! 已认证入站连接的协议分派与转发。
//!
//! `runtime` 负责监听、握手与资源许可；这里只处理认证成功后的业务流。

use super::*;

mod http;
mod socks5;
#[cfg(feature = "vless")]
mod vless;
#[cfg(any(feature = "vmess", feature = "trojan", feature = "transport-http"))]
mod vmess_trojan;

pub(crate) use http::serve_http;
pub(super) use http::serve_http_tcp;
pub(super) use socks5::{serve_socks5, serve_socks5_detoured, serve_socks5_stream};
#[cfg(feature = "vless")]
pub(super) use vless::{
    serve_controlled_vless, serve_plain_vision_vless, serve_plain_vless_tcp, serve_plain_vless_tls,
    serve_reality_encrypted,
};
#[cfg(feature = "vless")]
pub(crate) use vless::{serve_plain_vless, serve_plain_vless_scoped};
#[cfg(feature = "transport-http")]
pub(super) use vmess_trojan::handle_websocket;
#[cfg(feature = "trojan")]
pub(crate) use vmess_trojan::serve_trojan_connect;
#[cfg(feature = "vmess")]
pub(super) use vmess_trojan::{handle_vmess, handle_vmess_reality};
#[cfg(feature = "trojan")]
pub(super) use vmess_trojan::{serve_trojan_connect_tls, serve_trojan_reality};
#[cfg(feature = "vmess")]
pub(crate) use vmess_trojan::{serve_vmess, serve_vmess_scoped};

// 普通 TLS Vision 与 REALITY 复用同一 VLESS 业务分派，不复制认证或 UDP codec。
/// 反向 Mux portal 隧道的固定路由目标（与 Xray 命令 4 一致）。
#[cfg(any(feature = "vless", feature = "vmess"))]
pub(super) const REVERSE_TARGET: &str = "v1.rvs.cool";

/// 把已认证的反向连接交给对应的 `reverse` 出站 portal。
#[cfg(any(feature = "vless", feature = "vmess"))]
pub(super) fn serve_reverse<S>(
    stream: S,
    inbound: &str,
    user: Option<&str>,
    declared: Option<&str>,
    ctx: Arc<Context>,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // 反向载体也是「新业务」：到期或配额用尽的账户不能再注册隧道，
    // 否则它仍能把 Portal 的流量引到自己这里。
    if !ctx.stats.admit_user(inbound, user) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "账户配额已用尽或已到期",
        ));
    }
    // 优先用 `users[].reverse.tag` 声明的归属（Xray 写法）。
    // 未声明时默认拒绝：否则任何已认证账户只要命中 reverse 路由就能成为
    // Portal 载体。旧行为需在对应 `reverse` 出站显式打开 `route_fallback`。
    let tag = match declared {
        Some(tag) => std::sync::Arc::<str>::from(tag),
        None => {
            let target = Target {
                host: Host::Domain(REVERSE_TARGET.to_owned()),
                port: 0,
            };
            let selected = ctx.router.select_outbound(inbound, Network::Tcp, &target);
            let Some(tag) = selected.reverse else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "反向 Mux 连接未命中 reverse 出站",
                ));
            };
            if !ctx.reverse().allows_route_fallback(&tag) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "该账户未声明 reverse.tag，不能建立反向隧道",
                ));
            }
            tag
        }
    };
    ctx.reverse().attach(&tag, stream, &ctx)
}
