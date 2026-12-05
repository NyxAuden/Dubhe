//! 可插拔运行时核心 Trait。
//!
//! 隔离内核监听循环、后台服务调度与具体协议/传输实现，为拆分为独立
//! `dubhe-core` / `dubhe-runtime` 与「一协议族一 Crate」奠定稳定边界。

use std::{any::Any, fmt, io, net::SocketAddr, sync::Arc, time::Duration};

use tokio::{net::TcpStream, sync::Semaphore};
use tokio_util::sync::CancellationToken;

pub use dubhe_core::stream::BoxFuture;

use crate::{
    admission::HandshakePermits,
    forward::{Context, OpenStream, SharedContext, Upstream},
    route::ProxyOutbound,
    session::Target,
};

/// 通用内存流协议处理器：供 ShadowTLS detour 等嵌套承载复用明文入站逻辑，
/// 无需在核心运行时维护协议枚举。
#[cfg_attr(not(feature = "shadowtls"), allow(dead_code))]
pub trait StreamHandler: Send + Sync {
    fn serve_stream<'a>(
        &'a self,
        stream: Box<dyn crate::transport::DetourStream>,
        ctx: Arc<Context>,
        handshake: HandshakePermits,
    ) -> BoxFuture<'a, io::Result<()>>;
}

/// 单条 TCP 入站连接交接上下文。
#[cfg_attr(not(feature = "transport-http"), allow(dead_code))]
pub struct TcpConnectionContext {
    pub ctx: Arc<Context>,
    pub peer: SocketAddr,
    pub handshake: HandshakePermits,
    pub grpc_slots: Arc<Semaphore>,
    pub stop: CancellationToken,
    pub force: CancellationToken,
}

/// 协议无关的 TCP 单连接处理器：由各入站/传输工厂构建，自持专属 `Prepared` 状态。
pub trait TcpHandler: Send + Sync {
    fn handle<'a>(
        &'a self,
        stream: TcpStream,
        conn: TcpConnectionContext,
    ) -> BoxFuture<'a, io::Result<()>>;
}

/// 传给各 `InboundInstance::run` 的内核运行上下文。
#[derive(Clone)]
pub struct InboundRunContext {
    pub context: Arc<Context>,
    pub shared: Arc<SharedContext>,
    pub slots: Arc<Semaphore>,
    pub grpc_slots: Arc<Semaphore>,
    pub stop: CancellationToken,
    pub force: CancellationToken,
}

/// 已绑定、待运行的入站实例（涵盖 TCP / UDP / 双栈 / 自定义监听循环）。
pub trait InboundInstance: Send {
    fn tag(&self) -> &str;
    /// 主对外监听地址（用于 `Server::local_addr` 诊断与测试）。
    fn local_addr(&self) -> Option<SocketAddr>;
    /// 是否持有不能跨原地热替换更新的长期 UDP/自定义任务。
    fn blocks_hot_reload(&self) -> bool {
        false
    }
    /// 若该入站可作为 ShadowTLS detour 目标，返回其明文内存流处理器。
    fn as_detour(&self) -> Option<Arc<dyn StreamHandler>> {
        None
    }
    #[cfg(test)]
    #[allow(dead_code)]
    fn handshakes(&self) -> Option<Arc<Semaphore>> {
        None
    }
    /// 启动入站主循环直到 `stop`/`force` 触发。
    fn run(self: Box<Self>, runtime: InboundRunContext) -> BoxFuture<'static, io::Result<()>>;
}

/// 已准备、待运行的顶层后台服务实例（如 `nw3_egress`、`reverse_bridge`）。
pub trait ServiceInstance: Send {
    fn tag(&self) -> &str;
    /// 该服务是否允许配置不变时原地热重载 `Context`。
    fn allows_hot_reload(&self) -> bool {
        true
    }
    /// 启动服务主循环直到 `stop`/`force` 触发。
    fn run(
        self: Box<Self>,
        ctx: Arc<Context>,
        stop: CancellationToken,
        force: CancellationToken,
    ) -> BoxFuture<'static, io::Result<()>>;
}

/// 协议无关的上游代理出站驱动。
///
/// 每个代理出站协议实现自己的驱动结构体，自持专属凭据、连接池与客户端状态；
/// `route::ProxyOutbound` 与 `forward::Context` 不再平铺 20+ 协议专属 `Option`。
pub trait OutboundDriver: fmt::Debug + Send + Sync + Any {
    fn as_any(&self) -> &dyn Any;

    /// 协议是否自行管理外层 TLS（如 ShadowTLS），无需通用 TLS 包装。
    fn manages_own_tls(&self) -> bool {
        false
    }

    /// 是否需要受控 TLS 记录层（如 VLESS Vision）。
    fn uses_controlled_tls(&self) -> bool {
        false
    }

    /// 协议级 ALPN 覆盖（如 Naive H1/H2/H3）。
    fn alpn_override(&self) -> Option<&'static [u8]> {
        None
    }

    /// 建立到 `target` 的上游 TCP 流（自动处理协议专属连接池/QUIC/WG/via）。
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let stream = ctx.dial_proxy_transport(proxy, false).await?;
            self.handshake_prepared(stream, proxy, target).await
        })
    }

    /// 在已建立的底层承载流上完成协议握手（用于 `outbound::connect` 与 `via` 中间跳）。
    fn handshake_prepared<'a>(
        &'a self,
        stream: Upstream,
        proxy: &'a ProxyOutbound,
        target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Upstream>>;

    /// 作为 `via` 链中间跳时的建连钩子（默认先拨上一跳再调用 `handshake_prepared`）。
    fn connect_via_hop<'a>(
        &'a self,
        previous: OpenStream,
        hop: &'a ProxyOutbound,
        target: &'a Target,
        _handshake: Duration,
        _tracker: crate::forward::TaskTracker,
        _stop: CancellationToken,
    ) -> BoxFuture<'a, io::Result<Upstream>> {
        Box::pin(async move {
            let stream = previous().await?;
            self.handshake_prepared(stream, hop, target).await
        })
    }

    /// 打开固定目标的逐目标 UDP 数据报会话（WireGuard / NW3 / Snell / Naive）。
    fn open_datagram_target<'a>(
        &'a self,
        _ctx: &'a Context,
        _proxy: &'a ProxyOutbound,
        _target: &'a Target,
    ) -> BoxFuture<'a, io::Result<Box<dyn crate::transport::tunnel_udp::DatagramSession>>> {
        Box::pin(async {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "不支持的 UDP 中继",
            ))
        })
    }

    /// 关闭空闲连接池资源（热重载替换旧 `Router` 时调用）。
    fn close_pools(&self) {}
}
