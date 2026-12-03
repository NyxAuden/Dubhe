//! 顶层后台服务（`services`）实例构造与运行。

#[cfg(any(feature = "vless", feature = "vmess"))]
use std::time::Duration;
#[cfg(any(feature = "nw3", feature = "vless", feature = "vmess"))]
use std::{io, sync::Arc};

use anyhow::Result;
#[cfg(any(feature = "nw3", feature = "vless", feature = "vmess"))]
use tokio_util::sync::CancellationToken;

#[cfg(any(feature = "nw3", feature = "vless", feature = "vmess"))]
use crate::plugin::BoxFuture;
#[cfg(any(feature = "vless", feature = "vmess"))]
use crate::route::ProxyOutbound;
use crate::{
    config::{Config, ServiceSpec},
    forward::Context,
    plugin::ServiceInstance,
};

#[cfg(feature = "nw3")]
struct Nw3EgressInstance {
    tag: String,
    egress: nowhere::Egress,
}

#[cfg(feature = "nw3")]
impl ServiceInstance for Nw3EgressInstance {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn run(
        self: Box<Self>,
        _ctx: Arc<Context>,
        stop: CancellationToken,
        force: CancellationToken,
    ) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(async move {
            tracing::info!(event = "nw3_egress_ready", service = self.tag);
            tokio::select! {
                result = crate::transport::nw3::serve_egress(self.egress, stop) => result,
                _ = force.cancelled() => Ok(()),
            }
        })
    }
}

#[cfg(any(feature = "vless", feature = "vmess"))]
struct ReverseBridgeInstance {
    tag: String,
    proxy: Arc<ProxyOutbound>,
    reconnect: Duration,
}

#[cfg(any(feature = "vless", feature = "vmess"))]
impl ServiceInstance for ReverseBridgeInstance {
    fn tag(&self) -> &str {
        &self.tag
    }

    fn allows_hot_reload(&self) -> bool {
        false
    }

    fn run(
        self: Box<Self>,
        ctx: Arc<Context>,
        stop: CancellationToken,
        force: CancellationToken,
    ) -> BoxFuture<'static, io::Result<()>> {
        Box::pin(async move {
            crate::reverse::bridge_loop(ctx, self.tag, self.proxy, self.reconnect, stop, force)
                .await;
            Ok(())
        })
    }
}

/// 静态检查所有已配置的顶层服务。
pub(super) fn check_services(config: &Config) -> Result<()> {
    #[cfg(feature = "nw3")]
    for (tag, egress) in config.nw3_egress_services() {
        // 端点、密钥与 TLS 选项由 Nowhere 的解析器一次性校验。
        drop(crate::transport::nw3::prepare_egress(tag, egress)?);
    }
    #[cfg(not(feature = "nw3"))]
    if config.nw3_egress_services().next().is_some() {
        anyhow::bail!("当前构建未启用 nw3 功能（编译时需启用 --features nw3）");
    }
    Ok(())
}

/// 构造全部待启动的后台服务实例。
pub(super) fn prepare_services(
    config: &Config,
    ctx: &Context,
) -> Result<Vec<Box<dyn ServiceInstance>>> {
    #[cfg_attr(
        not(any(feature = "nw3", feature = "vless", feature = "vmess")),
        allow(unused_mut)
    )]
    let mut services: Vec<Box<dyn ServiceInstance>> = Vec::with_capacity(config.services.len());
    #[cfg_attr(
        not(any(feature = "nw3", feature = "vless", feature = "vmess")),
        allow(clippy::never_loop)
    )]
    for service in &config.services {
        match &service.spec {
            ServiceSpec::Nw3Egress(egress) => {
                #[cfg(feature = "nw3")]
                {
                    let (tag, prepared) =
                        crate::transport::nw3::prepare_egress(&service.tag, egress)?;
                    services.push(Box::new(Nw3EgressInstance {
                        tag,
                        egress: prepared,
                    }));
                }
                #[cfg(not(feature = "nw3"))]
                {
                    let _ = egress;
                    anyhow::bail!("当前构建未启用 nw3 功能（编译时需启用 --features nw3）");
                }
            }
            ServiceSpec::ReverseBridge(bridge) => {
                #[cfg(any(feature = "vless", feature = "vmess"))]
                {
                    let proxy = ctx
                        .router
                        .proxy_by_tag(&bridge.outbound)
                        .ok_or_else(|| anyhow::anyhow!("反向 Bridge 引用的出站未编译"))?;
                    services.push(Box::new(ReverseBridgeInstance {
                        tag: service.tag.clone(),
                        proxy,
                        reconnect: Duration::from_millis(bridge.reconnect_ms),
                    }));
                }
                #[cfg(not(any(feature = "vless", feature = "vmess")))]
                {
                    let _ = (bridge, ctx);
                    anyhow::bail!("当前构建未启用 vless/vmess 功能，无法使用 reverse_bridge 服务");
                }
            }
        }
    }
    Ok(services)
}
