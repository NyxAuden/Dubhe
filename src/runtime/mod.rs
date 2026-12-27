#[cfg(feature = "wireguard")]
use std::pin::Pin;
use std::{collections::HashMap, future::Future, io, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Result;
#[cfg(feature = "wireguard")]
use ipnet::IpNet;
use tokio::{
    io::AsyncReadExt as _,
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
#[cfg(feature = "transport-kcp")]
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

#[cfg(any(feature = "vless", feature = "vmess"))]
use crate::forward::Lease;
#[cfg(feature = "shadowsocks")]
use crate::protocol::shadowsocks;
#[cfg(feature = "snell")]
use crate::protocol::snell;
#[cfg(feature = "trojan")]
use crate::protocol::trojan;
#[cfg(feature = "vless")]
use crate::protocol::vless;
#[cfg(feature = "vmess")]
use crate::protocol::vmess;
#[cfg(any(feature = "vless", feature = "vmess"))]
use crate::session::{Host, Network, Target};
use crate::{
    config::{Config, Inbound, InboundSpec, InboundTransport},
    forward::{self, Context},
    plugin::InboundInstance as _,
    protocol::{http, socks5},
    session::Command,
    telemetry::{Gauge, Stats},
    tls, transport, udp,
};

mod accept;
mod bind;
mod bind_tcp;
mod bind_udp;
mod check;

/// 该 NW3 入口是否应改走内部 relay，返回其地址字符串。
///
/// 只有 `out=direct` 才改写：`egress` 与用户显式配置的 SOCKS 上游必须保持
/// 原样，否则同进程里的 Egress Portal 会被指向回环，出口语义被改。
#[cfg(feature = "nw3")]
fn nw3_relay_for(
    out: &crate::config::Nw3Out,
    tag: &str,
    addresses: &HashMap<String, SocketAddr>,
    auth: &HashMap<String, (String, String)>,
) -> Option<String> {
    if !matches!(out, crate::config::Nw3Out::Direct) {
        return None;
    }
    let key = format!("{NW3_RELAY_PREFIX}{tag}");
    let address = addresses.get(&key)?;
    // 内部 relay 只供本进程使用：带随机凭据，避免同机其它进程直接借用。
    let (user, password) = auth.get(&key)?;
    Some(format!("{user}:{password}@{address}"))
}

/// 生成内部 relay 的随机凭据；十六进制，无需 URL 转义。
#[cfg(feature = "nw3")]
fn relay_credential(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    aws_lc_rs::rand::fill(&mut buffer).expect("系统随机源不可用");
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// 为 NW3 注入的内部入口 tag。它不会出现在配置、导出或热重载指纹里。
/// 内部 relay 的监听地址表键前缀。真实 tag 沿用它所属 NW3 入口的 tag，
/// 否则 `route.rules[].inbounds: ["nw3-in"]` 匹配不到经 relay 的流量。
pub(crate) const NW3_RELAY_PREFIX: &str = "__nw3_relay:";

pub(crate) use accept::{ACCEPT_BACKOFF, recoverable_accept_error};
pub(crate) fn bind_api_listener(address: SocketAddr) -> io::Result<TcpListener> {
    listener::bind_tcp_listener(address, false)
}
mod inbounds;
mod listener;
mod proxy_protocol;
mod reload;
mod serve;
mod services;
#[cfg(feature = "wireguard")]
mod wireguard;
use accept::*;
use inbounds::*;
use listener::*;
pub use reload::HotReloadHandle;
pub(crate) use serve::*;
#[cfg(feature = "wireguard")]
use wireguard::*;

#[cfg(all(
    test,
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "shadowsocks",
    feature = "transport-http"
))]
#[path = "../runtime_tests.rs"]
mod tests;

#[cfg(all(
    test,
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "transport-http"
))]
#[path = "../runtime_reality_tests.rs"]
mod reality_tests;

#[cfg(all(
    test,
    feature = "vless",
    feature = "vmess",
    feature = "trojan",
    feature = "shadowsocks",
    feature = "transport-http"
))]
#[path = "../runtime_websocket_tests.rs"]
mod websocket_tests;

/// 构造 VMess 协议状态；非 VMess 入站返回 `None`。
#[cfg(feature = "vmess")]
fn prepare_vmess(
    inbound: &Inbound,
    replay: Arc<vmess::replay::ReplayPool>,
) -> Result<Option<Arc<vmess::Prepared>>> {
    let InboundSpec::Vmess(vmess) = &inbound.spec else {
        return Ok(None);
    };
    let is_quic = matches!(inbound.transport, Some(InboundTransport::Quic(_)));
    Ok(Some(Arc::new(vmess::Prepared::new(
        &vmess.users,
        replay,
        vmess::Policy {
            xudp: vmess.xudp,
            packetaddr: vmess.packetaddr,
            allow_insecure_body: !is_quic && vmess.allow_insecure_body,
            allow_authenticated_length: vmess.allow_authenticated_length,
        },
    )?)))
}

pub struct Server {
    /// 全部已绑定入站实例（TCP / UDP / QUIC / KCP / WireGuard / NW3 Portal）。
    inbounds: Vec<Box<dyn crate::plugin::InboundInstance>>,
    /// 顶层后台服务（如 `nw3_egress`、`reverse_bridge`），统一通过 `ServiceInstance` 驱动。
    services: Vec<Box<dyn crate::plugin::ServiceInstance>>,
    /// 管理/统计 API 监听；与代理业务监听分开计量。
    api: Option<(TcpListener, crate::config::ApiConfig)>,
    api_address: Option<SocketAddr>,
    context: Arc<Context>,
    shared: Arc<crate::forward::SharedContext>,
    probe_stop: Arc<std::sync::Mutex<CancellationToken>>,
    /// 探测任务的实例级根令牌：每一代用 `child_token()`，停机取消根。
    probe_root: CancellationToken,
    addresses: HashMap<String, SocketAddr>,
    cert_reloads: tls::ReloadHandle,
    ech_slots: Arc<Vec<(String, Arc<rustls::server::ech::ServerEchConfig>)>>,
    reload_fingerprint: Option<serde_json::Value>,
    blocks_hot_reload: bool,
    /// 配置应用状态；只由 CLI 重载协调器写入。库调用者默认 `None`，
    /// 此时 `/status` 返回 `503 apply_status_unavailable`，不给假版本号。
    apply: Option<Arc<crate::apply::ApplyState>>,
    /// 监听任务全部 spawn 且 `apply.commit_pending()` 执行完毕后的事件驱动就绪通知。
    ready: Option<tokio::sync::oneshot::Sender<()>>,
}

/// 仅影响监听器生命周期的配置子集；用于判断能否热替换 `Context`。
///
/// 多用户协议的 `users` 列表允许零停机热更新（删人与轮换凭据会立即断开对应会话），
/// 因此在构造结构指纹前将其归一化；但在匿名/单密钥与多用户模式之间切换时仍保留
/// 模式标记以走完整重建，避免权限边界漂移。
fn reload_fingerprint(config: &Config) -> Option<serde_json::Value> {
    let mut normalized: Vec<serde_json::Value> = Vec::with_capacity(config.inbounds.len());
    for inbound in &config.inbounds {
        let mut clone = inbound.clone();
        // 已开启 ECH 的入站允许零断连内存热轮换密钥；启用/停用 ECH 仍触发重建。
        if let Some(crate::config::InboundSecurity::Tls(tls)) = &mut clone.security
            && let Some(ech) = &mut tls.ech
        {
            ech.config = "__ech_hot_slot__".to_owned();
            ech.private_key.clear();
            ech.previous_keys.clear();
        }
        let mode_flag: Option<bool> = match &mut clone.spec {
            InboundSpec::Socks5(s) => {
                let has_users = !s.users.is_empty();
                s.users.clear();
                Some(has_users)
            }
            InboundSpec::Http(h) => {
                let has_users = !h.users.is_empty();
                h.users.clear();
                Some(has_users)
            }
            InboundSpec::Mixed(m) => {
                let has_users = !m.users.is_empty();
                m.users.clear();
                Some(has_users)
            }
            InboundSpec::Vless(v) => {
                // 若有用户带有 reverse.tag，保留其标记集合以便反向隧道变化时走重建。
                let has_reverse = v.users.iter().any(|u| u.reverse_tag().is_some());
                v.users.clear();
                Some(has_reverse)
            }
            InboundSpec::Trojan(t) => {
                t.users.clear();
                None
            }
            InboundSpec::Vmess(vm) => {
                vm.users.clear();
                None
            }
            InboundSpec::Shadowsocks(ss) => {
                let has_users = ss.users.is_some();
                if let Some(users) = &mut ss.users {
                    users.clear();
                }
                Some(has_users)
            }
            InboundSpec::Snell(s) => {
                let has_users = !s.users.is_empty();
                s.users.clear();
                Some(has_users)
            }
            InboundSpec::Hysteria2(h) => {
                h.users.clear();
                None
            }
            InboundSpec::Tuic(t) => {
                t.users.clear();
                None
            }
            InboundSpec::AnyTls(a) => {
                a.users.clear();
                None
            }
            InboundSpec::Naive(n) => {
                n.users.clear();
                None
            }
            InboundSpec::TrustTunnel(tt) => {
                tt.users.clear();
                None
            }
            InboundSpec::Sudoku(s) => {
                s.users.clear();
                None
            }
            InboundSpec::ShadowTls(s) => {
                s.users.clear();
                None
            }
            InboundSpec::DokodemoDoor(_) | InboundSpec::Wireguard(_) | InboundSpec::Nw3(_) => None,
        };
        normalized.push(serde_json::to_value((&clone, mode_flag)).ok()?);
    }
    serde_json::to_value((normalized, &config.limits, &config.api, &config.services)).ok()
}

impl Server {
    /// 证书轮换句柄；`run` 会消费 `Server`，因此必须在启动前取得。
    ///
    /// 仅覆盖 TCP/TLS 入口；QUIC、mKCP、REALITY 与 ShadowTLS 的证书仍需
    /// 通过完整重启更新。
    pub fn reload_handle(&self) -> tls::ReloadHandle {
        self.cert_reloads.clone()
    }

    /// 零停机热重载句柄；仅在入口、limits、API 与后台服务配置未变化且不含
    /// 不可热重载的入站/服务（如 NW3 Portal / Dokodemo UDP）时生效，否则返回
    /// `false` 由调用方走完整重启。
    pub fn hot_reload_handle(&self) -> HotReloadHandle {
        HotReloadHandle {
            shared: self.shared.clone(),
            probe_stop: self.probe_stop.clone(),
            probe_root: self.probe_root.clone(),
            ech_slots: self.ech_slots.clone(),
            fingerprint: self.reload_fingerprint.clone(),
            blocks_hot_reload: self.blocks_hot_reload,
        }
    }

    /// 附加配置应用状态句柄。只由 CLI 重载协调器调用；重建与回退都必须
    /// 复用同一个 `Arc`，否则面板会看到 `instance_id` 变化而无法确认。
    pub fn with_apply_state(mut self, apply: Arc<crate::apply::ApplyState>) -> Self {
        self.apply = Some(apply);
        self
    }

    /// 注册一次性就绪通知：在所有监听任务已启动且 `apply.commit_pending()` 完成后触发。
    pub fn with_ready_signal(mut self, ready: tokio::sync::oneshot::Sender<()>) -> Self {
        self.ready = Some(ready);
        self
    }

    pub(crate) fn connections(&self) -> Arc<crate::connections::Registry> {
        self.context.connections.clone()
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(super) fn handshakes(&self, index: usize) -> Arc<Semaphore> {
        self.inbounds[index]
            .handshakes()
            .expect("测试入口应为 TCP 入站")
    }

    pub fn local_addr(&self, tag: &str) -> Option<SocketAddr> {
        self.addresses.get(tag).copied()
    }

    /// 管理/统计 API 的实际监听地址；未配置时为 `None`。
    pub fn api_addr(&self) -> Option<SocketAddr> {
        self.api_address
    }

    pub fn stats(&self) -> Arc<Stats> {
        self.context.stats.clone()
    }

    pub async fn run(self, stop: CancellationToken) -> Result<()> {
        // 不让新增监听器 driver 扩大调用方（例如 join!）的内联状态机。
        Box::pin(self.run_with_tasks(stop, JoinSet::new())).await
    }

    async fn run_with_tasks(
        self,
        stop: CancellationToken,
        mut tasks: JoinSet<io::Result<()>>,
    ) -> Result<()> {
        self.shared.replace(self.context.clone());
        let slots = Arc::new(Semaphore::new(self.context.limits.max_connections));
        let grpc_slots = Arc::new(Semaphore::new(self.context.limits.max_grpc_streams));
        let force = CancellationToken::new();
        let probe_token = crate::sync::locked(&self.probe_stop).clone();
        self.context.spawn_urltest_probes(probe_token.clone());
        let run_ctx = crate::plugin::InboundRunContext {
            context: self.context.clone(),
            shared: self.shared.clone(),
            slots,
            grpc_slots,
            stop: stop.clone(),
            force: force.clone(),
        };
        let mut failure = None;
        let mut early_exit = false;
        for service in self.services {
            tracing::debug!(event = "service_starting", service = service.tag());
            tasks.spawn(service.run(self.context.clone(), stop.clone(), force.clone()));
        }
        if let Some((listener, api)) = self.api {
            // 先同步确认 API token 可读取，避免在异步任务首次 poll 前误发 ready。
            if let Err(error) = api.load_token() {
                failure = Some(anyhow::anyhow!("API token 加载失败: {error}"));
            } else {
                tasks.spawn(crate::admin::serve(
                    listener,
                    api,
                    self.context.stats.clone(),
                    self.context.connections.clone(),
                    self.apply.clone(),
                    stop.clone(),
                    force.clone(),
                ));
            }
        }
        let inbounds = self.inbounds;
        if failure.is_none() {
            for inbound in inbounds {
                tracing::debug!(
                    event = "inbound_starting",
                    inbound = inbound.tag(),
                    address = ?inbound.local_addr()
                );
                tasks.spawn(inbound.run(run_ctx.clone()));
            }
            // 让刚 spawn 的服务/API/入站任务完成首次 poll，捕获启动即失败的情况。
            tokio::task::yield_now().await;
            if let Some(result) = tasks.try_join_next() {
                early_exit = true;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        failure = Some(anyhow::anyhow!("监听任务失败: {:?}", error.kind()));
                    }
                    Err(_) => {
                        failure = Some(anyhow::anyhow!("监听任务异常退出"));
                    }
                }
            }
        } else {
            drop(inbounds);
        }
        let ready_to_run = failure.is_none() && !early_exit && !stop.is_cancelled();
        if ready_to_run {
            tracing::info!(event = "ready", listeners = self.addresses.len());
            // 启动就绪才提交待定终态：把「取得 socket」报成「已启动」会让面板
            // 在真正可用之前就确认成功。
            if let Some(apply) = &self.apply {
                apply.commit_pending();
            }
            if let Some(ready) = self.ready {
                let _ = ready.send(());
            }
            let mut tick =
                tokio::time::interval(Duration::from_millis(self.context.limits.stats_interval_ms));
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    result = tasks.join_next(), if !tasks.is_empty() => {
                        match result {
                            Some(Ok(Ok(()))) => {},
                            Some(Ok(Err(error))) => failure = Some(anyhow::anyhow!("监听任务失败: {:?}", error.kind())),
                            Some(Err(_)) => failure = Some(anyhow::anyhow!("监听任务异常退出")),
                            None => {},
                        }
                        stop.cancel();
                        break;
                    }
                    _ = tick.tick() => {
                        let snapshot = self.context.stats.snapshot();
                        tracing::info!(event="stats", connections=snapshot.connections,tcp_flows=snapshot.tcp_flows,udp_associations=snapshot.udp_associations,grpc_streams=snapshot.grpc_streams,xhttp_sessions=snapshot.xhttp_sessions,uplink=snapshot.uplink,downlink=snapshot.downlink,dropped=snapshot.dropped,rejected=snapshot.rejected);
                    }
                }
            }
        } else {
            // 未真正就绪：丢弃 ready sender，让接收端立即收到 Err(RecvError)。
            drop(self.ready);
        }
        stop.cancel();
        let drained = timeout(
            Duration::from_millis(self.context.limits.shutdown_timeout_ms),
            async {
                while let Some(result) = tasks.join_next().await {
                    if !matches!(result, Ok(Ok(()))) {
                        // 只在没有更早的错误时记录：否则真正的根因（例如
                        // `accept()` 的 EMFILE）会被这条笼统信息覆盖掉。
                        failure.get_or_insert_with(|| anyhow::anyhow!("停止监听任务失败"));
                    }
                }
            },
        )
        .await
        .is_ok();
        let forced = if drained {
            0
        } else {
            self.context.stats.snapshot().connections
        };
        force.cancel();
        // 取消根令牌：热重载可能已经换过几代，启动时那份不是当前任务。
        self.probe_root.cancel();
        while let Some(result) = tasks.join_next().await {
            if !matches!(result, Ok(Ok(()))) {
                failure.get_or_insert_with(|| anyhow::anyhow!("停止监听任务失败"));
            }
        }
        // GlobalID 宽限期关联属于本实例，停机时必须主动释放，否则其映射
        // 任务会阻塞下面的子任务等待，最长可达宽限期。
        #[cfg(any(feature = "vless", feature = "vmess"))]
        crate::mux::release_instance(&self.context);
        // 关闭当前及热重载后的出站池与驱动（WireGuard/QUIC/Hysteria2/TUIC 等），
        // 并清空 `self.shared`，避免热重载引用悬挂导致停机后出站驱动无法退出。
        if let Some(current) = self.shared.take() {
            current.router.close_outbound_pools();
            current.outbound_stop.cancel();
        }
        self.context.router.close_outbound_pools();
        self.context.outbound_stop.cancel();
        // 反向 Portal 的载体任务不依赖出站池：单独唤醒它们，否则 Bridge
        // 仍在线时读任务会一直等下一帧，停机挂在这里。
        self.context.shutdown.cancel();
        self.context.user_sessions.cancel_all();
        // 父任务取消会触发 UDP JoinSet 析构；等待追踪器确认子任务真正释放资源。
        self.context.children.close();
        self.context.children.wait().await;
        tracing::info!(event = "stopped", forced_connections = forced);
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod ready_barrier_tests {
    use super::*;
    use crate::apply::{ApplyMode, ApplyResult, ApplyState};

    #[tokio::test]
    async fn immediate_startup_failure_drops_ready_without_committing_apply() {
        let json = serde_json::json!({
            "version": 2,
            "inbounds": [
                {"type": "socks5", "tag": "socks", "listen": "127.0.0.1:0"}
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"},
            "dns": {"servers": ["127.0.0.1:53"]}
        });
        let config = Config::from_json(&json.to_string()).expect("测试配置应有效");
        let apply = ApplyState::new(None);
        let attempt = apply.begin();
        apply.stage_commit(attempt, ApplyMode::Rebind, ApplyResult::Applied, None, None);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let server = Server::bind(config)
            .await
            .expect("绑定测试 Server 应成功")
            .with_apply_state(apply.clone())
            .with_ready_signal(ready_tx);
        let stop = CancellationToken::new();
        let observed_stop = stop.clone();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move { Err(io::Error::other("startup-boom")) });

        let (result, ready) = tokio::join!(server.run_with_tasks(stop, tasks), ready_rx);
        assert!(result.is_err(), "启动即失败必须返回 Err");
        assert!(ready.is_err(), "启动即失败必须丢弃 ready_tx 而不误发 ready");
        assert!(observed_stop.is_cancelled(), "启动即失败必须触发停机令牌");
        assert!(apply.has_staged(), "未真正就绪时不得提交 staged 终态");
        assert_eq!(apply.snapshot().active_revision, 1);
    }
}

#[cfg(all(test, feature = "nw3"))]
mod nw3_relay_tests {
    use super::*;
    use crate::config::Nw3Out;

    fn addresses(tag: &str) -> HashMap<String, SocketAddr> {
        let mut map = HashMap::new();
        map.insert(
            format!("{NW3_RELAY_PREFIX}{tag}"),
            "127.0.0.1:12345".parse().unwrap(),
        );
        map
    }

    fn auth(tag: &str) -> HashMap<String, (String, String)> {
        HashMap::from([(
            format!("{NW3_RELAY_PREFIX}{tag}"),
            ("user".to_owned(), "pass".to_owned()),
        )])
    }

    /// `out=direct` 必须改走内部 relay：否则 NW3 流量绕过 route/limits/stats。
    #[test]
    fn direct_uses_the_internal_relay() {
        let relay = nw3_relay_for(
            &Nw3Out::Direct,
            "nw3-in",
            &addresses("nw3-in"),
            &auth("nw3-in"),
        );
        // 内部 relay 带随机凭据，地址相同但必须带 user:pass。
        assert_eq!(relay.as_deref(), Some("user:pass@127.0.0.1:12345"));
    }

    /// `out=egress` 与显式 SOCKS 上游**不得**被改写。
    ///
    /// 早期实现无条件覆盖，同进程里两种 Portal 并存时，`egress` 那个也会被
    /// 指向回环 SOCKS——出口语义被改，且所有 Portal 共用同一地址。
    #[test]
    fn egress_and_explicit_socks_keep_their_out() {
        let all = addresses("nw3-in");
        let auth = auth("nw3-in");
        assert!(nw3_relay_for(&Nw3Out::Egress, "nw3-in", &all, &auth).is_none());
        assert!(
            nw3_relay_for(
                &Nw3Out::Socks("10.0.0.1:1080".into()),
                "nw3-in",
                &all,
                &auth
            )
            .is_none()
        );
    }

    /// relay 只按自己的 tag 取地址：两个 direct Portal 不互相串用。
    #[test]
    fn relays_are_per_inbound_tag() {
        let mut all = addresses("first");
        all.insert(
            format!("{NW3_RELAY_PREFIX}second"),
            "127.0.0.1:23456".parse().unwrap(),
        );
        let auth = HashMap::from([
            (
                format!("{NW3_RELAY_PREFIX}first"),
                ("u1".to_owned(), "p1".to_owned()),
            ),
            (
                format!("{NW3_RELAY_PREFIX}second"),
                ("u2".to_owned(), "p2".to_owned()),
            ),
        ]);
        assert_eq!(
            nw3_relay_for(&Nw3Out::Direct, "first", &all, &auth).as_deref(),
            Some("u1:p1@127.0.0.1:12345")
        );
        assert_eq!(
            nw3_relay_for(&Nw3Out::Direct, "second", &all, &auth).as_deref(),
            Some("u2:p2@127.0.0.1:23456")
        );
        // 没有对应 relay 的 tag 返回 None，而不是借用别人的地址。
        assert!(nw3_relay_for(&Nw3Out::Direct, "third", &all, &auth).is_none());
    }
}
