//! Unix 主进程 SIGHUP 重载状态机（TLS 轮换、热替换、SO_REUSEPORT 重叠重绑与串行重绑）。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use dubhe::apply::{ApplyErrorCode, ApplyMode, ApplyResult, ApplyState, AttemptId};
use dubhe::runtime::HotReloadHandle;
use dubhe::telemetry::Stats;
use dubhe::tls::ReloadHandle;
use dubhe::{AdminBinding, Config, PersistentAdmin, Server};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// 配置内容比较结果：单次 `serde_json::to_value` 同时判定完全一致与业务一致（忽略 `deployment_id`）。
struct ConfigComparison {
    same_full: bool,
    same_business: bool,
}

fn compare_configs(left: &Config, right: &Config) -> ConfigComparison {
    let (Ok(mut left), Ok(mut right)) = (serde_json::to_value(left), serde_json::to_value(right))
    else {
        return ConfigComparison {
            same_full: false,
            same_business: false,
        };
    };
    if left == right {
        return ConfigComparison {
            same_full: true,
            same_business: true,
        };
    }
    if let Some(object) = left.as_object_mut() {
        object.remove("deployment_id");
    }
    if let Some(object) = right.as_object_mut() {
        object.remove("deployment_id");
    }
    ConfigComparison {
        same_full: false,
        same_business: left == right,
    }
}

/// 读取重载候选，区分「读不到」与「配置无效」——两者要给面板不同的错误码，
/// 不能都归成一次普通失败。
enum Candidate {
    Unreadable,
    Invalid,
    // `Config` 很大，装箱避免把枚举体撑到配置大小。
    Valid(Box<Config>),
}

fn read_candidate(path: &PathBuf) -> Candidate {
    match std::fs::read_to_string(path) {
        Err(_) => Candidate::Unreadable,
        Ok(input) => match Config::from_json(&input) {
            Ok(config) => Candidate::Valid(Box::new(config)),
            Err(_) => Candidate::Invalid,
        },
    }
}

/// 是否允许在 Linux 上使用 `SO_REUSEPORT` 先绑新实例、就绪后再停旧实例（零窗口切换）。
///
/// 下列情形自动回落到安全串行「先停旧再绑新」：
/// - 非 Linux 平台（BSD/macOS 的 UDP `SO_REUSEPORT` 路由语义与 Linux 不一致）；
/// - 任一入站使用 `:0` 随机端口（新旧端口不重合，无法重叠交接）；
/// - 任一 NW3 Portal 与新/旧监听地址存在同端口冲突（vendored `nowhere` 套接字未设 `SO_REUSEPORT`）；
/// - 新/旧 `api.listen` 与对方业务入站存在同端口交叉占用。
fn can_overlap_rebind(old: &Config, new: &Config) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (old, new);
        false
    }
    #[cfg(target_os = "linux")]
    {
        if old
            .inbounds
            .iter()
            .any(|inbound| inbound.listen.port() == 0)
            || new
                .inbounds
                .iter()
                .any(|inbound| inbound.listen.port() == 0)
        {
            return false;
        }
        let nw3_clash = old.inbounds.iter().any(|old_in| {
            matches!(old_in.spec, dubhe::config::InboundSpec::Nw3(_))
                && new
                    .inbounds
                    .iter()
                    .any(|new_in| new_in.listen == old_in.listen)
        }) || new.inbounds.iter().any(|new_in| {
            matches!(new_in.spec, dubhe::config::InboundSpec::Nw3(_))
                && old
                    .inbounds
                    .iter()
                    .any(|old_in| old_in.listen == new_in.listen)
        });
        if nw3_clash {
            return false;
        }
        let old_api_clash = old.api.as_ref().is_some_and(|api| {
            new.inbounds
                .iter()
                .any(|inbound| inbound.listen == api.listen)
        });
        let new_api_clash = new.api.as_ref().is_some_and(|api| {
            old.inbounds
                .iter()
                .any(|inbound| inbound.listen == api.listen)
        });
        !old_api_clash && !new_api_clash
    }
}

enum PendingApi {
    Reuse(String),
    New {
        listen: std::net::SocketAddr,
        listener: tokio::net::TcpListener,
        token: String,
    },
    Disable,
}

fn prepare_api_transition(
    current: Option<&PersistentAdmin>,
    next_api: Option<&dubhe::config::ApiConfig>,
) -> Result<PendingApi> {
    match (current, next_api) {
        (Some(admin), Some(api)) if admin.listen() == api.listen => {
            let token = api
                .load_token()
                .map_err(|error| anyhow::anyhow!("API token 加载失败: {error}"))?;
            Ok(PendingApi::Reuse(token))
        }
        (_, Some(api)) => {
            let (listener, token) = PersistentAdmin::prepare(api)?;
            Ok(PendingApi::New {
                listen: api.listen,
                listener,
                token,
            })
        }
        (_, None) => Ok(PendingApi::Disable),
    }
}

async fn commit_api_transition(
    admin: &mut Option<PersistentAdmin>,
    pending: PendingApi,
    binding: AdminBinding,
    apply: &Arc<ApplyState>,
) -> Result<()> {
    match pending {
        PendingApi::Reuse(token) => {
            if let Some(existing) = admin.as_ref() {
                existing.attach(binding, Some(token));
            }
        }
        PendingApi::New {
            listen,
            listener,
            token,
        } => {
            let next_admin = PersistentAdmin::start_prepared(
                listen,
                listener,
                token,
                binding,
                Some(apply.clone()),
            )?;
            if let Some(old) = admin.replace(next_admin) {
                old.shutdown().await;
            }
        }
        PendingApi::Disable => {
            if let Some(old) = admin.take() {
                old.shutdown().await;
            }
        }
    }
    Ok(())
}

enum ReloadOutcome {
    Continue,
    Exit,
    /// 新监听任务在等待 ready 期间已自行退出，外层直接返回其结果。
    Return(Result<()>),
}

struct ReloadState {
    path: PathBuf,
    config: Config,
    use_reuse_port: bool,
    stop: CancellationToken,
    apply: Arc<ApplyState>,
    persistent_admin: Option<PersistentAdmin>,
    reload: ReloadHandle,
    hot: HotReloadHandle,
    current_stats: Arc<Stats>,
    running: JoinHandle<Result<()>>,
    draining: Option<JoinHandle<Result<()>>>,
}

pub(crate) async fn run(path: PathBuf, config: Config) -> Result<()> {
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    // SIGHUP：
    // - 配置未变：仅原地轮换 TCP/TLS 证书；
    // - 路由/DNS/嗅探/多用户变更：零停机热替换 `Context` 并即时断开被删/轮换用户的活跃会话；
    // - 结构性入站变更：Linux 上借助 `SO_REUSEPORT` 先绑新实例、就绪后再排空旧实例（零停机窗口，
    //   候选绑定失败时旧实例完全不受影响）；非 Linux 或存在 `:0`/NW3 约束时走安全先停后绑。
    let mut hangup = signal(SignalKind::hangup())?;
    let use_reuse_port = cfg!(target_os = "linux");
    let stop = CancellationToken::new();
    // 状态句柄属于进程，不属于某个 Server 实例：重建与回退必须复用同一个
    // Arc，否则面板看到的 `instance_id` 会变，无法确认是自己那次提交。
    let apply = ApplyState::new(config.deployment_id.clone());
    let server = Server::bind_without_api(config.clone(), use_reuse_port)
        .await?
        .with_apply_state(apply.clone());
    let persistent_admin = match &config.api {
        Some(api) => Some(PersistentAdmin::start(api, &server, Some(apply.clone()))?),
        None => None,
    };
    let mut state = ReloadState {
        path,
        config,
        use_reuse_port,
        stop: stop.clone(),
        apply,
        persistent_admin,
        reload: server.reload_handle(),
        hot: server.hot_reload_handle(),
        current_stats: server.stats(),
        running: tokio::spawn(server.run(stop)),
        draining: None,
    };
    loop {
        tokio::select! {
            result = &mut state.running => {
                if let Some(old) = state.draining.take() {
                    let _ = old.await;
                }
                if let Some(admin) = state.persistent_admin.take() {
                    admin.shutdown().await;
                }
                return result.map_err(|error| anyhow::anyhow!("服务端任务异常退出: {error}"))?;
            }
            drained = async {
                match &mut state.draining {
                    Some(handle) => Some(handle.await),
                    None => std::future::pending().await,
                }
            } => {
                state.draining = None;
                if let Some(Ok(Err(error))) = drained {
                    tracing::error!(event = "reload_drain", reason = %error);
                }
            }
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
            _ = hangup.recv() => {
                match handle_hangup(&mut state, &mut interrupt, &mut terminate).await? {
                    ReloadOutcome::Continue => {}
                    ReloadOutcome::Exit => break,
                    ReloadOutcome::Return(result) => return result,
                }
            }
        }
    }
    drain_on_exit(state, &mut interrupt, &mut terminate).await
}

async fn handle_hangup(
    state: &mut ReloadState,
    interrupt: &mut Signal,
    terminate: &mut Signal,
) -> Result<ReloadOutcome> {
    let attempt = state.apply.begin();
    // 磁盘读取、配置校验、路由/Geo 编译与证书轮换全部放入阻塞线程池，
    // 避免 SIGHUP 卡住 Tokio 数据面工作线程。
    let candidate_path = state.path.clone();
    let candidate = match tokio::task::spawn_blocking(move || read_candidate(&candidate_path)).await
    {
        Ok(candidate) => candidate,
        Err(_) => Candidate::Unreadable,
    };
    let new_config = match candidate {
        Candidate::Valid(config) => *config,
        Candidate::Unreadable => {
            tracing::error!(event = "reload", reason = "配置文件不可读取");
            state.apply.finish(
                attempt,
                ApplyMode::Validate,
                ApplyResult::Rejected,
                Some(ApplyErrorCode::ConfigUnreadable),
                None,
            );
            return Ok(ReloadOutcome::Continue);
        }
        Candidate::Invalid => {
            tracing::error!(event = "reload", reason = "配置无效");
            state.apply.finish(
                attempt,
                ApplyMode::Validate,
                ApplyResult::Rejected,
                Some(ApplyErrorCode::ConfigInvalid),
                None,
            );
            return Ok(ReloadOutcome::Continue);
        }
    };
    state
        .apply
        .set_candidate(attempt, new_config.deployment_id.clone());

    let cmp = compare_configs(&state.config, &new_config);
    // 复用当前标签却改了业务内容：拒绝，否则一个标签会指向两份配置。
    if new_config.deployment_id.is_some()
        && new_config.deployment_id == state.config.deployment_id
        && !cmp.same_business
    {
        tracing::error!(event = "reload", reason = "deployment_id 被复用");
        state.apply.finish(
            attempt,
            ApplyMode::Validate,
            ApplyResult::Rejected,
            Some(ApplyErrorCode::DeploymentIdReused),
            None,
        );
        return Ok(ReloadOutcome::Continue);
    }
    if cmp.same_full {
        reload_tls_only(state, attempt).await;
        return Ok(ReloadOutcome::Continue);
    }
    if cmp.same_business {
        reload_metadata_only(state, attempt, new_config).await;
        return Ok(ReloadOutcome::Continue);
    }
    if !try_hot_reload(state, attempt, &new_config).await {
        return Ok(ReloadOutcome::Continue);
    }
    // 需要重建：不是失败，也不是成功，先标记重绑进行中。
    state.apply.set_mode(attempt, ApplyMode::Rebind);
    if matches!(
        drain_existing_slot(state, interrupt, terminate).await,
        ReloadOutcome::Exit
    ) {
        return Ok(ReloadOutcome::Exit);
    }
    if can_overlap_rebind(&state.config, &new_config) {
        try_overlap_rebind(state, attempt, new_config, interrupt, terminate).await
    } else {
        run_serial_rebind(state, attempt, new_config, interrupt, terminate).await
    }
}

async fn reload_tls_only(state: &ReloadState, attempt: AttemptId) {
    let reload_handle = state.reload.clone();
    let outcome = tokio::task::spawn_blocking(move || reload_handle.reload())
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("证书轮换任务异常")));
    match &outcome {
        Ok(count) if *count > 0 => {
            tracing::info!(event = "reload_tls", inbounds = count);
            // 单纯轮换证书不推进配置代数。
            state
                .apply
                .finish(attempt, ApplyMode::Tls, ApplyResult::Applied, None, None);
        }
        Ok(_) => {
            tracing::info!(event = "reload_tls", inbounds = 0);
            state
                .apply
                .finish(attempt, ApplyMode::Tls, ApplyResult::Noop, None, None);
        }
        Err(error) => {
            tracing::error!(event = "reload_tls", reason = %error);
            state.apply.finish(
                attempt,
                ApplyMode::Tls,
                ApplyResult::Rejected,
                Some(ApplyErrorCode::TlsReloadFailed),
                None,
            );
        }
    }
}

async fn reload_metadata_only(state: &mut ReloadState, attempt: AttemptId, new_config: Config) {
    // 只换了部署标签：同步尝试轮换证书，接受标签并推进一代，不做无谓的重绑定。
    let reload_handle = state.reload.clone();
    let cert_outcome = tokio::task::spawn_blocking(move || reload_handle.reload())
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("证书轮换任务异常")));
    if let Err(error) = cert_outcome {
        tracing::error!(event = "reload_tls", reason = %error);
        state.apply.finish(
            attempt,
            ApplyMode::Metadata,
            ApplyResult::Rejected,
            Some(ApplyErrorCode::TlsReloadFailed),
            None,
        );
        return;
    }
    state.config = new_config;
    tracing::info!(event = "reload_metadata");
    state.apply.finish(
        attempt,
        ApplyMode::Metadata,
        ApplyResult::Applied,
        None,
        state.config.deployment_id.clone(),
    );
}

/// 校验并尝试热替换；返回 `true` 表示校验通过且需要进入重绑阶段，返回 `false` 表示已处理完毕。
async fn try_hot_reload(state: &mut ReloadState, attempt: AttemptId, new_config: &Config) -> bool {
    // 先在阻塞线程池执行静态/资源校验（不重复编译 Router），若可热替换则直接编译一次。
    let check_cfg = new_config.clone();
    let checked = tokio::task::spawn_blocking(move || Server::check_without_router(&check_cfg))
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("配置校验任务异常")));
    if let Err(error) = checked {
        tracing::error!(event = "reload", reason = %error);
        state.apply.finish(
            attempt,
            ApplyMode::Validate,
            ApplyResult::Rejected,
            Some(ApplyErrorCode::ConfigInvalid),
            None,
        );
        return false;
    }
    let hot_cfg = new_config.clone();
    let hot_handle = state.hot.clone();
    let reload_handle = state.reload.clone();
    let hot_result = tokio::task::spawn_blocking(move || -> Result<bool> {
        if hot_handle.reload(&hot_cfg)? {
            // 热替换时顺带轮换证书，避免证书更新被路由变动吞掉。
            if let Err(error) = reload_handle.reload() {
                tracing::warn!(event = "reload_tls", reason = %error);
            }
            Ok(true)
        } else {
            // 需要重建前验证路由/Geo 可编译，避免停掉旧服务后才发现规则错误。
            dubhe::route::Router::new(&hot_cfg)?;
            Ok(false)
        }
    })
    .await
    .unwrap_or_else(|_| Err(anyhow::anyhow!("热重载任务异常")));
    match hot_result {
        Ok(true) => {
            let deployment_id = new_config.deployment_id.clone();
            state.config = new_config.clone();
            tracing::info!(event = "reload_hot");
            state.apply.finish(
                attempt,
                ApplyMode::Hot,
                ApplyResult::Applied,
                None,
                deployment_id,
            );
            false
        }
        Ok(false) => true,
        Err(error) => {
            tracing::error!(event = "reload_hot", reason = %error);
            state.apply.finish(
                attempt,
                ApplyMode::Hot,
                ApplyResult::Rejected,
                Some(ApplyErrorCode::HotApplyFailed),
                None,
            );
            false
        }
    }
}

/// 限制最多保留 1 代排空中的旧实例，避免高频 SIGHUP 无限叠加内存。
async fn drain_existing_slot(
    state: &mut ReloadState,
    interrupt: &mut Signal,
    terminate: &mut Signal,
) -> ReloadOutcome {
    let Some(mut old) = state.draining.take() else {
        return ReloadOutcome::Continue;
    };
    tokio::select! {
        biased;
        _ = interrupt.recv() => {
            old.abort();
            let _ = old.await;
            ReloadOutcome::Exit
        }
        _ = terminate.recv() => {
            old.abort();
            let _ = old.await;
            ReloadOutcome::Exit
        }
        res = &mut old => {
            if let Ok(Err(error)) = res {
                tracing::error!(event = "reload_drain", reason = %error);
            }
            ReloadOutcome::Continue
        }
    }
}

/// Linux `SO_REUSEPORT` 重叠重绑：先绑新实例并等其 ready，再取消旧实例；
/// 候选绑定或 API 准备失败时，旧实例 0 中断继续服务，并按状态契约报告
/// `rolled_back + candidate_bind_failed`。
async fn try_overlap_rebind(
    state: &mut ReloadState,
    attempt: AttemptId,
    new_config: Config,
    interrupt: &mut Signal,
    terminate: &mut Signal,
) -> Result<ReloadOutcome> {
    let pending_api =
        match prepare_api_transition(state.persistent_admin.as_ref(), new_config.api.as_ref()) {
            Ok(pending) => pending,
            Err(error) => {
                tracing::error!(event = "reload_bind", reason = %error);
                state.apply.finish(
                    attempt,
                    ApplyMode::Rebind,
                    ApplyResult::RolledBack,
                    Some(ApplyErrorCode::CandidateBindFailed),
                    state.config.deployment_id.clone(),
                );
                return Ok(ReloadOutcome::Continue);
            }
        };
    let next = match Server::bind_without_api_with_stats(
        new_config.clone(),
        true,
        Some(state.current_stats.clone()),
    )
    .await
    {
        Ok(server) => server,
        Err(error) => {
            tracing::error!(event = "reload_bind", reason = %error);
            state.apply.finish(
                attempt,
                ApplyMode::Rebind,
                ApplyResult::RolledBack,
                Some(ApplyErrorCode::CandidateBindFailed),
                state.config.deployment_id.clone(),
            );
            return Ok(ReloadOutcome::Continue);
        }
    };
    let next_reload = next.reload_handle();
    let next_hot = next.hot_reload_handle();
    let next_binding = PersistentAdmin::binding(&next);
    let next_stop = CancellationToken::new();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut next_running = tokio::spawn(
        next.with_apply_state(state.apply.clone())
            .with_ready_signal(ready_tx)
            .run(next_stop.clone()),
    );
    let mut exit = false;
    let mut started_ok = false;
    tokio::select! {
        biased;
        result = &mut next_running => {
            tracing::error!(event = "reload_bind", reason = ?result);
        }
        _ = interrupt.recv() => exit = true,
        _ = terminate.recv() => exit = true,
        ready = ready_rx => {
            started_ok = ready.is_ok();
        }
    }
    if started_ok
        && let Err(error) = commit_api_transition(
            &mut state.persistent_admin,
            pending_api,
            next_binding,
            &state.apply,
        )
        .await
    {
        tracing::error!(event = "reload_bind", reason = %error);
        started_ok = false;
    }
    if !started_ok {
        next_stop.cancel();
        let _ = next_running.await;
        if exit {
            return Ok(ReloadOutcome::Exit);
        }
        state.apply.finish(
            attempt,
            ApplyMode::Rebind,
            ApplyResult::RolledBack,
            Some(ApplyErrorCode::CandidateBindFailed),
            state.config.deployment_id.clone(),
        );
        return Ok(ReloadOutcome::Continue);
    }

    state.current_stats.set_timeouts(
        new_config.limits.idle_timeout_ms,
        new_config.limits.uplink_only_ms,
        new_config.limits.downlink_only_ms,
    );
    let old_stop = std::mem::replace(&mut state.stop, next_stop);
    let mut old_running = std::mem::replace(&mut state.running, next_running);
    old_stop.cancel();
    // 给旧实例最多 100ms 快速退场：空闲旧实例毫秒级释放所有旧监听 FD；
    // 若仍有存量长连接，所有旧 accept 循环已完成 `drop(socket)`，转交后台
    // `draining` 槽继续优雅排空。
    let finished_fast = tokio::select! {
        biased;
        _ = interrupt.recv() => { exit = true; false }
        _ = terminate.recv() => { exit = true; false }
        res = &mut old_running => {
            if let Ok(Err(error)) = res {
                tracing::error!(event = "reload_drain", reason = %error);
            }
            true
        }
        _ = tokio::time::sleep(Duration::from_millis(100)) => false,
    };
    if !finished_fast {
        state.draining = Some(old_running);
    }
    state.config = new_config;
    state.reload = next_reload;
    state.hot = next_hot;
    state.apply.finish(
        attempt,
        ApplyMode::Rebind,
        ApplyResult::Applied,
        None,
        state.config.deployment_id.clone(),
    );
    tracing::info!(event = "reload_overlap_rebind");
    Ok(if exit {
        ReloadOutcome::Exit
    } else {
        ReloadOutcome::Continue
    })
}

/// 非重叠重绑路径（macOS / `:0` 端口 / NW3 冲突）：先停旧再绑新；
/// 若 `api.listen` 未变，持久管理 API 在整个停旧/绑新窗口内保持在线。
async fn run_serial_rebind(
    state: &mut ReloadState,
    attempt: AttemptId,
    new_config: Config,
    interrupt: &mut Signal,
    terminate: &mut Signal,
) -> Result<ReloadOutcome> {
    state.stop.cancel();
    match (&mut state.running).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!(event = "reload_stop", reason = %error),
        Err(error) => tracing::error!(event = "reload_stop", reason = %error),
    }
    let api_listen_changed = state.persistent_admin.as_ref().map(PersistentAdmin::listen)
        != new_config.api.as_ref().map(|api| api.listen);
    if api_listen_changed && let Some(old) = state.persistent_admin.take() {
        old.shutdown().await;
    }
    let (next, pending_api, outcome) = match async {
        let pending_api =
            prepare_api_transition(state.persistent_admin.as_ref(), new_config.api.as_ref())?;
        let server = Server::bind_without_api(new_config.clone(), state.use_reuse_port).await?;
        Ok::<_, anyhow::Error>((server, pending_api))
    }
    .await
    {
        Ok((server, pending_api)) => {
            let deployment_id = new_config.deployment_id.clone();
            state.config = new_config;
            (
                server,
                pending_api,
                (ApplyResult::Applied, None, deployment_id),
            )
        }
        Err(error) => {
            tracing::error!(event = "reload_bind", reason = %error);
            // 回退只恢复旧**配置**，不恢复旧会话与计数器。
            // 旧配置也绑不上时不要伪报 rolled_back：管理口通常
            // 已消失，用稳定码留证后退出。
            let pending_api = match prepare_api_transition(
                state.persistent_admin.as_ref(),
                state.config.api.as_ref(),
            ) {
                Ok(pending) => pending,
                Err(fallback) => {
                    tracing::error!(event = "rollback_failed", reason = %fallback);
                    return Err(fallback);
                }
            };
            let server =
                match Server::bind_without_api(state.config.clone(), state.use_reuse_port).await {
                    Ok(server) => server,
                    Err(fallback) => {
                        tracing::error!(event = "rollback_failed", reason = %fallback);
                        return Err(fallback);
                    }
                };
            (
                server,
                pending_api,
                (
                    ApplyResult::RolledBack,
                    Some(ApplyErrorCode::CandidateBindFailed),
                    state.config.deployment_id.clone(),
                ),
            )
        }
    };
    let next_stats = next.stats();
    let next_binding = PersistentAdmin::binding(&next);
    if let Err(error) = commit_api_transition(
        &mut state.persistent_admin,
        pending_api,
        next_binding,
        &state.apply,
    )
    .await
    {
        tracing::error!(event = "rollback_failed", reason = %error);
        return Err(error);
    }
    state.current_stats = next_stats;
    // 终态等新监听 ready 再提交，避免把「拿到 socket」报成「已启动」。
    let (result, error_code, deployment_id) = outcome;
    state.apply.stage_commit(
        attempt,
        ApplyMode::Rebind,
        result,
        error_code,
        deployment_id,
    );
    state.reload = next.reload_handle();
    state.hot = next.hot_reload_handle();
    state.stop = CancellationToken::new();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    state.running = tokio::spawn(
        next.with_apply_state(state.apply.clone())
            .with_ready_signal(ready_tx)
            .run(state.stop.clone()),
    );
    // 事件驱动等待新实例 ready（取代 5ms 轮询）；等待期间仍响应退出与启动失败。
    let mut exit = false;
    let mut started_ok = false;
    tokio::select! {
        biased;
        result = &mut state.running => {
            if let Some(admin) = state.persistent_admin.take() {
                admin.shutdown().await;
            }
            return match result {
                Ok(inner) => Ok(ReloadOutcome::Return(inner)),
                Err(error) => Err(anyhow::anyhow!("服务端任务异常退出: {error}")),
            };
        }
        // 退出信号必须落到下面的统一排空：之前 `{}` + `continue`
        // 会吞掉这一次信号，进程要等第二次 TERM 才退出。
        _ = interrupt.recv() => exit = true,
        _ = terminate.recv() => exit = true,
        ready = ready_rx => {
            started_ok = ready.is_ok();
        }
    }
    if exit {
        return Ok(ReloadOutcome::Exit);
    }
    if !started_ok {
        tracing::error!(
            event = "reload_bind",
            reason = "候选实例未发送 ready 信号即退出"
        );
        state.stop.cancel();
        let result = (&mut state.running).await;
        if let Some(admin) = state.persistent_admin.take() {
            admin.shutdown().await;
        }
        return match result {
            Ok(Err(error)) => Err(error),
            Ok(Ok(())) => Err(anyhow::anyhow!("候选实例未发送 ready 信号即退出")),
            Err(error) => Err(anyhow::anyhow!("服务端任务异常退出: {error}")),
        };
    }
    Ok(ReloadOutcome::Continue)
}

async fn drain_on_exit(
    mut state: ReloadState,
    interrupt: &mut Signal,
    terminate: &mut Signal,
) -> Result<()> {
    state.stop.cancel();
    let run_result = state
        .running
        .await
        .map_err(|error| anyhow::anyhow!("服务端任务异常退出: {error}"))?;
    if let Some(mut old) = state.draining.take() {
        tokio::select! {
            biased;
            _ = interrupt.recv() => {
                old.abort();
                let _ = old.await;
            }
            _ = terminate.recv() => {
                old.abort();
                let _ = old.await;
            }
            res = &mut old => {
                if let Ok(Err(error)) = res {
                    tracing::error!(event = "reload_drain", reason = %error);
                }
            }
        }
    }
    if let Some(admin) = state.persistent_admin.take() {
        admin.shutdown().await;
    }
    run_result
}
