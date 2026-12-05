use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use h2::RecvStream;
use h2::server::SendResponse;
use http::{HeaderValue, Request, Response, StatusCode};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use super::codec::{grpc_status_for, pump_in, pump_out};
use crate::config::Inbound;
use crate::forward::{Context, Lease};
use crate::protocol::vmess;
use crate::telemetry::{Gauge, Guard as GaugeGuard};

const BRIDGE_BYTES: usize = 64 * 1024;

/// 首HEADERS起点tH到完整认证的共享绝对期限；记录缺失时退回本RPC的局部上限。
pub(super) fn rpc_deadline(
    respond: &SendResponse<bytes::Bytes>,
    heads: &Arc<Mutex<BTreeMap<u32, StdInstant>>>,
    duration: Duration,
) -> Instant {
    let stream = u32::from(respond.stream_id());
    let started = crate::sync::locked(heads).remove(&stream);
    let remaining = started
        .map(|started| duration.saturating_sub(started.elapsed()))
        .unwrap_or(duration);
    Instant::now() + remaining
}

/// RPC物理/应用额度与gauge；由scope及其子任务共享，最后一个持有者释放时归还。
struct RpcPermits {
    _global: OwnedSemaphorePermit,
    _connection: OwnedSemaphorePermit,
    _gauge: GaugeGuard,
}

/// 单RPC局部scope：任务、共享lease与许可同域。子任务持有lease克隆，
/// 因而RPC被外部取消时也要等reader/mapping等子任务真正结束才归还额度。
struct RpcScope {
    tasks: JoinSet<()>,
    lease: Lease,
}

impl RpcScope {
    fn new(
        stats: &Arc<crate::telemetry::Stats>,
        global: OwnedSemaphorePermit,
        connection: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            tasks: JoinSet::new(),
            lease: Lease::new(RpcPermits {
                _global: global,
                _connection: connection,
                _gauge: stats.enter(Gauge::Grpc),
            }),
        }
    }

    fn lease(&self) -> Lease {
        self.lease.clone()
    }

    fn spawn<F>(&mut self, future: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.tasks.spawn(future);
    }

    /// 失败/取消：终止局部任务并真实join，随后随scope drop归还许可与gauge。
    async fn abort_and_join(&mut self) {
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }

    /// 成功：有限等待局部任务自然结束。
    async fn finish(&mut self, grace: Duration) {
        let _ = timeout(grace, async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn accept_rpc(
    request: Request<RecvStream>,
    respond: SendResponse<bytes::Bytes>,
    auth: &crate::admission::AuthSlot,
    deadline: Instant,
    inbound: &Inbound,
    grpc: &crate::config::Grpc,
    vmess: &Option<Arc<vmess::Prepared>>,
    ctx: &Arc<Context>,
    slots: &Arc<Semaphore>,
    connection_slots: &Arc<Semaphore>,
    rpcs: &mut JoinSet<()>,
) {
    let admission = admit(&request, grpc);
    let (multi, rpc_timeout) = match admission {
        Ok(admission) => admission,
        Err(status) => {
            ctx.stats.reject();
            rpcs.spawn(reject(respond, status));
            return;
        }
    };
    // grpc-timeout可把RPC期限提前，但不能延长首HEADERS起点期限。
    let deadline = match rpc_timeout {
        Some(timeout) => deadline.min(Instant::now() + timeout),
        None => deadline,
    };
    let Ok(global) = slots.clone().try_acquire_owned() else {
        ctx.stats.reject();
        rpcs.spawn(reject(respond, StatusCode::SERVICE_UNAVAILABLE));
        return;
    };
    let Ok(connection) = connection_slots.clone().try_acquire_owned() else {
        ctx.stats.reject();
        rpcs.spawn(reject(respond, StatusCode::SERVICE_UNAVAILABLE));
        return;
    };
    let scope = RpcScope::new(&ctx.stats, global, connection);
    let inbound = inbound.clone();
    let vmess = vmess.clone();
    let ctx = ctx.clone();
    let tracker = ctx.children.clone();
    let auth = auth.clone();
    rpcs.spawn(tracker.track_future(async move {
        run_rpc(
            request.into_body(),
            respond,
            inbound,
            multi,
            deadline,
            vmess,
            ctx,
            scope,
            auth,
        )
        .await;
    }));
}

/// 准入检查：POST、完整路径、Content-Type、TE、scheme与无压缩。
fn admit(
    request: &Request<RecvStream>,
    grpc: &crate::config::Grpc,
) -> Result<(bool, Option<Duration>), StatusCode> {
    if request.method() != http::Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if !matches!(request.uri().scheme_str(), Some("http" | "https")) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let Some(multi) = grpc.mode(request.uri().path()) else {
        return Err(StatusCode::NOT_FOUND);
    };
    // 完整请求应用头项最多64；解压后的header list由h2的8192上限约束。
    if request.headers().len() > 64 {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    if request.headers().get_all("content-type").iter().count() != 1 {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let content_type = request
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if !(content_type.eq_ignore_ascii_case("application/grpc")
        || content_type.eq_ignore_ascii_case("application/grpc+proto"))
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if request.headers().contains_key("content-length") {
        return Err(StatusCode::BAD_REQUEST);
    }
    // grpc-encoding缺省或identity可接受；其他编码与任何content-encoding都拒绝。
    if let Some(encoding) = request.headers().get("grpc-encoding")
        && !encoding
            .to_str()
            .is_ok_and(|value| value.eq_ignore_ascii_case("identity"))
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if request.headers().contains_key("content-encoding") {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if request.headers().contains_key("te") {
        let mut values = request.headers().get_all("te").iter();
        let first = values.next();
        if values.next().is_some()
            || first.is_none_or(|value| {
                !value
                    .to_str()
                    .is_ok_and(|v| v.trim().eq_ignore_ascii_case("trailers"))
            })
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let rpc_timeout = match request.headers().get("grpc-timeout") {
        Some(timeout) => Some(parse_timeout(timeout).map_err(|_| StatusCode::BAD_REQUEST)?),
        None => None,
    };
    Ok((multi, rpc_timeout))
}

fn parse_timeout(value: &HeaderValue) -> Result<Duration, ()> {
    let value = value.to_str().map_err(|_| ())?;
    let (digits, unit) = value.split_at(value.len().saturating_sub(1));
    if digits.is_empty() || digits.len() > 8 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    if !matches!(unit, "H" | "M" | "S" | "m" | "u" | "n") {
        return Err(());
    }
    let count = digits.parse::<u64>().map_err(|_| ())?;
    let duration = match unit {
        "H" => Duration::from_secs(count.checked_mul(3_600).ok_or(())?),
        "M" => Duration::from_secs(count.checked_mul(60).ok_or(())?),
        "S" => Duration::from_secs(count),
        "m" => Duration::from_millis(count),
        "u" => Duration::from_micros(count),
        "n" => Duration::from_nanos(count),
        _ => return Err(()),
    };
    Ok(duration)
}

pub(super) async fn reject(mut respond: SendResponse<bytes::Bytes>, status: StatusCode) {
    let response = Response::builder()
        .status(status)
        .header("content-type", "application/grpc")
        .body(())
        .expect("固定响应头合法");
    if let Ok(send) = respond.send_response(response, true) {
        drop(send);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_rpc(
    body: RecvStream,
    mut respond: SendResponse<bytes::Bytes>,
    inbound: Inbound,
    multi: bool,
    deadline: Instant,
    vmess: Option<Arc<vmess::Prepared>>,
    ctx: Arc<Context>,
    mut scope: RpcScope,
    auth: crate::admission::AuthSlot,
) {
    let response = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/grpc")
        .body(())
        .expect("固定响应头合法");
    let Ok(send) = respond.send_response(response, false) else {
        return;
    };
    let (app, bridge) = tokio::io::duplex(BRIDGE_BYTES);
    let (bridge_read, mut bridge_write) = tokio::io::split(bridge);
    let lease = scope.lease();
    // 上行 pump 的失败必须让对端看到明确的错误状态，而不是成功的
    // `grpc-status: 0`。用一个共享槽把错误交给下行 pump：它负责在
    // trailers 里反映结果。
    let upstream_failure: Arc<Mutex<Option<&'static str>>> = Arc::new(Mutex::new(None));
    let in_lease = lease.clone();
    let failure_slot = upstream_failure.clone();
    scope.spawn(async move {
        let _lease = in_lease;
        // `tokio::io::split` 的写半边 drop 不会立刻把 EOF 送到 `app`：
        // 读半边仍被下行 pump 持有。必须显式 shutdown，否则一次非法上行
        // 会让 RPC 一直挂到握手指令期限。
        if let Err(error) = pump_in(body, &mut bridge_write, multi).await {
            let code = grpc_status_for(&error);
            *failure_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
            // `pump_in` 只在正常结尾 shutdown；失败时补一次，确保 `app`
            // 立刻读到 EOF 而不是等到握手指令期限。
            let _ = bridge_write.shutdown().await;
        }
    });
    let out_lease = lease.clone();
    scope.spawn(async move {
        let _lease = out_lease;
        let _ = pump_out(bridge_read, send, multi, upstream_failure).await;
    });
    let result = dispatch(app, &inbound, vmess, ctx.clone(), deadline, lease, &auth).await;
    if let Err(error) = &result {
        // 认证失败必须计入 rejected：此前只 abort_and_join 就返回，导致
        // gRPC 入口的 UUID/密码猜测在 dubhe_rejected_total 上完全不可见
        // （只有 RPC 准入超限才计数）。判据见下一行注释。
        //
        // 无法在此区分认证阶段与业务阶段：`dispatch` 内部 `drop(handshake)`
        // 的 permit 已被移走。因此按错误类型保守判定，只对认证类错误计数。
        if crate::forward::is_authentication_failure(error) {
            ctx.stats.reject();
        }
        // 认证或业务失败：终止并join局部任务，让对端看到显式失败而非成功trailers。
        scope.abort_and_join().await;
        return;
    }
    scope.finish(Duration::from_secs(5)).await;
}

async fn dispatch<S>(
    app: S,
    inbound: &Inbound,
    vmess: Option<Arc<vmess::Prepared>>,
    ctx: Arc<Context>,
    deadline: Instant,
    lease: Lease,
    auth: &crate::admission::AuthSlot,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    crate::transport::v2ray_tunnel::dispatch_stream(
        app,
        inbound,
        vmess,
        ctx,
        deadline,
        crate::transport::v2ray_tunnel::DispatchOptions {
            label: "gRPC",
            tls_enabled: true,
            vless_mode: crate::transport::v2ray_tunnel::VlessAuthMode::PlainRequest,
            count_reject: false,
            lease: Some(lease),
        },
        || auth.release(),
    )
    .await
}
