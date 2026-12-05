use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex as StdMutex, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use super::udp::{UdpAssociation, UdpInner};
use crate::forward::Context;

/// 进程级 GlobalID 去重表上限。
const MAX_GLOBAL_IDS: usize = 256;
/// 最后一个 Mux 会话结束后，GlobalID 关联的保留时间。
///
/// 与 Xray `common/mux` 一致：会话进入 Expiring 后保留 1 分钟，期间新 Mux
/// 连接可以用同一 GlobalID 续接原 UDP 关联；到期后关闭套接字。
const GLOBAL_GRACE: Duration = Duration::from_secs(60);

/// GlobalID 关联的登记状态。
enum GlobalState {
    /// 有会话持有该关联；登记表只保留弱引用。
    Active { inner: Weak<UdpInner>, owner: u64 },
    /// 最后一个会话已结束；登记表持有强引用直到宽限期结束。
    Expiring {
        inner: Arc<UdpInner>,
        expire: Instant,
    },
}

pub(super) struct GlobalEntry {
    state: GlobalState,
}

/// GlobalID 只在创建它的服务实例（`Context`）内有效。
///
/// 同一进程可以同时运行多个服务实例；若仅按 GlobalID 登记，后来的实例会
/// 接管前一个实例的 UDP 套接字、路由与统计。地址复用安全：宽限期内的条目
/// 持有 `Arc<UdpInner>`（进而持有 `Arc<Context>`），地址不可能被复用；
/// Active 条目一旦弱引用失效，下一次登记会先清除它。
pub(super) type GlobalKey = (usize, String, String, [u8; 8]);

static GLOBAL_IDS: OnceLock<StdMutex<HashMap<GlobalKey, GlobalEntry>>> = OnceLock::new();
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_token() -> u64 {
    NEXT_TOKEN.fetch_add(1, Ordering::Relaxed)
}

pub(super) fn global_ids() -> &'static StdMutex<HashMap<GlobalKey, GlobalEntry>> {
    GLOBAL_IDS.get_or_init(|| StdMutex::new(HashMap::new()))
}

fn context_instance(ctx: &Context) -> usize {
    // `stats` 跨热重载保持同一 `Arc` 实例，既确保 GlobalID 跨热重载续接，
    // 又保证停机时 `release_instance(&self.context)` 能精准清理重载后的条目。
    Arc::as_ptr(&ctx.stats) as usize
}

/// 停机时释放属于该服务实例的 GlobalID 宽限期关联。
///
/// 宽限期只应跨 Mux 连接，不应跨服务生命周期：登记表持有的映射任务会
/// 阻塞停机时的子任务等待，最长可达 [`GLOBAL_GRACE`]。
pub(crate) fn release_instance(ctx: &Context) {
    let instance = context_instance(ctx);
    let mut global = global_ids()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    // 先取回被清掉条目的活动槽。仅从登记表移除不够：槽挂在 UdpInner 上，
    // 而 UdpInner 仍可能被调用方的 Arc 持有，不主动释放就会让配额停在
    // 未归还状态，代清理后新连接无槽可用。
    let dropped: Vec<Arc<UdpInner>> = global
        .iter()
        .filter(|((id, ..), _)| *id == instance)
        .filter_map(|(_, entry)| match &entry.state {
            GlobalState::Active { inner, .. } => inner.upgrade(),
            GlobalState::Expiring { inner, .. } => Some(inner.clone()),
        })
        .collect();
    global.retain(|(id, ..), _| *id != instance);
    drop(global);
    for inner in dropped {
        inner.release_slot();
    }
}

/// 清理失效条目：会话消失的 Active 条目与到期的 Expiring 条目。
pub(super) fn purge_globals(global: &mut HashMap<GlobalKey, GlobalEntry>, now: Instant) {
    global.retain(|_, entry| match &entry.state {
        GlobalState::Active { inner, .. } => inner.strong_count() > 0,
        GlobalState::Expiring { expire, .. } => *expire > now,
    });
}

/// GlobalID 去重：存活或宽限期内的条目复用，死亡条目惰性清理。
///
/// 每个服务实例的上限为 256。返回 `None` 表示新 GlobalID 被拒绝。
pub(super) fn acquire_global(
    global_id: [u8; 8],
    ctx: Arc<Context>,
    inbound: &str,
    user: &str,
    key: u64,
    owner: u64,
) -> Option<UdpAssociation> {
    if global_id == [0u8; 8] {
        return None;
    }
    let instance = context_instance(&ctx);
    let global_key = (instance, inbound.to_owned(), user.to_owned(), global_id);
    let now = Instant::now();
    let mut global = global_ids()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    purge_globals(&mut global, now);

    let existing = global.get_mut(&global_key).map(|entry| {
        // Active 条目由会话持有；Expiring 条目由登记表持有，二者都可复用。
        let existing = match &entry.state {
            GlobalState::Active { inner, .. } => inner.upgrade(),
            GlobalState::Expiring { inner, .. } => Some(inner.clone()),
        };
        if let Some(inner) = &existing {
            entry.state = GlobalState::Active {
                inner: Arc::downgrade(inner),
                owner,
            };
        }
        existing
    });
    match existing {
        // 未登记：下面新建。
        None => {}
        Some(Some(inner)) => return Some(UdpAssociation { inner }),
        // Active 条目的弱引用已失效，按新关联重建。
        Some(None) => {
            global.remove(&global_key);
        }
    }

    if global.keys().filter(|(id, ..)| *id == instance).count() >= MAX_GLOBAL_IDS {
        return None;
    }
    let inner = Arc::new(UdpInner::new(
        ctx,
        inbound.to_owned(),
        key,
        Some(global_key.clone()),
    ));
    global.insert(
        global_key,
        GlobalEntry {
            state: GlobalState::Active {
                inner: Arc::downgrade(&inner),
                owner,
            },
        },
    );
    Some(UdpAssociation { inner })
}

/// 最后一个会话结束后，把关联转入宽限期并安排在到期时清理。
pub(super) fn release_global(global_key: GlobalKey, owner: u64, shutdown: CancellationToken) {
    let expire = Instant::now() + GLOBAL_GRACE;
    let mut global = global_ids()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    purge_globals(&mut global, Instant::now());
    let released = match global.get_mut(&global_key) {
        None => return,
        Some(entry) => {
            let released = match &entry.state {
                GlobalState::Active {
                    inner,
                    owner: current,
                } if *current == owner => Some(inner.upgrade()),
                _ => None,
            };
            if let Some(Some(inner)) = &released {
                entry.state = GlobalState::Expiring {
                    inner: inner.clone(),
                    expire,
                };
            }
            released
        }
    };
    match released {
        // 所有权已转移到别的会话，或条目已在宽限期。
        None => return,
        // 正常关闭路径下调用方仍持有 `Arc`；弱引用失效说明已被强制取消。
        Some(None) => {
            global.remove(&global_key);
            return;
        }
        Some(Some(_)) => {}
    }
    drop(global);

    // 惰性清理保证正确性；定时任务只负责按时释放本条目的套接字。
    // 只删除本条目，避免虚拟时钟推进时误清理其他运行时登记的条目。
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let cancelled = tokio::select! {
                biased;
                _ = shutdown.cancelled() => true,
                _ = sleep_until(expire) => false,
            };
            let mut global = global_ids()
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let should_remove = global.get(&global_key).is_some_and(|entry| {
                matches!(
                    &entry.state,
                    GlobalState::Expiring { expire: current, .. } if cancelled || *current <= expire
                )
            });
            if should_remove {
                global.remove(&global_key);
            }
        });
    }
}
