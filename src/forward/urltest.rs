use super::*;

pub(super) async fn urltest_loop(
    context: Arc<Context>,
    group: Arc<UrltestGroup>,
    stop: CancellationToken,
) {
    loop {
        if stop.is_cancelled() {
            return;
        }
        probe_round(&context, &group, &stop).await;
        tokio::select! {
            biased;
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(group.interval()) => {}
        }
    }
}

/// 并发探测组内全部成员；只在探测成功者中选择最低延迟，且位于容差内
/// 不切换当前成员。
async fn probe_round(context: &Arc<Context>, group: &Arc<UrltestGroup>, stop: &CancellationToken) {
    let current = group.selected_index();
    let mut tasks = JoinSet::new();
    for (index, member) in group.members().iter().enumerate() {
        let context = Arc::clone(context);
        let stop = stop.clone();
        let member = member.clone();
        let target = group.probe_target().clone();
        let limit = group.timeout();
        tasks.spawn(async move {
            if !member.dialable() {
                // `reject`/`reverse` 不能被探测成「健康」：不拨号、无样本。
                return (index, None);
            }
            let started = Instant::now();
            let result = tokio::select! {
                biased;
                _ = stop.cancelled() => return (index, None),
                result = timeout(limit, context.connect_selected(member.proxy(), &target)) => result,
            };
            (
                index,
                result.ok().and_then(std::result::Result::ok).map(|stream| {
                    drop(stream);
                    started.elapsed()
                }),
            )
        });
    }
    let mut best: Option<(usize, Duration)> = None;
    let mut current_latency = None;
    while let Some(joined) = tasks.join_next().await {
        let Ok((index, latency)) = joined else {
            continue;
        };
        let Some(latency) = latency else {
            continue;
        };
        if index == current {
            current_latency = Some(latency);
        }
        if best.is_none_or(|(_, best)| latency < best) {
            best = Some((index, latency));
        }
    }
    let Some((_, best_latency)) = best else {
        return;
    };
    if let Some(index) = choose_member(current, current_latency, best, group.tolerance()) {
        group.update(index);
        tracing::info!(
            event = "urltest",
            group = %group.tag(),
            outbound = %group.members()[index].tag,
            latency_ms = %best_latency.as_millis(),
            "出站组切换"
        );
    }
}

/// 决定是否切换成员：当前成功且与最优延迟之差在容差内时保持不动；
/// 当前失败或明显更慢时切换到最优成员。
pub(super) fn choose_member(
    current: usize,
    current_latency: Option<Duration>,
    best: Option<(usize, Duration)>,
    tolerance: Duration,
) -> Option<usize> {
    let (best_index, best_latency) = best?;
    if best_index == current {
        return None;
    }
    if current_latency.is_some_and(|latency| latency <= best_latency.saturating_add(tolerance)) {
        return None;
    }
    Some(best_index)
}
