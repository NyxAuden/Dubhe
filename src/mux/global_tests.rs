use std::sync::Arc;

use tokio::time::Instant;

use super::global::{acquire_global, global_ids, purge_globals, release_instance};
use crate::{config::Config, forward::Context};

/// 同一 GlobalID 只能续接**同一账户、同一入口**的关联。
///
/// 此前键只有 (实例, GlobalID)：两个已认证用户碰撞同一个标识时，
/// 后一个用户会接管前一个的 UDP 关联与回包接收方。
#[test]
fn continuation_is_scoped_to_account_and_inbound() {
    let config = Config::from_json(
        r#"{
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "in", "listen": "127.0.0.1:0"}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"}
        }"#,
    )
    .unwrap();
    let ctx = Arc::new(Context::new(&config).unwrap());
    let id = [0x42; 8];

    let alice = acquire_global(id, ctx.clone(), "in", "alice", 1, 1).unwrap();
    let bob = acquire_global(id, ctx.clone(), "in", "bob", 2, 2).unwrap();
    assert!(
        !Arc::ptr_eq(&alice.inner, &bob.inner),
        "不同账户不能共用同一个 GlobalID 关联"
    );

    let alice_again = acquire_global(id, ctx.clone(), "in", "alice", 3, 3).unwrap();
    assert!(
        Arc::ptr_eq(&alice.inner, &alice_again.inner),
        "同一账户的续接必须复用原关联"
    );

    let other_inbound = acquire_global(id, ctx.clone(), "other", "alice", 4, 4).unwrap();
    assert!(
        !Arc::ptr_eq(&alice.inner, &other_inbound.inner),
        "不同入口不能共用同一个 GlobalID 关联"
    );

    release_instance(&ctx);
}

/// GlobalID 关联进入宽限期后仍握着 socket，必须继续占用活动槽。
///
/// 此前槽由 Mux 会话持有：会话结束时 `OwnedSemaphorePermit` 随 `Session`
/// 释放，而登记表还保留关联 60 秒。宽限期内的关联因此不计数，
/// `max_udp_associations` 被绕过。修复后槽随 `UdpInner` 存活。
#[tokio::test]
async fn expiring_global_keeps_its_association_slot() {
    let config = Config::from_json(
        r#"{
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "in", "listen": "127.0.0.1:0"}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"}
        }"#,
    )
    .unwrap();
    let ctx = Arc::new(Context::new(&config).unwrap());
    let id = [0x7e; 8];
    let before = ctx.udp_slots.available_permits();

    let association = acquire_global(id, ctx.clone(), "in", "alice", 1, 1).unwrap();
    let slot = ctx.udp_slots.clone().try_acquire_owned().unwrap();
    association.hold_slot(slot);
    assert_eq!(ctx.udp_slots.available_permits(), before - 1);

    // 会话结束：关联转入宽限期，登记表继续持有它。
    association.inner.detach(1).await;
    assert!(
        ctx.udp_slots.available_permits() == before - 1,
        "宽限期内的关联仍在占用 socket，必须继续计数活动槽"
    );

    // 关联真正释放后槽才归还。
    drop(association);
    purge_globals(
        &mut global_ids().lock().unwrap_or_else(|e| e.into_inner()),
        Instant::now(),
    );
    assert_eq!(ctx.udp_slots.available_permits(), before);

    release_instance(&ctx);
}

/// 停机/重载代清理必须同时归还宽限期条目占用的活动槽。
///
/// `release_instance` 直接按实例清空登记表；若槽仍挂在被清掉的条目上，
/// 第二次清理时配额就不再回到基线。
#[tokio::test]
async fn release_instance_reclaims_slots_held_by_expiring_entries() {
    let config = Config::from_json(
        r#"{
            "version": 2,
            "inbounds": [{"type": "socks5", "tag": "in", "listen": "127.0.0.1:0"}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"}
        }"#,
    )
    .unwrap();
    let ctx = Arc::new(Context::new(&config).unwrap());
    let before = ctx.udp_slots.available_permits();

    let mut held = Vec::new();
    for index in 0..3u8 {
        let id = [0x30 + index; 8];
        let association = acquire_global(id, ctx.clone(), "in", "alice", index as u64, 1).unwrap();
        let slot = ctx.udp_slots.clone().try_acquire_owned().unwrap();
        association.hold_slot(slot);
        association.inner.detach(1).await;
        held.push(association);
    }
    assert_eq!(ctx.udp_slots.available_permits(), before - 3);

    release_instance(&ctx);
    assert_eq!(
        ctx.udp_slots.available_permits(),
        before,
        "代清理后活动槽必须回到基线"
    );
    // 仍被本测试持有的句柄不应让清理结果反弹。
    drop(held);
    assert_eq!(ctx.udp_slots.available_permits(), before);
}

/// 两个入口共享同一份全局配额时，一个入口不得靠宽限期超额占用。
///
/// 全局上限存在不等于按入口公平；至少保证「同一实例内所有入口各自持有的
/// 活动槽总和」不会因为 GlobalID 宽限期而超出。
#[tokio::test]
async fn two_inbounds_cannot_exceed_the_shared_slot_budget() {
    let config = Config::from_json(
        r#"{
            "version": 2,
            "limits": {"max_udp_associations": 2},
            "inbounds": [
                {"type": "socks5", "tag": "a", "listen": "127.0.0.1:0"},
                {"type": "socks5", "tag": "b", "listen": "127.0.0.1:0"}
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"default": "direct"}
        }"#,
    )
    .unwrap();
    let ctx = Arc::new(Context::new(&config).unwrap());
    assert_eq!(ctx.udp_slots.available_permits(), 2);

    let a = acquire_global([0x11; 8], ctx.clone(), "a", "u", 1, 1).unwrap();
    a.hold_slot(ctx.udp_slots.clone().try_acquire_owned().unwrap());
    let b = acquire_global([0x22; 8], ctx.clone(), "b", "u", 2, 2).unwrap();
    b.hold_slot(ctx.udp_slots.clone().try_acquire_owned().unwrap());
    assert_eq!(ctx.udp_slots.available_permits(), 0);

    // 两个入口都进入宽限期，配额仍应被占满：新关联必须被拒绝。
    a.inner.detach(1).await;
    b.inner.detach(2).await;
    assert!(
        ctx.udp_slots.clone().try_acquire_owned().is_err(),
        "宽限期内不得出现可用的额外配额"
    );

    // 清理后才能恢复。
    release_instance(&ctx);
    assert_eq!(ctx.udp_slots.available_permits(), 2);
    drop((a, b));
}
