//! Hysteria2 Brutal 控制器（服务端发送方向与客户端发送方向）。
//!
//! 对齐上游 `apernet/hysteria` 提交
//! `6b90c8c6bbe7c71ce849682ba9269acf44bc4abe`：
//!
//! - `core/internal/congestion/brutal/brutal.go`：固定目标速率，不按丢包降窗；
//!   发送窗口按 5 个一秒槽位统计 ACK 率，ACK 率低于 0.8 时把发送速率抬高到
//!   `target / 0.8`（损失补偿），样本不足 50 个包时不补偿；支持
//!   `disable_loss_compensation`。
//! - `core/internal/congestion/common/pacer.go`：经本地最小补丁后的
//!   `vendor/quinn-proto`，`Controller::pacing_rate` 直接向 QUIC `Pacer`
//!   提供独立令牌桶速率 `bps / ackRate`，拥塞窗口恢复为完整上游 2 BDP
//!   （`bps * srtt * 2 / ackRate`），`Controller::on_packet_lost` 精确逐包
//!   统计丢包数。
//! - 速率 0（不启用 Brutal 或 `ignore_client_bandwidth`）时把事件委托给
//!   配置的常规拥塞控制器（`cubic` / `new_reno` / `bbr`）。

use std::{
    any::Any,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{
    Bbr, BbrConfig, BbrProfile, Controller, ControllerFactory, ControllerMetrics, Cubic,
    CubicConfig, NewReno, NewRenoConfig,
};

/// 上游 `pktInfoSlotCount`：ACK 率统计的秒槽数量。
const PKT_INFO_SLOTS: usize = 5;
/// 上游 `minSampleCount`。
const MIN_SAMPLE_COUNT: u64 = 50;
/// 上游 `minAckRate`。
const MIN_ACK_RATE: f64 = 0.8;
/// 上游 `GetCongestionWindow` 在 RTT 不可用时的返回值。
const INITIAL_CWND: u64 = 10 * 1024;
/// 上游 `congestionWindowMultiplier`（2 BDP，独立 pacer 控制发送速率）。
const UPSTREAM_CWND_MULTIPLIER: f64 = 2.0;

/// 非 Brutal 模式的常规 QUIC 拥塞控制算法。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum FallbackCongestion {
    #[default]
    Cubic,
    NewReno,
    Bbr(BbrProfile),
}

pub(crate) fn parse_bbr_profile(value: Option<&str>) -> io::Result<BbrProfile> {
    match value {
        None | Some("standard") => Ok(BbrProfile::Standard),
        Some("conservative") => Ok(BbrProfile::Conservative),
        Some("aggressive") => Ok(BbrProfile::Aggressive),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bbr_profile 仅支持 conservative/standard/aggressive",
        )),
    }
}

impl FallbackCongestion {
    pub(crate) fn parse_with_profile(
        value: Option<&str>,
        bbr_profile: Option<&str>,
    ) -> io::Result<Self> {
        match value {
            None | Some("cubic") => {
                if bbr_profile.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Hysteria2 bbr_profile 仅在 congestion_control=bbr 时生效",
                    ));
                }
                Ok(Self::Cubic)
            }
            Some("new_reno" | "new-reno") => {
                if bbr_profile.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Hysteria2 bbr_profile 仅在 congestion_control=bbr 时生效",
                    ));
                }
                Ok(Self::NewReno)
            }
            Some("bbr") => Ok(Self::Bbr(parse_bbr_profile(bbr_profile)?)),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Hysteria2 congestion_control 仅支持 cubic/new_reno/bbr",
            )),
        }
    }

    pub(crate) fn build_factory(self) -> Arc<dyn ControllerFactory + Send + Sync> {
        match self {
            Self::Cubic => Arc::new(CubicConfig::default()),
            Self::NewReno => Arc::new(NewRenoConfig::default()),
            Self::Bbr(profile) => {
                let mut config = BbrConfig::default();
                config.profile(profile);
                Arc::new(config)
            }
        }
    }

    fn build(self, now: Instant, mtu: u16) -> FallbackController {
        let mtu = mtu.max(1);
        match self {
            Self::Cubic => {
                FallbackController::Cubic(Cubic::new(Arc::new(CubicConfig::default()), now, mtu))
            }
            Self::NewReno => FallbackController::NewReno(NewReno::new(
                Arc::new(NewRenoConfig::default()),
                now,
                mtu,
            )),
            Self::Bbr(profile) => {
                let mut config = BbrConfig::default();
                config.profile(profile);
                FallbackController::Bbr(Box::new(Bbr::new(Arc::new(config), mtu)))
            }
        }
    }
}

#[derive(Clone)]
enum FallbackController {
    Cubic(Cubic),
    NewReno(NewReno),
    Bbr(Box<Bbr>),
}

impl FallbackController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        match self {
            Self::Cubic(c) => c.on_sent(now, bytes, last_packet_number),
            Self::NewReno(c) => c.on_sent(now, bytes, last_packet_number),
            Self::Bbr(c) => c.on_sent(now, bytes, last_packet_number),
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        match self {
            Self::Cubic(c) => c.on_ack(now, sent, bytes, app_limited, rtt),
            Self::NewReno(c) => c.on_ack(now, sent, bytes, app_limited, rtt),
            Self::Bbr(c) => c.on_ack(now, sent, bytes, app_limited, rtt),
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        match self {
            Self::Cubic(c) => c.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked),
            Self::NewReno(c) => {
                c.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked)
            }
            Self::Bbr(c) => c.on_end_acks(now, in_flight, app_limited, largest_packet_num_acked),
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        match self {
            Self::Cubic(c) => {
                c.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes)
            }
            Self::NewReno(c) => {
                c.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes)
            }
            Self::Bbr(c) => c.on_congestion_event(now, sent, is_persistent_congestion, lost_bytes),
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        match self {
            Self::Cubic(c) => c.on_mtu_update(new_mtu),
            Self::NewReno(c) => c.on_mtu_update(new_mtu),
            Self::Bbr(c) => c.on_mtu_update(new_mtu),
        }
    }

    fn window(&self) -> u64 {
        match self {
            Self::Cubic(c) => c.window(),
            Self::NewReno(c) => c.window(),
            Self::Bbr(c) => c.window(),
        }
    }

    fn pacing_rate(&self) -> Option<u64> {
        match self {
            Self::Cubic(c) => c.pacing_rate(),
            Self::NewReno(c) => c.pacing_rate(),
            Self::Bbr(c) => c.pacing_rate(),
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        match self {
            Self::Cubic(c) => c.metrics(),
            Self::NewReno(c) => c.metrics(),
            Self::Bbr(c) => c.metrics(),
        }
    }

    fn initial_window(&self) -> u64 {
        match self {
            Self::Cubic(c) => c.initial_window(),
            Self::NewReno(c) => c.initial_window(),
            Self::Bbr(c) => c.initial_window(),
        }
    }
}

/// Hysteria 服务端带宽配置，单位为 bit/s。
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Bandwidth {
    pub up_bps: u64,
    pub down_bps: u64,
}

impl Bandwidth {
    /// 上游要求非零带宽至少 65536 byte/s（524288 bit/s）。
    const MIN_NONZERO_BPS: u64 = 65_536 * 8;

    pub(crate) fn new(up_bps: u64, down_bps: u64) -> io::Result<Self> {
        for (name, value) in [("up", up_bps), ("down", down_bps)] {
            if value != 0 && value < Self::MIN_NONZERO_BPS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Hysteria2 bandwidth.{name} 至少为 65536 byte/s"),
                ));
            }
        }
        Ok(Self { up_bps, down_bps })
    }

    /// 从配置层的 `up_mbps` / `down_mbps` 构造。
    pub(crate) fn from_mbps(up_mbps: Option<u64>, down_mbps: Option<u64>) -> io::Result<Self> {
        fn convert(value: Option<u64>, name: &str) -> io::Result<u64> {
            value.unwrap_or(0).checked_mul(1_000_000).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Hysteria2 bandwidth.{name} 超出范围"),
                )
            })
        }
        Self::new(convert(up_mbps, "up")?, convert(down_mbps, "down")?)
    }

    /// 服务端发送方向（MaxTx）的 byte/s。
    pub(crate) fn tx_bytes_per_sec(&self) -> u64 {
        self.up_bps / 8
    }

    /// 服务端接收方向（MaxRx）的 byte/s；认证响应使用该单位。
    pub(crate) fn rx_bytes_per_sec(&self) -> u64 {
        self.down_bps / 8
    }
}

/// 计算认证后服务端发送方向的实际 Brutal 速率（byte/s，0 = 不使用 Brutal）。
pub(crate) fn negotiate_tx_bytes(
    client_rx_bytes: u64,
    bandwidth: Bandwidth,
    ignore_client_bandwidth: bool,
) -> u64 {
    if ignore_client_bandwidth {
        return 0;
    }
    let cap = bandwidth.tx_bytes_per_sec();
    if cap > 0 {
        client_rx_bytes.min(cap)
    } else {
        client_rx_bytes
    }
}

/// 每条连接共享的 Brutal 目标速率。
pub(crate) struct BrutalControl {
    rate_bytes_per_sec: AtomicU64,
}

impl BrutalControl {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            rate_bytes_per_sec: AtomicU64::new(0),
        })
    }

    pub(crate) fn set_rate(&self, bytes_per_sec: u64) {
        self.rate_bytes_per_sec
            .store(bytes_per_sec, Ordering::Relaxed);
    }

    pub(crate) fn rate(&self) -> u64 {
        self.rate_bytes_per_sec.load(Ordering::Relaxed)
    }
}

/// 为每条连接构造 Brutal 控制器。
pub(crate) struct BrutalFactory {
    control: Arc<BrutalControl>,
    fallback: FallbackCongestion,
    disable_loss_compensation: bool,
}

impl BrutalFactory {
    pub(crate) fn new(
        control: Arc<BrutalControl>,
        fallback: FallbackCongestion,
        disable_loss_compensation: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            control,
            fallback,
            disable_loss_compensation,
        })
    }
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal::with_options(
            self.control.clone(),
            self.fallback,
            self.disable_loss_compensation,
            now,
            current_mtu,
        ))
    }
}

#[derive(Clone, Copy, Default, Debug)]
struct PktInfo {
    timestamp: i64,
    ack_count: u64,
    loss_count: u64,
}

/// 上游 ACK 率统计：最近 5 个一秒槽位内 `acked / (acked + lost)`。
/// ACK 与丢包均由 `on_ack` / `on_packet_lost` 精确逐包计数。
#[derive(Clone, Debug)]
struct AckRateTracker {
    epoch: Instant,
    slots: [PktInfo; PKT_INFO_SLOTS],
    ack_rate: f64,
}

impl AckRateTracker {
    fn new(now: Instant) -> Self {
        Self {
            epoch: now,
            slots: [PktInfo::default(); PKT_INFO_SLOTS],
            ack_rate: 1.0,
        }
    }

    fn timestamp(&self, now: Instant) -> i64 {
        i64::try_from(now.saturating_duration_since(self.epoch).as_secs()).unwrap_or(i64::MAX)
    }

    fn record(&mut self, now: Instant, acked: u64, lost: u64) {
        let timestamp = self.timestamp(now);
        let slot = (timestamp.rem_euclid(PKT_INFO_SLOTS as i64)) as usize;
        if self.slots[slot].timestamp == timestamp {
            self.slots[slot].ack_count = self.slots[slot].ack_count.saturating_add(acked);
            self.slots[slot].loss_count = self.slots[slot].loss_count.saturating_add(lost);
        } else {
            self.slots[slot] = PktInfo {
                timestamp,
                ack_count: acked,
                loss_count: lost,
            };
        }
        self.update(timestamp);
    }

    fn update(&mut self, timestamp: i64) {
        let min_timestamp = timestamp - PKT_INFO_SLOTS as i64;
        let mut ack_count = 0u64;
        let mut loss_count = 0u64;
        for info in &self.slots {
            if info.timestamp < min_timestamp {
                continue;
            }
            ack_count = ack_count.saturating_add(info.ack_count);
            loss_count = loss_count.saturating_add(info.loss_count);
        }
        let total = ack_count.saturating_add(loss_count);
        if total < MIN_SAMPLE_COUNT {
            self.ack_rate = 1.0;
            return;
        }
        let rate = ack_count as f64 / total as f64;
        self.ack_rate = if rate < MIN_ACK_RATE {
            MIN_ACK_RATE
        } else {
            rate
        };
    }
}

/// 完整对齐上游 `apernet/hysteria` 的 Brutal 控制器。
pub(crate) struct Brutal {
    control: Arc<BrutalControl>,
    fallback: FallbackController,
    disable_loss_compensation: bool,
    tracker: AckRateTracker,
    mtu: u64,
    srtt: Option<Duration>,
    observed_rate: u64,
}

impl Brutal {
    pub(crate) fn with_options(
        control: Arc<BrutalControl>,
        fallback: FallbackCongestion,
        disable_loss_compensation: bool,
        now: Instant,
        current_mtu: u16,
    ) -> Self {
        Self {
            control,
            fallback: fallback.build(now, current_mtu),
            disable_loss_compensation,
            tracker: AckRateTracker::new(now),
            mtu: u64::from(current_mtu.max(1)),
            srtt: None,
            observed_rate: 0,
        }
    }

    /// 完整上游 `GetCongestionWindow`：`rate * srtt * 2 / ack_rate`（2 BDP 余量），
    /// 发送节奏由独立 `pacing_rate()` 驱动的令牌桶控制。
    fn brutal_window(&self, rate: u64, srtt: Option<Duration>) -> u64 {
        let Some(srtt) = srtt else {
            return INITIAL_CWND;
        };
        let window = rate as f64 * srtt.as_secs_f64() * UPSTREAM_CWND_MULTIPLIER / self.ack_rate();
        (window as u64).max(self.mtu.saturating_mul(2))
    }

    fn ack_rate(&self) -> f64 {
        if self.disable_loss_compensation {
            1.0
        } else {
            self.tracker.ack_rate
        }
    }

    fn record_ack_rate(&mut self, now: Instant, acked: u64, lost: u64) {
        let rate = self.control.rate();
        if rate == 0 {
            self.observed_rate = 0;
            return;
        }
        if rate != self.observed_rate {
            self.observed_rate = rate;
            self.tracker = AckRateTracker::new(now);
        }
        self.tracker.record(now, acked, lost);
    }

    fn observe_ack(&mut self, now: Instant, rtt: Duration) {
        if !rtt.is_zero() {
            self.srtt = Some(rtt);
        }
        self.record_ack_rate(now, 1, 0);
    }
}

impl Controller for Brutal {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.fallback.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.fallback.on_ack(now, sent, bytes, app_limited, rtt);
        self.observe_ack(now, rtt.get());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.fallback
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.fallback
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_packet_lost(&mut self, now: Instant, _bytes: u64) {
        self.record_ack_rate(now, 0, 1);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu.max(1));
        self.fallback.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let rate = self.control.rate();
        if rate == 0 {
            return self.fallback.window();
        }
        self.brutal_window(rate, self.srtt)
    }

    fn pacing_rate(&self) -> Option<u64> {
        let rate = self.control.rate();
        if rate == 0 {
            return self.fallback.pacing_rate();
        }
        Some(((rate as f64) / self.ack_rate()).max(1.0) as u64)
    }

    fn metrics(&self) -> ControllerMetrics {
        if self.control.rate() == 0 {
            return self.fallback.metrics();
        }
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = self.pacing_rate().map(|bytes| bytes.saturating_mul(8));
        metrics
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            control: self.control.clone(),
            fallback: self.fallback.clone(),
            disable_loss_compensation: self.disable_loss_compensation,
            tracker: self.tracker.clone(),
            mtu: self.mtu,
            srtt: self.srtt,
            observed_rate: self.observed_rate,
        })
    }

    fn initial_window(&self) -> u64 {
        if self.control.rate() == 0 {
            self.fallback.initial_window()
        } else {
            self.window()
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller(rate: u64, srtt: Duration) -> Brutal {
        let control = BrutalControl::new();
        control.set_rate(rate);
        let now = Instant::now();
        let mut brutal = Brutal::with_options(control, FallbackCongestion::Cubic, false, now, 1200);
        brutal.observe_ack(now, srtt);
        brutal
    }

    fn quinn_default_cubic(now: Instant) -> Cubic {
        Cubic::new(Arc::new(CubicConfig::default()), now, 1200)
    }

    #[test]
    fn bandwidth_direction_matches_upstream_max_tx_max_rx() {
        let bandwidth = Bandwidth::from_mbps(Some(8), Some(4)).unwrap();
        assert_eq!(bandwidth.tx_bytes_per_sec(), 1_000_000);
        assert_eq!(bandwidth.rx_bytes_per_sec(), 500_000);

        assert_eq!(negotiate_tx_bytes(2_000_000, bandwidth, false), 1_000_000);
        assert_eq!(negotiate_tx_bytes(400_000, bandwidth, false), 400_000);
        assert_eq!(negotiate_tx_bytes(2_000_000, bandwidth, true), 0);
        assert_eq!(
            negotiate_tx_bytes(2_000_000, Bandwidth::new(0, 4_000_000).unwrap(), false),
            2_000_000
        );
    }

    #[test]
    fn rejects_upstream_minimum_bandwidth_violations() {
        assert!(Bandwidth::new(65_536 * 8 - 1, 0).is_err());
        assert!(Bandwidth::new(0, 65_536 * 8 - 1).is_err());
        assert!(Bandwidth::new(65_536 * 8, 65_536 * 8).is_ok());
    }

    #[test]
    fn window_and_independent_pacer_match_upstream_2bdp() {
        let brutal = controller(1_000_000, Duration::from_millis(100));
        let upstream_window = 1_000_000f64 * 0.1 * UPSTREAM_CWND_MULTIPLIER / 1.0;
        assert_eq!(brutal.ack_rate(), 1.0);
        assert_eq!(brutal.window() as f64, upstream_window);
        assert_eq!(brutal.window(), 200_000);
        assert_eq!(brutal.pacing_rate(), Some(1_000_000));
    }

    #[test]
    fn no_rtt_uses_upstream_initial_window() {
        let control = BrutalControl::new();
        control.set_rate(1_000_000);
        let brutal = Brutal::with_options(
            control,
            FallbackCongestion::Cubic,
            false,
            Instant::now(),
            1200,
        );
        assert_eq!(brutal.window(), INITIAL_CWND);
        assert_eq!(brutal.pacing_rate(), Some(1_000_000));
    }

    #[test]
    fn rtt_is_taken_from_ack_callback_not_sampled() {
        let control = BrutalControl::new();
        control.set_rate(1_000_000);
        let now = Instant::now();
        let mut brutal = Brutal::with_options(control, FallbackCongestion::Cubic, false, now, 1200);
        brutal.observe_ack(now, Duration::from_millis(50));
        assert_eq!(brutal.window(), 100_000);
        brutal.observe_ack(now, Duration::from_millis(200));
        assert_eq!(brutal.window(), 400_000);
    }

    #[test]
    fn insufficient_samples_do_not_compensate_loss() {
        let control = BrutalControl::new();
        control.set_rate(1_000_000);
        let now = Instant::now();
        let mut brutal = Brutal::with_options(control, FallbackCongestion::Cubic, false, now, 1200);
        brutal.srtt = Some(Duration::from_millis(100));
        brutal.record_ack_rate(now, 10, 39);
        assert_eq!(brutal.ack_rate(), 1.0, "少于 50 个样本时上游不补偿");
        assert_eq!(brutal.window(), 200_000);
    }

    #[test]
    fn loss_compensation_and_disable_flag_behave_as_upstream() {
        let mut brutal = controller(1_000_000, Duration::from_millis(100));
        let now = Instant::now();
        brutal.record_ack_rate(now, 50, 50);
        assert_eq!(brutal.ack_rate(), MIN_ACK_RATE);
        assert_eq!(brutal.window(), 250_000);
        assert_eq!(brutal.pacing_rate(), Some(1_250_000));
        assert_eq!(brutal.metrics().pacing_rate, Some(10_000_000));

        // 禁用丢包补偿时，即使大量丢包也不放大窗口或 pacing 速率。
        let control = BrutalControl::new();
        control.set_rate(1_000_000);
        let mut no_comp = Brutal::with_options(
            control,
            FallbackCongestion::Bbr(BbrProfile::Standard),
            true,
            now,
            1200,
        );
        no_comp.observe_ack(now, Duration::from_millis(100));
        for _ in 0..80 {
            no_comp.on_packet_lost(now, 100);
        }
        assert_eq!(no_comp.ack_rate(), 1.0);
        assert_eq!(no_comp.window(), 200_000);
        assert_eq!(no_comp.pacing_rate(), Some(1_000_000));
    }

    #[test]
    fn per_packet_loss_callback_counts_small_packets_exactly() {
        let control = BrutalControl::new();
        control.set_rate(1_000_000);
        let now = Instant::now();
        let mut brutal =
            Brutal::with_options(control.clone(), FallbackCongestion::Cubic, false, now, 1200);
        for _ in 0..60 {
            brutal.observe_ack(now, Duration::from_millis(100));
        }
        // 40 个仅 100 字节的小丢包：逐包回调精确计 40，不再按 MTU 误折算为 4。
        for _ in 0..40 {
            brutal.on_packet_lost(now, 100);
        }
        let acked: u64 = brutal.tracker.slots.iter().map(|slot| slot.ack_count).sum();
        let lost: u64 = brutal
            .tracker
            .slots
            .iter()
            .map(|slot| slot.loss_count)
            .sum();
        assert_eq!(acked, 60);
        assert_eq!(lost, 40);
        assert_eq!(brutal.ack_rate(), 0.6f64.max(MIN_ACK_RATE));
        assert_eq!(brutal.window(), 250_000);
    }

    #[test]
    fn rate_zero_delegates_to_configured_fallback_and_disables_custom_pacer() {
        let control = BrutalControl::new();
        let now = Instant::now();
        let mut brutal =
            Brutal::with_options(control.clone(), FallbackCongestion::Cubic, false, now, 1200);
        let mut cubic = quinn_default_cubic(now);

        assert_eq!(brutal.pacing_rate(), None);
        assert_eq!(brutal.initial_window(), cubic.initial_window());
        assert_eq!(brutal.window(), cubic.window());

        brutal.on_congestion_event(now, now, false, 1200);
        cubic.on_congestion_event(now, now, false, 1200);
        assert_eq!(brutal.window(), cubic.window());

        brutal.on_mtu_update(1500);
        cubic.on_mtu_update(1500);
        assert_eq!(brutal.window(), cubic.window());

        control.set_rate(1_000_000);
        brutal.observe_ack(now, Duration::from_millis(100));
        assert_eq!(brutal.window(), 200_000);
        assert_eq!(brutal.pacing_rate(), Some(1_000_000));
        control.set_rate(0);
        assert_eq!(brutal.window(), cubic.window());
        assert_eq!(brutal.pacing_rate(), None);
    }

    #[test]
    fn pre_auth_losses_do_not_pollute_brutal_samples() {
        let control = BrutalControl::new();
        let now = Instant::now();
        let mut brutal =
            Brutal::with_options(control.clone(), FallbackCongestion::Cubic, false, now, 1200);
        for _ in 0..200 {
            brutal.on_packet_lost(now, 1200);
        }
        assert_eq!(brutal.ack_rate(), 1.0);

        control.set_rate(1_000_000);
        brutal.observe_ack(now, Duration::from_millis(100));
        for _ in 0..60 {
            brutal.on_packet_lost(now, 1200);
        }
        assert_eq!(brutal.ack_rate(), MIN_ACK_RATE);
    }

    #[test]
    fn bbr_batched_acks_estimate_true_rate_expose_pacing_and_decay() {
        let control = BrutalControl::new();
        let t0 = Instant::now();
        let mut brutal = Brutal::with_options(
            control,
            FallbackCongestion::Bbr(BbrProfile::Standard),
            false,
            t0,
            1452,
        );
        let rtt = RttEstimator::new(Duration::from_millis(1));

        // 首个 ACK 建立采样窗口基线，且不得在建连首包立刻错误进入 ProbeRtt（否则窗口坍缩至 4*MTU）。
        brutal.on_sent(t0, 1452, 1);
        brutal.on_ack(t0 + Duration::from_millis(1), t0, 1452, false, &rtt);
        brutal.on_end_acks(t0 + Duration::from_millis(1), 0, false, Some(1));
        assert!(
            brutal.window() >= 32 * 1200,
            "首个 ACK 不得立刻触发 ProbeRtt 坍缩窗口: {}",
            brutal.window()
        );

        // 模拟 quic-go 聚合 ACK：1 ms 内单帧确认 40 个 1452B 包（约 58 MB/s）。
        let t_ack = t0 + Duration::from_millis(2);
        let sent_base = t0 + Duration::from_millis(1);
        for i in 0..40u64 {
            let sent = sent_base + Duration::from_micros(i * 25);
            brutal.on_sent(sent, 1452, 2 + i);
            brutal.on_ack(t_ack, sent, 1452, false, &rtt);
        }
        brutal.on_end_acks(t_ack, 0, false, Some(41));

        let pace = brutal
            .pacing_rate()
            .expect("BBR 回退控制器必须向 Pacer 暴露真实 pacing_rate");
        // Startup 阶段 high_gain = 2.885，按 ~58 MB/s 推算 pacing_rate 应在合理区间。
        assert!(
            (45_000_000..=250_000_000).contains(&pace),
            "40 包批量 ACK 后 BBR pacing_rate 失真: {pace}"
        );

        // 20us 紧邻的压缩 ACK 不得触发多 Gbps 尖峰。
        let t_comp = t_ack + Duration::from_micros(20);
        brutal.on_sent(sent_base + Duration::from_millis(1), 1452 * 10, 51);
        brutal.on_ack(
            t_comp,
            sent_base + Duration::from_millis(1),
            1452 * 10,
            false,
            &rtt,
        );
        brutal.on_end_acks(t_comp, 0, false, Some(51));
        assert_eq!(brutal.pacing_rate(), Some(pace));

        // 连续 15 轮低速样本（约 2 MB/s），验证 10 轮 MinMax 窗口能够自然回落。
        let mut t = t_ack;
        let mut pn = 51u64;
        for _ in 0..15 {
            t += Duration::from_millis(5);
            pn += 1;
            let sent = t - Duration::from_millis(2);
            brutal.on_sent(sent, 10_000, pn);
            brutal.on_ack(t, sent, 10_000, false, &rtt);
            brutal.on_end_acks(t, 0, false, Some(pn));
        }
        let decayed = brutal.pacing_rate().unwrap_or(0);
        assert!(
            decayed < pace / 2,
            "10 轮后陈旧峰值应回落: peak={pace}, decayed={decayed}"
        );
    }
}
