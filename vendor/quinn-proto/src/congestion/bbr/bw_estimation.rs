use std::fmt::{Debug, Display, Formatter};

use super::min_max::MinMax;
use crate::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub(crate) struct BandwidthEstimation {
    total_acked: u64,
    acked_at_last_window: u64,
    sample_bytes: u64,
    window_start_ack_time: Option<Instant>,
    window_start_sent_time: Option<Instant>,
    latest_sent_time: Option<Instant>,
    max_filter: MinMax,
}

impl BandwidthEstimation {
    pub(crate) fn on_sent(&mut self, _now: Instant, _bytes: u64) {}

    pub(crate) fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        _round: u64,
        _app_limited: bool,
    ) {
        self.total_acked = self.total_acked.saturating_add(bytes);
        if self.window_start_ack_time.is_none() {
            self.window_start_ack_time = Some(now);
            self.window_start_sent_time = Some(sent);
            self.latest_sent_time = Some(sent);
            return;
        }
        self.sample_bytes = self.sample_bytes.saturating_add(bytes);
        self.latest_sent_time = Some(match self.latest_sent_time {
            Some(prev) if prev >= sent => prev,
            _ => sent,
        });
    }

    pub(crate) fn bytes_acked_this_window(&self) -> u64 {
        self.total_acked - self.acked_at_last_window
    }

    pub(crate) fn end_acks(
        &mut self,
        now: Instant,
        min_rtt: Duration,
        current_round: u64,
        app_limited: bool,
    ) {
        self.acked_at_last_window = self.total_acked;
        let (Some(start_ack), Some(start_sent), Some(latest_sent)) = (
            self.window_start_ack_time,
            self.window_start_sent_time,
            self.latest_sent_time,
        ) else {
            return;
        };
        if self.sample_bytes == 0 {
            return;
        }
        let ack_elapsed = now.saturating_duration_since(start_ack);
        let send_elapsed = latest_sent.saturating_duration_since(start_sent);
        let interval = ack_elapsed.max(send_elapsed);
        // Reset baseline after long idle gaps carrying only a tiny probe/keepalive burst
        // so stale timestamps from before quiescence do not skew bandwidth estimates.
        if !min_rtt.is_zero()
            && interval > min_rtt.saturating_mul(8).max(Duration::from_millis(500))
            && self.sample_bytes <= 2 * 1500
        {
            self.sample_bytes = 0;
            self.window_start_ack_time = Some(now);
            self.window_start_sent_time = Some(latest_sent);
            return;
        }
        // Require a minimum sampling span so compressed/GRO ACK micro-bursts cannot
        // produce multi-Gbps spikes; accumulate bytes across back-to-back ACKs instead.
        let min_interval = (min_rtt / 2).clamp(Duration::from_micros(500), Duration::from_millis(10));
        if interval < min_interval {
            return;
        }
        if let Some(bandwidth) = Self::bw_from_delta(self.sample_bytes, interval) {
            // Standard BBR rule: feed every non-app-limited sample into MinMax so stale
            // peaks expire after the 10-round window; app-limited samples only raise max.
            if !app_limited || bandwidth > self.max_filter.get() {
                self.max_filter.update_max(current_round, bandwidth);
            }
        }
        self.sample_bytes = 0;
        self.window_start_ack_time = Some(now);
        self.window_start_sent_time = Some(latest_sent);
    }

    pub(crate) fn get_estimate(&self) -> u64 {
        self.max_filter.get()
    }

    pub(crate) const fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
        let window_duration_ns = delta.as_nanos();
        if window_duration_ns == 0 {
            return None;
        }
        let bytes_per_second = ((bytes as u128) * 1_000_000_000) / window_duration_ns;
        let clamped = if bytes_per_second > u64::MAX as u128 {
            u64::MAX
        } else {
            bytes_per_second as u64
        };
        Some(clamped)
    }
}

impl Display for BandwidthEstimation {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:.3} MB/s",
            self.get_estimate() as f32 / (1024 * 1024) as f32
        )
    }
}
