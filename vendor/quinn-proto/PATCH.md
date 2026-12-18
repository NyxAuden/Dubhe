# Local patch on quinn-proto 0.11.19 (MIT OR Apache-2.0)

Minimal hooks added to `quinn_proto::congestion::Controller` and `Pacer` so Hysteria2 Brutal
can implement upstream-equivalent pacing and per-packet loss tracking without altering default
Cubic / BBR / NewReno behavior:

1. `Controller::on_packet_lost(&mut self, now: Instant, bytes: u64)` (default no-op): called once
   per lost ack-eliciting packet (`info.size > 0`) inside `detect_lost_packets`.
2. `Controller::pacing_rate(&self) -> Option<u64>` (default `None`): returns an explicit target
   pacing rate in bytes/sec. When `Some(rate)` (`rate > 0`), `Pacer::delay_with_rate` refills its
   token bucket directly at `rate` bytes/sec instead of deriving pacing from `window * 1.25 / srtt`.
   When `None`, original `Pacer` behavior is completely unchanged.
3. `BbrProfile` (`Conservative`, `Standard`, `Aggressive`) and `BbrConfig::profile(&mut self, BbrProfile)`:
   optional BBR gain profile selection (`Standard` preserves exact upstream gains).
4. `Bbr` delivery-rate & pacing fixes:
   - Wire `Bbr::pacing_rate(&self) -> Option<u64>` into `Controller::pacing_rate()` so `Pacer`
     honors BBR's `pacing_gain` (Drain / Cruise / Probe) instead of pacing at `cwnd * 1.25 / srtt`.
   - Fix `BandwidthEstimation` to measure delivery rate per ACK sampling window (`end_acks`) rather
     than per-packet `now - prev_acked_time`, preventing 40x underestimation on batched ACKs
     (`quic-go`), ACK-compression spikes, and locked `MinMax` peaks that never decayed.
   - Fix Startup `self.cwnd < target_window` comparison (was comparing `self.cwnd_gain`), initialize
     `min_rtt` and `probe_rtt_last_started_at` on the first RTT sample (preventing an immediate
     200ms `ProbeRtt` stall on connection start), and default `BbrConfig::initial_window` to 32 packets (~38 KiB).
5. Upstream flow-control fix (`quinn-rs/quinn` commit `48ce7bb`, 2026-12-18):
   - In `StreamsState::set_receive_window`, pay off `receive_window_shrink_debt` before granting
     additional `local_max_data` credit when expanding the receive window after an earlier shrink.
   - Silence deprecation lint on `rustls::ConnectionCommon::read_hs` under `rustls 0.23.49`.
