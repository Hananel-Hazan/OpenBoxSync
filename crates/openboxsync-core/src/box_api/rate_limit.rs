use super::types::{
    UploadWritePacingSnapshot, MAX_RATE_LIMIT_COOLDOWN, UPLOAD_WRITE_PACING_SNAPSHOT_MAX_AGE_SECS,
};
use super::BoxApiClient;
use crate::reconciler::CancelSignal;
use bytes::Bytes;
use rand::Rng;
use reqwest::header::{HeaderMap, RETRY_AFTER};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RateLimitBucket {
    /// General Box API (`api.box.com` metadata, folder creation, downloads, and chunked `PUT`
    /// part uploads, which do not share Box's 240/min upload-creation quota).
    General,
    /// Box upload-creation `POST` endpoints (`POST .../files/content`,
    /// `POST .../files/{id}/content`, `POST .../files/upload_sessions`,
    /// `POST .../files/{id}/upload_sessions`, and `POST .../files/upload_sessions/{id}/commit`),
    /// which share Box's ~240 uploads/min burst quota so bursts never stall chunked `PUT` part
    /// uploads or metadata requests.
    UploadWrite,
}

/// Initial per-request pacing applied to Box upload-creation `POST` endpoints after Box returns
/// a real quota-window `429` (`Retry-After >= 2s`), keeping sustained bulk uploads right beneath
/// Box's ~240 uploads/min ceiling without burst-and-retry waste while leaving unthrottled bursts
/// and local tests at full speed.
pub(super) const INITIAL_UPLOAD_WRITE_MIN_INTERVAL: Duration = Duration::from_millis(255);
pub(super) const MAX_UPLOAD_WRITE_MIN_INTERVAL: Duration = Duration::from_millis(1000);
/// Upper bound of the single-host Box ~240 uploads/min steady-state pacing regime (`320 ms`).
/// Floors learned above this ceiling indicate multi-host/shared-account contention (e.g. 2+
/// servers syncing the same Box account simultaneously) and use AIMD fairness control:
/// multiplicative rate decrease (`+8.3%` interval step-up) on `429` and additive rate increase
/// (`+0.20 req/s` per quiet probe) with gradual backoff halving up to `1000 ms`.
pub(super) const UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING: Duration = Duration::from_millis(320);
pub(super) const UPLOAD_WRITE_LEARNED_FLOOR_CAP: Duration = MAX_UPLOAD_WRITE_MIN_INTERVAL;
pub(super) const UPLOAD_WRITE_STEP_UP_COOLDOWN: Duration = Duration::from_secs(15);
pub(super) const UPLOAD_WRITE_RELAX_AFTER_QUIET: Duration = Duration::from_secs(300);
pub(super) const UPLOAD_WRITE_RELAX_STEP_INTERVAL: Duration = Duration::from_secs(120);
pub(super) const UPLOAD_WRITE_FLOOR_PROBE_AFTER_QUIET: Duration = Duration::from_secs(7200);
pub(super) const UPLOAD_WRITE_FLOOR_PROBE_MAX_BACKOFF_MULT: u32 = 12; // 12 × 2h = 24h cap
pub(super) const UPLOAD_WRITE_PROBE_VERIFY_WINDOW: Duration = Duration::from_secs(1800);
/// Contention-regime downward probing (`> 320 ms`): starts at 30 minutes (`30m -> 1h -> 2h -> 4h`
/// with per-process phase jitter up to `+12%`) and verifies over 20 minutes, using additive rate
/// increase (`+0.20 req/s` per probe) so slower hosts reclaim fair share faster than faster hosts
/// without 15-minute `429` sawtooth oscillations.
pub(super) const UPLOAD_WRITE_CONTENTION_PROBE_AFTER_QUIET: Duration = Duration::from_secs(1800);
pub(super) const UPLOAD_WRITE_CONTENTION_PROBE_MAX_BACKOFF_MULT: u32 = 8; // 8 × 30m = 4h cap
/// Above `600 ms` (`< 1.67 req/s`), a host is deeply starved relative to Box's ~4 req/s shared
/// quota, so rejected-probe backoff caps at `4×` (`2h`) instead of `8×` (`4h`) so it reclaims
/// fair share promptly instead of staying pinned at `1 req/s` for a full day.
pub(super) const UPLOAD_WRITE_DEEP_STARVATION_FLOOR: Duration = Duration::from_millis(600);
pub(super) const UPLOAD_WRITE_DEEP_STARVATION_MAX_BACKOFF_MULT: u32 = 4; // 4 × 30m = 2h cap
pub(super) const UPLOAD_WRITE_CONTENTION_PROBE_VERIFY_WINDOW: Duration = Duration::from_secs(1200);
pub(super) const UPLOAD_WRITE_CONTENTION_ADDITIVE_RATE_STEP_PER_SEC: f64 = 0.20;
pub(super) const UPLOAD_WRITE_IDLE_RESET_AFTER: Duration = Duration::from_secs(1800);
pub(super) const UPLOAD_WRITE_MIN_RELAX_FLOOR: Duration = Duration::from_millis(50);

pub(super) fn aimd_probe_floor_ms(cur_floor_ms: u64, in_contention_regime: bool) -> u64 {
    if in_contention_regime {
        let cur_rate = 1000.0 / (cur_floor_ms.max(1) as f64);
        let next_rate = cur_rate + UPLOAD_WRITE_CONTENTION_ADDITIVE_RATE_STEP_PER_SEC;
        let probed = (1000.0 / next_rate).round() as u64;
        probed
            .min(cur_floor_ms.saturating_sub(5))
            .max(INITIAL_UPLOAD_WRITE_MIN_INTERVAL.as_millis() as u64)
    } else {
        cur_floor_ms * 19 / 20
    }
}

fn contention_probe_jitter_pct() -> u64 {
    // Deterministic per-process phase offset (`0..=12%`) so two hosts that restarted together
    // probe slightly out of phase instead of slamming Box's quota window on the exact same second.
    u64::from(std::process::id() % 13)
}

pub(super) fn rate_limit_bucket_for_request(
    method: &reqwest::Method,
    url: &reqwest::Url,
) -> RateLimitBucket {
    if *method == reqwest::Method::POST {
        let p = url.path();
        let is_direct_upload =
            p.ends_with("/files/content") || (p.contains("/files/") && p.ends_with("/content"));
        let is_session_create = p.ends_with("/files/upload_sessions")
            || (p.contains("/files/") && p.ends_with("/upload_sessions"));
        let is_session_commit = p.contains("/files/upload_sessions/") && p.ends_with("/commit");
        if is_direct_upload || is_session_create || is_session_commit {
            return RateLimitBucket::UploadWrite;
        }
    }
    RateLimitBucket::General
}

/// Returns `true` for chunked upload part `PUT` requests (`/files/upload_sessions/{id}`),
/// which belong to `RateLimitBucket::General` (not throttled by Box's 240/min upload-creation
/// quota) yet represent active Box upload traffic that must keep the upload-write idle-reset
/// clock alive across multi-GB transfers.
pub(super) fn is_chunked_upload_part_request(method: &reqwest::Method, url: &reqwest::Url) -> bool {
    *method == reqwest::Method::PUT && url.path().contains("/files/upload_sessions/")
}

#[derive(Debug, Default)]
pub(super) struct RateLimitThrottleState {
    pub(super) cooldown_until: Option<tokio::time::Instant>,
    pub(super) upload_write_cooldown_until: Option<tokio::time::Instant>,
    pub(super) upload_write_min_interval: Duration,
    /// Learned steady-state spacing floor derived from real quota-window `429` responses so
    /// continuous bulk uploads do not sawtooth back past Box's ~240/min ceiling every 5 minutes.
    pub(super) upload_write_learned_floor: Duration,
    pub(super) next_upload_write_slot: Option<tokio::time::Instant>,
    pub(super) last_upload_write_request_at: Option<tokio::time::Instant>,
    pub(super) last_upload_write_429_at: Option<tokio::time::Instant>,
    pub(super) last_upload_write_step_up_at: Option<tokio::time::Instant>,
    pub(super) last_upload_write_relax_at: Option<tokio::time::Instant>,
    pub(super) last_upload_write_floor_probe_at: Option<tokio::time::Instant>,
    /// Pre-probe stable floor remembered across the `UPLOAD_WRITE_PROBE_VERIFY_WINDOW` so a
    /// rejected probe snaps straight back without multi-step `429` oscillation.
    pub(super) upload_write_pre_probe_floor: Option<Duration>,
    /// Exponential backoff multiplier (`1 -> 2 -> 4 -> 8 -> 12` = `2h -> 24h`) on rejected probes,
    /// reset back to `1` once a probe survives cleanly past `UPLOAD_WRITE_PROBE_VERIFY_WINDOW`.
    pub(super) upload_write_probe_backoff_mult: u32,
    pub(super) recent_429_count: u32,
    pub(super) last_429_at: Option<tokio::time::Instant>,
}

const MAX_PACED_UPLOAD_SLICE_BYTES: usize = 64 * 1024;
const MIN_PACED_UPLOAD_SLICE_BYTES: usize = 4 * 1024;

/// Shared lock-free-when-unlimited GCRA bandwidth limiter (`0` = unlimited) coordinating smooth
/// upload and download pacing across concurrent fast-lane, heavy-lane, and FUSE hydration workers.
#[derive(Debug, Default)]
pub struct BandwidthLimiter {
    max_upload_bps: AtomicU64,
    max_download_bps: AtomicU64,
    upload_next_at: Mutex<Option<tokio::time::Instant>>,
    download_next_at: Mutex<Option<tokio::time::Instant>>,
    limit_changed: tokio::sync::Notify,
}

impl BandwidthLimiter {
    pub fn new(max_upload_kbps: u64, max_download_kbps: u64) -> Self {
        let limiter = Self::default();
        limiter.set_limits_kbps(max_upload_kbps, max_download_kbps);
        limiter
    }

    /// Updates upload/download rate caps in KiB/s (`0` = unlimited) live without restarting workers.
    pub fn set_limits_kbps(&self, max_upload_kbps: u64, max_download_kbps: u64) {
        self.max_upload_bps
            .store(max_upload_kbps.saturating_mul(1024), Ordering::Relaxed);
        self.max_download_bps
            .store(max_download_kbps.saturating_mul(1024), Ordering::Relaxed);
        if let Ok(mut g) = self.upload_next_at.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.download_next_at.lock() {
            *g = None;
        }
        self.limit_changed.notify_waiters();
    }

    pub fn max_upload_bytes_per_sec(&self) -> u64 {
        self.max_upload_bps.load(Ordering::Relaxed)
    }

    pub fn max_download_bytes_per_sec(&self) -> u64 {
        self.max_download_bps.load(Ordering::Relaxed)
    }

    pub fn limits_kbps(&self) -> (u64, u64) {
        (
            self.max_upload_bytes_per_sec() / 1024,
            self.max_download_bytes_per_sec() / 1024,
        )
    }

    pub async fn acquire_upload(&self, bytes: usize) {
        acquire_gcra_slot(
            &self.upload_next_at,
            &self.max_upload_bps,
            &self.limit_changed,
            bytes,
        )
        .await;
    }

    pub async fn acquire_download(&self, bytes: usize) {
        acquire_gcra_slot(
            &self.download_next_at,
            &self.max_download_bps,
            &self.limit_changed,
            bytes,
        )
        .await;
    }
}

async fn acquire_gcra_slot(
    slot: &Mutex<Option<tokio::time::Instant>>,
    rate_bps_atomic: &AtomicU64,
    limit_changed: &tokio::sync::Notify,
    bytes: usize,
) {
    if bytes == 0 {
        return;
    }
    loop {
        let rate_bps = rate_bps_atomic.load(Ordering::Relaxed);
        if rate_bps == 0 {
            return;
        }
        // Register notification BEFORE computing wait_until so a concurrent `set_limits_kbps`
        // cannot be missed between reading the rate and sleeping.
        let notified = limit_changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let rate_bps_now = rate_bps_atomic.load(Ordering::Relaxed);
        if rate_bps_now == 0 {
            return;
        }

        let now = tokio::time::Instant::now();
        let advance_nanos = ((bytes as u128).saturating_mul(1_000_000_000u128)
            / (rate_bps_now as u128))
            .min(u64::MAX as u128) as u64;
        let advance = Duration::from_nanos(advance_nanos);
        let burst_window = Duration::from_millis(40);

        let wait_until = {
            let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
            let earliest = now.checked_sub(burst_window).unwrap_or(now);
            let base = guard.map(|t| t.max(earliest)).unwrap_or(now);
            let next = base + advance;
            *guard = Some(next);
            (next > now).then_some(next)
        };

        let Some(deadline) = wait_until else {
            return;
        };

        tokio::select! {
            biased;
            _ = notified => {
                // Rate cap changed live (e.g. raised or cleared); re-evaluate immediately.
                continue;
            }
            _ = tokio::time::sleep_until(deadline) => {
                return;
            }
        }
    }
}

pub(super) fn paced_upload_body(bytes: Bytes, limiter: Arc<BandwidthLimiter>) -> reqwest::Body {
    if limiter.max_upload_bytes_per_sec() == 0 || bytes.is_empty() {
        return reqwest::Body::from(bytes);
    }
    let stream =
        futures_util::stream::unfold((bytes, 0usize, limiter), |(buf, offset, lim)| async move {
            if offset >= buf.len() {
                return None;
            }
            let rate_bps = lim.max_upload_bytes_per_sec();
            let slice_size = if rate_bps == 0 {
                buf.len() - offset
            } else {
                // Keep per-slice pacing <= ~125ms so low caps (e.g. 4–16 KiB/s) stay smooth and
                // never trigger upstream HTTP read timeouts.
                ((rate_bps / 8) as usize)
                    .clamp(MIN_PACED_UPLOAD_SLICE_BYTES, MAX_PACED_UPLOAD_SLICE_BYTES)
            };
            let end = (offset + slice_size).min(buf.len());
            let slice = buf.slice(offset..end);
            lim.acquire_upload(slice.len()).await;
            Some((Ok::<Bytes, std::io::Error>(slice), (buf, end, lim)))
        });
    reqwest::Body::wrap_stream(stream)
}

pub(super) fn parse_retry_after(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if let Ok(secs) = raw.parse::<u64>() {
        return Some(secs);
    }
    if let Ok(float_secs) = raw.parse::<f64>() {
        if float_secs.is_finite() && float_secs >= 0.0 {
            return Some(float_secs.ceil() as u64);
        }
    }
    None
}

pub(super) fn backoff_delay(base: Duration, attempt: usize) -> Duration {
    let mult = 1u32.checked_shl(attempt as u32).unwrap_or(16).min(16);
    base.saturating_mul(mult)
}

pub(super) fn rate_limit_jitter(base: Duration) -> Duration {
    let max_jitter_ms = (base.as_millis() as u64 / 4).min(250);
    if max_jitter_ms == 0 {
        return Duration::from_millis(0);
    }
    Duration::from_millis(rand::thread_rng().gen_range(0..=max_jitter_ms))
}

impl BoxApiClient {
    /// Exports learned Box upload-write pacing state when non-zero and recently active, so the
    /// daemon can persist it across restarts and avoid cold-start `429` bursts.
    pub fn export_upload_write_pacing_snapshot(
        &self,
        now_unix_secs: i64,
    ) -> Option<UploadWritePacingSnapshot> {
        let guard = self.rate_limit_state.lock().ok()?;
        if guard.upload_write_learned_floor.is_zero() {
            return None;
        }
        let now = tokio::time::Instant::now();
        if guard.last_upload_write_request_at.is_some_and(|prev| {
            now.saturating_duration_since(prev) >= UPLOAD_WRITE_IDLE_RESET_AFTER
        }) {
            return None;
        }
        let floor_ms = (guard.upload_write_learned_floor.as_millis() as u64)
            .min(UPLOAD_WRITE_LEARNED_FLOOR_CAP.as_millis() as u64);
        let min_interval_ms = (guard.upload_write_min_interval.as_millis() as u64)
            .max(floor_ms)
            .min(MAX_UPLOAD_WRITE_MIN_INTERVAL.as_millis() as u64);
        Some(UploadWritePacingSnapshot {
            learned_floor_ms: floor_ms,
            min_interval_ms,
            probe_backoff_mult: guard.upload_write_probe_backoff_mult.max(1),
            saved_at_unix_secs: now_unix_secs,
        })
    }

    /// Restores a fresh persisted upload-write pacing snapshot on daemon startup. Returns `true`
    /// when applied and `false` when expired, invalid, or out-of-range.
    pub fn restore_upload_write_pacing_snapshot(
        &self,
        snapshot: &UploadWritePacingSnapshot,
        now_unix_secs: i64,
    ) -> bool {
        let min_valid_floor = INITIAL_UPLOAD_WRITE_MIN_INTERVAL.as_millis() as u64;
        if snapshot.learned_floor_ms < min_valid_floor {
            return false;
        }
        let age_secs = now_unix_secs.saturating_sub(snapshot.saved_at_unix_secs);
        if age_secs > UPLOAD_WRITE_PACING_SNAPSHOT_MAX_AGE_SECS
            || snapshot.saved_at_unix_secs > now_unix_secs.saturating_add(300)
        {
            return false;
        }
        let Ok(mut guard) = self.rate_limit_state.lock() else {
            return false;
        };
        let cap_ms = UPLOAD_WRITE_LEARNED_FLOOR_CAP.as_millis() as u64;
        let floor_ms = snapshot.learned_floor_ms.clamp(min_valid_floor, cap_ms);
        let interval_ms = snapshot.min_interval_ms.clamp(floor_ms, cap_ms);
        let now = tokio::time::Instant::now();
        let max_mult = if Duration::from_millis(floor_ms) > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING {
            UPLOAD_WRITE_CONTENTION_PROBE_MAX_BACKOFF_MULT
        } else {
            UPLOAD_WRITE_FLOOR_PROBE_MAX_BACKOFF_MULT
        };
        guard.upload_write_learned_floor = Duration::from_millis(floor_ms);
        guard.upload_write_min_interval = Duration::from_millis(interval_ms);
        guard.upload_write_probe_backoff_mult = snapshot.probe_backoff_mult.clamp(1, max_mult);
        guard.last_upload_write_request_at = Some(now);
        guard.last_upload_write_429_at = Some(now);
        guard.last_upload_write_floor_probe_at = Some(now);
        guard.upload_write_pre_probe_floor = None;
        guard.next_upload_write_slot = None;
        true
    }

    /// Returns the remaining shared actor-wide `429` cooldown duration, if currently active.
    pub fn active_rate_limit_cooldown_remaining(&self) -> Option<Duration> {
        let deadline = self
            .rate_limit_state
            .lock()
            .ok()
            .and_then(|guard| guard.cooldown_until)?;
        let now = tokio::time::Instant::now();
        (deadline > now).then(|| deadline - now)
    }

    /// Waits for any active actor-wide `429 Retry-After` cooldown to expire, honoring an optional
    /// [`CancelSignal`]. Re-checks on wake in case another worker extended the deadline while sleeping.
    /// Returns `false` if interrupted by `cancel`.
    pub async fn wait_for_rate_limit_cooldown_cancellable(
        &self,
        cancel: Option<&CancelSignal>,
    ) -> bool {
        self.wait_for_rate_limit_cooldown_in_bucket(RateLimitBucket::General, cancel)
            .await
    }

    pub(super) async fn wait_for_rate_limit_cooldown_in_bucket(
        &self,
        bucket: RateLimitBucket,
        cancel: Option<&CancelSignal>,
    ) -> bool {
        loop {
            if self.shutdown_cancel.is_cancelled() || cancel.is_some_and(CancelSignal::is_cancelled)
            {
                return false;
            }
            let deadline = {
                self.rate_limit_state
                    .lock()
                    .ok()
                    .and_then(|guard| match bucket {
                        RateLimitBucket::General => guard.cooldown_until,
                        RateLimitBucket::UploadWrite => guard.upload_write_cooldown_until,
                    })
            };
            let Some(until) = deadline else {
                return true;
            };
            let now = tokio::time::Instant::now();
            if until <= now {
                return true;
            }
            let remaining = until - now;
            let jitter = rate_limit_jitter(remaining);
            match cancel {
                Some(sig) => {
                    tokio::select! {
                        biased;
                        _ = self.shutdown_cancel.cancelled() => return false,
                        _ = sig.cancelled() => return false,
                        _ = tokio::time::sleep(remaining + jitter) => {}
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = self.shutdown_cancel.cancelled() => return false,
                        _ = tokio::time::sleep(remaining + jitter) => {}
                    }
                }
            }
        }
    }

    /// Refreshes the upload-write activity timestamp while active chunked upload parts (`PUT`)
    /// are transferring so a multi-gigabyte upload lasting `>= 30 min` never triggers a false
    /// idle reset that wipes the learned multi-host pacing floor back to zero.
    pub(super) fn record_active_upload_transfer_activity(&self) {
        if let Ok(mut guard) = self.rate_limit_state.lock() {
            if !guard.upload_write_learned_floor.is_zero()
                || !guard.upload_write_min_interval.is_zero()
            {
                guard.last_upload_write_request_at = Some(tokio::time::Instant::now());
            }
        }
    }

    pub(super) async fn wait_for_upload_write_pacing_slot(&self) -> bool {
        if self.shutdown_cancel.is_cancelled() {
            return false;
        }
        let mut reset_from_ms: Option<u64> = None;
        let mut probed_transition: Option<(u64, u64, bool)> = None;
        let sleep_until = {
            let Ok(mut guard) = self.rate_limit_state.lock() else {
                return true;
            };
            let now = tokio::time::Instant::now();
            // After a genuine idle period with zero upload traffic (neither small uploads nor
            // chunked part PUTs), clear learned pacing so future sporadic bursts run unthrottled.
            if guard.last_upload_write_request_at.is_some_and(|prev| {
                now.saturating_duration_since(prev) >= UPLOAD_WRITE_IDLE_RESET_AFTER
            }) {
                if !guard.upload_write_learned_floor.is_zero() {
                    reset_from_ms = Some(guard.upload_write_learned_floor.as_millis() as u64);
                }
                guard.upload_write_min_interval = Duration::ZERO;
                guard.upload_write_learned_floor = Duration::ZERO;
                guard.next_upload_write_slot = None;
                guard.last_upload_write_relax_at = None;
                guard.last_upload_write_floor_probe_at = None;
                guard.upload_write_pre_probe_floor = None;
                guard.upload_write_probe_backoff_mult = 0;
            }
            guard.last_upload_write_request_at = Some(now);
            if guard.upload_write_min_interval.is_zero() {
                drop(guard);
                if let Some(prev_ms) = reset_from_ms {
                    tracing::info!(
                        prev_floor_ms = prev_ms,
                        idle_secs = UPLOAD_WRITE_IDLE_RESET_AFTER.as_secs(),
                        "cleared learned Box upload pacing after genuine upload idle window"
                    );
                }
                return true;
            }
            // If a recent floor probe survived cleanly past the verification window without
            // triggering any `429`, commit the lower floor. In single-host steady state, reset
            // backoff to 1x; in multi-host contention, halve backoff gradually so one quiet dip
            // never restarts rapid `429` oscillation while genuine contention-exit still recovers.
            let verify_regime_floor = guard
                .upload_write_pre_probe_floor
                .unwrap_or(guard.upload_write_learned_floor);
            let verify_in_contention = verify_regime_floor > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING;
            let verify_window = if verify_in_contention {
                UPLOAD_WRITE_CONTENTION_PROBE_VERIFY_WINDOW
            } else {
                UPLOAD_WRITE_PROBE_VERIFY_WINDOW
            };
            if guard.upload_write_pre_probe_floor.is_some()
                && guard
                    .last_upload_write_floor_probe_at
                    .is_some_and(|probe_at| {
                        now.saturating_duration_since(probe_at) >= verify_window
                    })
            {
                guard.upload_write_pre_probe_floor = None;
                guard.upload_write_probe_backoff_mult = if verify_in_contention {
                    (guard.upload_write_probe_backoff_mult / 2).max(1)
                } else {
                    1
                };
            }
            // Runtime self-adaptation:
            // - Inside single-host steady regime (`<= 320 ms`), probe gently down by 5% after an
            //   exponentially backed-off quiet window (`2h -> 4h -> 8h -> 16h -> 24h`) so 24/7
            //   backups stay virtually 429-free while still discovering Box quota increases.
            // - Above `320 ms` (multi-host shared-account contention), use AIMD additive rate
            //   probing (`+0.20 req/s` every `30m -> 1h -> 2h -> 4h` + PID phase jitter; capped at
            //   `2h` when deeply starved above `600 ms`) so slower hosts reclaim fair share faster
            //   than faster hosts and both settle cleanly.
            let in_contention_regime =
                guard.upload_write_learned_floor > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING;
            let (base_probe_quiet, max_probe_mult) = if in_contention_regime {
                let cap = if guard.upload_write_learned_floor > UPLOAD_WRITE_DEEP_STARVATION_FLOOR {
                    UPLOAD_WRITE_DEEP_STARVATION_MAX_BACKOFF_MULT
                } else {
                    UPLOAD_WRITE_CONTENTION_PROBE_MAX_BACKOFF_MULT
                };
                (UPLOAD_WRITE_CONTENTION_PROBE_AFTER_QUIET, cap)
            } else {
                (
                    UPLOAD_WRITE_FLOOR_PROBE_AFTER_QUIET,
                    UPLOAD_WRITE_FLOOR_PROBE_MAX_BACKOFF_MULT,
                )
            };
            let probe_backoff = guard
                .upload_write_probe_backoff_mult
                .clamp(1, max_probe_mult);
            let base_quiet = base_probe_quiet.saturating_mul(probe_backoff);
            let probe_quiet = if in_contention_regime {
                let jitter_secs = base_quiet
                    .as_secs()
                    .saturating_mul(contention_probe_jitter_pct())
                    / 100;
                base_quiet.saturating_add(Duration::from_secs(jitter_secs))
            } else {
                base_quiet
            };
            if !guard.upload_write_learned_floor.is_zero()
                && guard
                    .last_upload_write_429_at
                    .is_some_and(|last| now.saturating_duration_since(last) >= probe_quiet)
                && guard
                    .last_upload_write_floor_probe_at
                    .is_none_or(|prev| now.saturating_duration_since(prev) >= probe_quiet)
            {
                guard.upload_write_pre_probe_floor = Some(guard.upload_write_learned_floor);
                let cur_floor_ms = guard.upload_write_learned_floor.as_millis() as u64;
                let probed_ms = aimd_probe_floor_ms(cur_floor_ms, in_contention_regime);
                guard.upload_write_learned_floor =
                    if probed_ms < UPLOAD_WRITE_MIN_RELAX_FLOOR.as_millis() as u64 {
                        Duration::ZERO
                    } else {
                        Duration::from_millis(probed_ms)
                    };
                guard.last_upload_write_floor_probe_at = Some(now);
                probed_transition = Some((
                    cur_floor_ms,
                    guard.upload_write_learned_floor.as_millis() as u64,
                    in_contention_regime,
                ));
            }
            if guard.last_upload_write_429_at.is_some_and(|last| {
                now.saturating_duration_since(last) >= UPLOAD_WRITE_RELAX_AFTER_QUIET
            }) && guard.last_upload_write_relax_at.is_none_or(|prev| {
                now.saturating_duration_since(prev) >= UPLOAD_WRITE_RELAX_STEP_INTERVAL
            }) {
                let floor = guard.upload_write_learned_floor;
                let relaxed_ms = (guard.upload_write_min_interval.as_millis() as u64) * 19 / 20;
                let candidate = if floor.is_zero()
                    && relaxed_ms < UPLOAD_WRITE_MIN_RELAX_FLOOR.as_millis() as u64
                {
                    Duration::ZERO
                } else {
                    Duration::from_millis(relaxed_ms).max(floor)
                };
                guard.upload_write_min_interval = candidate;
                guard.last_upload_write_relax_at = Some(now);
                if guard.upload_write_min_interval.is_zero() {
                    guard.next_upload_write_slot = None;
                    drop(guard);
                    if let Some((from_ms, to_ms, multi_host)) = probed_transition {
                        tracing::info!(
                            prev_floor_ms = from_ms,
                            next_floor_ms = to_ms,
                            multi_host,
                            "probed Box upload pacing floor downward after quiet window"
                        );
                    }
                    return true;
                }
            }
            let interval = guard.upload_write_min_interval;
            let floor = guard
                .upload_write_cooldown_until
                .map_or(now, |cd| cd.max(now));
            let slot = guard
                .next_upload_write_slot
                .map_or(floor, |next| next.max(floor));
            guard.next_upload_write_slot = Some(slot + interval);
            (slot > now).then_some(slot)
        };
        if let Some((from_ms, to_ms, multi_host)) = probed_transition {
            tracing::info!(
                prev_floor_ms = from_ms,
                next_floor_ms = to_ms,
                multi_host,
                "probed Box upload pacing floor downward after quiet window"
            );
        }
        if let Some(target) = sleep_until {
            tokio::select! {
                biased;
                _ = self.shutdown_cancel.cancelled() => return false,
                _ = tokio::time::sleep_until(target) => {}
            }
            return self
                .wait_for_rate_limit_cooldown_in_bucket(RateLimitBucket::UploadWrite, None)
                .await;
        }
        true
    }

    pub(super) fn record_rate_limit_cooldown(&self, delay: Duration) {
        self.record_rate_limit_cooldown_in_bucket(RateLimitBucket::General, delay, None);
    }

    pub(super) fn record_rate_limit_cooldown_in_bucket(
        &self,
        bucket: RateLimitBucket,
        delay: Duration,
        retry_after_secs: Option<u64>,
    ) {
        let capped = delay.min(MAX_RATE_LIMIT_COOLDOWN);
        let now = tokio::time::Instant::now();
        let until = now + capped;
        if let Ok(mut guard) = self.rate_limit_state.lock() {
            match bucket {
                RateLimitBucket::General => {
                    let should_extend =
                        guard.cooldown_until.is_none_or(|existing| until > existing);
                    if should_extend {
                        guard.cooldown_until = Some(until);
                    }
                    if guard.last_429_at.is_some_and(|prev| {
                        now.saturating_duration_since(prev) >= Duration::from_secs(60)
                    }) {
                        guard.recent_429_count = 0;
                    }
                    guard.recent_429_count = guard.recent_429_count.saturating_add(1).min(10);
                    guard.last_429_at = Some(now);
                }
                RateLimitBucket::UploadWrite => {
                    let should_extend = guard
                        .upload_write_cooldown_until
                        .is_none_or(|existing| until > existing);
                    if should_extend {
                        guard.upload_write_cooldown_until = Some(until);
                    }
                    if guard
                        .next_upload_write_slot
                        .is_none_or(|existing| until > existing)
                    {
                        guard.next_upload_write_slot = Some(until);
                    }
                    let verify_window = if guard
                        .upload_write_pre_probe_floor
                        .unwrap_or(guard.upload_write_learned_floor)
                        > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING
                    {
                        UPLOAD_WRITE_CONTENTION_PROBE_VERIFY_WINDOW
                    } else {
                        UPLOAD_WRITE_PROBE_VERIFY_WINDOW
                    };
                    let rejected_recent_probe =
                        guard.upload_write_pre_probe_floor.take().filter(|_| {
                            guard
                                .last_upload_write_floor_probe_at
                                .is_some_and(|probe_at| {
                                    now.saturating_duration_since(probe_at) < verify_window
                                })
                        });
                    guard.last_upload_write_429_at = Some(now);
                    guard.last_upload_write_floor_probe_at = Some(now);
                    let mut pacing_change: Option<(&'static str, u64, u64, u64, u32)> = None;
                    if retry_after_secs.is_some_and(|s| s >= 2) {
                        let prev_floor_ms = guard.upload_write_learned_floor.as_millis() as u64;
                        if let Some(prev_stable_floor) = rejected_recent_probe {
                            let next_floor = if prev_stable_floor
                                > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING
                            {
                                // In multi-host contention, apply true AIMD multiplicative
                                // decrease (`+10%`) from the probed floor without clamping back
                                // down to `prev_stable_floor`:
                                // - A host hogging more than half the quota (`< 500 ms`) backs off
                                //   strictly slower (`(r + 0.20) / 1.10 < r`), yielding share.
                                // - A starved host (`> 500 ms`) retains real speed gain
                                //   (`(r + 0.20) / 1.10 > r`), reclaiming share.
                                // - At 50/50 fair share (`500 ms` = `2.0 req/s`),
                                //   `(2.0 + 0.20) / 1.10 = 2.0` is an exact fixed point!
                                let probed_ms = guard.upload_write_learned_floor.as_millis() as u64;
                                let stepped_ms = probed_ms.saturating_add((probed_ms / 10).max(5));
                                Duration::from_millis(stepped_ms)
                                    .min(UPLOAD_WRITE_LEARNED_FLOOR_CAP)
                            } else {
                                let cur_ms = guard.upload_write_min_interval.as_millis() as u64;
                                Duration::from_millis(cur_ms.saturating_add(5))
                                    .max(prev_stable_floor)
                                    .min(UPLOAD_WRITE_LEARNED_FLOOR_CAP)
                            };
                            guard.upload_write_learned_floor = next_floor;
                            let next_ms = if next_floor > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING {
                                (next_floor.as_millis() as u64 * 110 / 100)
                                    .max(next_floor.as_millis() as u64 + 10)
                            } else {
                                (next_floor.as_millis() as u64 * 115 / 100)
                                    .max(next_floor.as_millis() as u64 + 10)
                            };
                            guard.upload_write_min_interval =
                                Duration::from_millis(next_ms).min(MAX_UPLOAD_WRITE_MIN_INTERVAL);
                            let max_mult = if next_floor > UPLOAD_WRITE_DEEP_STARVATION_FLOOR {
                                UPLOAD_WRITE_DEEP_STARVATION_MAX_BACKOFF_MULT
                            } else if next_floor > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING {
                                UPLOAD_WRITE_CONTENTION_PROBE_MAX_BACKOFF_MULT
                            } else {
                                UPLOAD_WRITE_FLOOR_PROBE_MAX_BACKOFF_MULT
                            };
                            guard.upload_write_probe_backoff_mult = guard
                                .upload_write_probe_backoff_mult
                                .max(1)
                                .saturating_mul(2)
                                .min(max_mult);
                            guard.last_upload_write_step_up_at = Some(now);
                            pacing_change = Some((
                                "probe_rejected",
                                prev_floor_ms,
                                guard.upload_write_learned_floor.as_millis() as u64,
                                guard.upload_write_min_interval.as_millis() as u64,
                                guard.upload_write_probe_backoff_mult,
                            ));
                        } else if guard.upload_write_min_interval.is_zero() {
                            guard.upload_write_min_interval = INITIAL_UPLOAD_WRITE_MIN_INTERVAL;
                            guard.upload_write_learned_floor = guard
                                .upload_write_learned_floor
                                .max(INITIAL_UPLOAD_WRITE_MIN_INTERVAL);
                            guard.upload_write_probe_backoff_mult =
                                guard.upload_write_probe_backoff_mult.max(1);
                            guard.last_upload_write_step_up_at = Some(now);
                            pacing_change = Some((
                                "engaged",
                                prev_floor_ms,
                                guard.upload_write_learned_floor.as_millis() as u64,
                                guard.upload_write_min_interval.as_millis() as u64,
                                guard.upload_write_probe_backoff_mult,
                            ));
                        } else if guard.last_upload_write_step_up_at.is_none_or(|prev| {
                            now.saturating_duration_since(prev) >= UPLOAD_WRITE_STEP_UP_COOLDOWN
                        }) {
                            let cur_ms = guard.upload_write_min_interval.as_millis() as u64;
                            let single_host_ceiling_ms =
                                UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING.as_millis() as u64;
                            if cur_ms >= single_host_ceiling_ms {
                                // Above the single-host ceiling (`>= 320 ms`), step the learned
                                // floor proportionally (`+10%`) from `learned_floor` itself rather
                                // than compounding on top of an already-inflated temporary
                                // `min_interval` (`+15% + 8.3%`), so back-to-back multi-host `429`
                                // hits converge smoothly without crushing a yielding host to `1s`.
                                let base_floor_ms = prev_floor_ms.max(single_host_ceiling_ms);
                                let floor_step = (base_floor_ms / 10).max(5);
                                let next_floor =
                                    Duration::from_millis(base_floor_ms.saturating_add(floor_step))
                                        .min(UPLOAD_WRITE_LEARNED_FLOOR_CAP);
                                guard.upload_write_learned_floor =
                                    guard.upload_write_learned_floor.max(next_floor);
                                let floor_now_ms =
                                    guard.upload_write_learned_floor.as_millis() as u64;
                                let next_ms = (floor_now_ms * 110 / 100).max(floor_now_ms + 10);
                                guard.upload_write_min_interval = Duration::from_millis(next_ms)
                                    .min(MAX_UPLOAD_WRITE_MIN_INTERVAL);
                            } else {
                                // Inside single-host steady bounds (`< 320 ms`), nudge the learned
                                // floor tightly (`+5 ms`) to stay close to Box's ~240/min ceiling.
                                let next_floor = Duration::from_millis(cur_ms.saturating_add(5))
                                    .min(UPLOAD_WRITE_LEARNED_FLOOR_CAP);
                                guard.upload_write_learned_floor =
                                    guard.upload_write_learned_floor.max(next_floor);
                                let next_ms = (cur_ms * 115 / 100).max(cur_ms + 10);
                                guard.upload_write_min_interval = Duration::from_millis(next_ms)
                                    .min(MAX_UPLOAD_WRITE_MIN_INTERVAL);
                            }
                            guard.last_upload_write_step_up_at = Some(now);
                            pacing_change = Some((
                                "step_up",
                                prev_floor_ms,
                                guard.upload_write_learned_floor.as_millis() as u64,
                                guard.upload_write_min_interval.as_millis() as u64,
                                guard.upload_write_probe_backoff_mult,
                            ));
                        }
                    }
                    drop(guard);
                    if let Some((reason, prev_floor_ms, floor_ms, min_interval_ms, backoff_mult)) =
                        pacing_change
                    {
                        let multi_host = Duration::from_millis(floor_ms)
                            > UPLOAD_WRITE_SINGLE_HOST_FLOOR_CEILING;
                        tracing::info!(
                            reason,
                            prev_floor_ms,
                            floor_ms,
                            min_interval_ms,
                            backoff_mult,
                            multi_host,
                            "updated adaptive Box upload-write pacing after 429"
                        );
                    }
                }
            }
        }
    }

    /// Computes an adaptive crawl concurrency limit that steps down (`max -> 3 -> 2 -> 1`)
    /// during Box HTTP `429` bursts and smoothly recovers after 30–60s of quiet traffic.
    pub fn effective_crawl_concurrency(&self, max_concurrency: usize) -> usize {
        let cap = max_concurrency.max(1);
        if cap <= 1 {
            return 1;
        }
        let now = tokio::time::Instant::now();
        let Ok(mut guard) = self.rate_limit_state.lock() else {
            return cap;
        };
        let Some(last) = guard.last_429_at else {
            return cap;
        };
        let elapsed = now.saturating_duration_since(last);
        if elapsed >= Duration::from_secs(60) {
            guard.recent_429_count = 0;
            guard.last_429_at = None;
            return cap;
        }
        let effective_hits = if elapsed >= Duration::from_secs(30) {
            guard.recent_429_count / 2
        } else {
            guard.recent_429_count
        };
        match effective_hits {
            0 => cap,
            1..=2 => cap.min(3),
            3..=4 => cap.min(2),
            _ => 1,
        }
    }
}
