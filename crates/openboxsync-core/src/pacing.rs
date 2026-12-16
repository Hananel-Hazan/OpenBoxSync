//! Time-of-day bandwidth schedules, metered-network detection, and battery-aware pacing policy.
//!
//! Pure evaluation functions (`evaluate_effective_pacing`, `next_schedule_transition_delay`) are
//! deterministic and platform-neutral. Lightweight OS power probes read Linux `/sys/class/power_supply`
//! (zero D-Bus or subprocess overhead) and Windows `GetSystemPowerStatus` + `INetworkCostManager`
//! without adding any external C/WinRT crate dependencies.

use chrono::{Datelike, Local, Timelike, Weekday};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

/// Maximum number of time-of-day schedule rules stored in [`AdaptivePacingPolicy`].
pub const MAX_BANDWIDTH_SCHEDULE_RULES: usize = 16;
/// Minimum allowed low-battery threshold percentage (`5%`).
pub const MIN_LOW_BATTERY_THRESHOLD_PCT: u8 = 5;
/// Maximum allowed low-battery threshold percentage (`95%`).
pub const MAX_LOW_BATTERY_THRESHOLD_PCT: u8 = 95;
/// Default low-battery percentage threshold (`20%`).
pub const DEFAULT_LOW_BATTERY_THRESHOLD_PCT: u8 = 20;
/// Default metered-network upload cap when set to `Throttle` (`512 KiB/s` = 0.5 MiB/s).
pub const DEFAULT_METERED_UPLOAD_KBPS: u64 = 512;
/// Default metered-network download cap when set to `Throttle` (`1024 KiB/s` = 1 MiB/s).
pub const DEFAULT_METERED_DOWNLOAD_KBPS: u64 = 1024;
/// Default on-battery (normal charge) upload cap when set to `Throttle` (`1024 KiB/s` = 1 MiB/s).
pub const DEFAULT_ON_BATTERY_UPLOAD_KBPS: u64 = 1024;
/// Default on-battery (normal charge) download cap when set to `Throttle` (`2048 KiB/s` = 2 MiB/s).
pub const DEFAULT_ON_BATTERY_DOWNLOAD_KBPS: u64 = 2048;
/// Default low-battery upload cap when set to `Throttle` (`256 KiB/s`).
pub const DEFAULT_LOW_BATTERY_UPLOAD_KBPS: u64 = 256;
/// Default low-battery download cap when set to `Throttle` (`512 KiB/s`).
pub const DEFAULT_LOW_BATTERY_DOWNLOAD_KBPS: u64 = 512;

fn default_true() -> bool {
    true
}

fn default_metered_upload_kbps() -> u64 {
    DEFAULT_METERED_UPLOAD_KBPS
}

fn default_metered_download_kbps() -> u64 {
    DEFAULT_METERED_DOWNLOAD_KBPS
}

fn default_low_battery_threshold_pct() -> u8 {
    DEFAULT_LOW_BATTERY_THRESHOLD_PCT
}

fn default_on_battery_upload_kbps() -> u64 {
    DEFAULT_ON_BATTERY_UPLOAD_KBPS
}

fn default_on_battery_download_kbps() -> u64 {
    DEFAULT_ON_BATTERY_DOWNLOAD_KBPS
}

fn default_low_battery_upload_kbps() -> u64 {
    DEFAULT_LOW_BATTERY_UPLOAD_KBPS
}

fn default_low_battery_download_kbps() -> u64 {
    DEFAULT_LOW_BATTERY_DOWNLOAD_KBPS
}

/// Days of the week a [`BandwidthScheduleRule`] applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleDays {
    #[default]
    EveryDay,
    Weekdays,
    Weekends,
}

impl ScheduleDays {
    pub const ALL: [Self; 3] = [Self::EveryDay, Self::Weekdays, Self::Weekends];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::EveryDay => "every_day",
            Self::Weekdays => "weekdays",
            Self::Weekends => "weekends",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::EveryDay => "Every Day",
            Self::Weekdays => "Weekdays (Mon-Fri)",
            Self::Weekends => "Weekends (Sat-Sun)",
        }
    }

    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "every-day" | "every_day" | "everyday" | "daily" | "all" => Some(Self::EveryDay),
            "weekdays" | "weekday" | "mon-fri" | "workdays" => Some(Self::Weekdays),
            "weekends" | "weekend" | "sat-sun" => Some(Self::Weekends),
            _ => None,
        }
    }

    pub fn matches_weekday(self, day: Weekday) -> bool {
        match self {
            Self::EveryDay => true,
            Self::Weekdays => matches!(
                day,
                Weekday::Mon | Weekday::Tue | Weekday::Wed | Weekday::Thu | Weekday::Fri
            ),
            Self::Weekends => matches!(day, Weekday::Sat | Weekday::Sun),
        }
    }
}

/// Action to take when a metered network or low-battery condition is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PacingConditionAction {
    /// Keep normal base or scheduled sync speed.
    #[default]
    Ignore,
    /// Cap uploads and downloads to the configured reduced KiB/s limits.
    Throttle,
    /// Pause background syncing automatically until the condition clears.
    Pause,
}

impl PacingConditionAction {
    pub const ALL: [Self; 3] = [Self::Ignore, Self::Throttle, Self::Pause];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Throttle => "throttle",
            Self::Pause => "pause",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ignore => "Keep Syncing Normally",
            Self::Throttle => "Slow Down",
            Self::Pause => "Pause Sync",
        }
    }

    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ignore" | "off" | "none" | "normal" => Some(Self::Ignore),
            "throttle" | "cap" | "limit" | "slow" => Some(Self::Throttle),
            "pause" | "stop" => Some(Self::Pause),
            _ => None,
        }
    }
}

/// A single local time-of-day bandwidth or pause window.
///
/// Supports both same-day windows (`start_minute < end_minute`, e.g. `08:00` to `18:00`) and
/// overnight wrap-around windows (`start_minute > end_minute`, e.g. `22:00` to `06:00`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BandwidthScheduleRule {
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub days: ScheduleDays,
    /// Minutes since local midnight (`0..=1439`).
    pub start_minute: u16,
    /// Minutes since local midnight (`1..=1440`; `1440` represents `24:00`).
    pub end_minute: u16,
    /// Upload cap in KiB/s (`0` = unlimited) while this schedule rule is active.
    #[serde(default)]
    pub max_upload_kbps: u64,
    /// Download cap in KiB/s (`0` = unlimited) while this schedule rule is active.
    #[serde(default)]
    pub max_download_kbps: u64,
    /// When `true`, pauses background syncing during this window.
    #[serde(default)]
    pub pause_sync: bool,
}

impl BandwidthScheduleRule {
    /// Preset: cap uploads/downloads during weekday business hours (`08:00` to `18:00`).
    pub fn preset_work_hours(max_upload_kbps: u64, max_download_kbps: u64) -> Self {
        Self {
            label: "Work hours".to_string(),
            enabled: true,
            days: ScheduleDays::Weekdays,
            start_minute: 8 * 60,
            end_minute: 18 * 60,
            max_upload_kbps,
            max_download_kbps,
            pause_sync: false,
        }
    }

    /// Preset: run full unlimited speed overnight (`22:00` to `06:00` every day).
    pub fn preset_overnight_unlimited() -> Self {
        Self {
            label: "Overnight full speed".to_string(),
            enabled: true,
            days: ScheduleDays::EveryDay,
            start_minute: 22 * 60,
            end_minute: 6 * 60,
            max_upload_kbps: 0,
            max_download_kbps: 0,
            pause_sync: false,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.start_minute >= 1440 {
            return Err(format!(
                "schedule start time {} is out of range (expected 00:00..23:59)",
                format_minute_hhmm(self.start_minute)
            ));
        }
        if self.end_minute == 0 || self.end_minute > 1440 {
            return Err(format!(
                "schedule end time {} is out of range (expected 00:01..24:00)",
                format_minute_hhmm(self.end_minute)
            ));
        }
        if self.start_minute == self.end_minute {
            return Err(format!(
                "schedule start and end time cannot both be {}",
                format_minute_hhmm(self.start_minute)
            ));
        }
        Ok(())
    }

    /// Returns `true` if this enabled rule matches the local `(weekday, minute_of_day)`.
    /// Overnight windows (`start_minute > end_minute`) evaluate the post-midnight tail against
    /// `weekday.pred()` so e.g. `Weekdays 22:00-06:00` covers Friday 22:00 through Saturday 06:00.
    pub fn matches_local_time(&self, weekday: Weekday, minute_of_day: u16) -> bool {
        if !self.enabled || self.start_minute == self.end_minute || minute_of_day >= 1440 {
            return false;
        }
        if self.start_minute < self.end_minute {
            self.days.matches_weekday(weekday)
                && minute_of_day >= self.start_minute
                && minute_of_day < self.end_minute
        } else {
            // Overnight wrap-around (e.g. 22:00 -> 06:00):
            // Evening segment belongs to `weekday`; early-morning segment belongs to `weekday.pred()`.
            (minute_of_day >= self.start_minute && self.days.matches_weekday(weekday))
                || (minute_of_day < self.end_minute && self.days.matches_weekday(weekday.pred()))
        }
    }

    pub fn display_name(&self) -> String {
        let range = format!(
            "{}-{}",
            format_minute_hhmm(self.start_minute),
            format_minute_hhmm(self.end_minute)
        );
        let lbl = self.label.trim();
        if lbl.is_empty() {
            format!("{} ({range})", self.days.label())
        } else {
            format!("{lbl} ({range})")
        }
    }
}

/// Parses `"HH:MM"` into minutes since midnight (`0..=1440`, allowing `"24:00"` for end times).
pub fn parse_hhmm_minute(raw: &str, allow_2400: bool) -> Result<u16, String> {
    let trimmed = raw.trim();
    let Some((h_str, m_str)) = trimmed.split_once(':') else {
        return Err(format!("invalid time `{raw}` (expected HH:MM, e.g. 08:30)"));
    };
    let h: u16 = h_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid hour in `{raw}` (expected 00..23)"))?;
    let m: u16 = m_str
        .trim()
        .parse()
        .map_err(|_| format!("invalid minute in `{raw}` (expected 00..59)"))?;
    if allow_2400 && h == 24 && m == 0 {
        return Ok(1440);
    }
    if h >= 24 || m >= 60 {
        return Err(format!(
            "time `{raw}` out of range (expected 00:00..{})",
            if allow_2400 { "24:00" } else { "23:59" }
        ));
    }
    Ok(h * 60 + m)
}

/// Formats minutes since midnight (`0..=1440`) as `"HH:MM"`.
pub fn format_minute_hhmm(minute: u16) -> String {
    let clamped = minute.min(1440);
    let h = clamped / 60;
    let m = clamped % 60;
    format!("{h:02}:{m:02}")
}

/// Persisted adaptive pacing policy combining time-of-day schedules, metered-network rules, and
/// three-tier laptop power rules (plugged in AC vs. on battery vs. low battery).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdaptivePacingPolicy {
    #[serde(default)]
    pub schedule_enabled: bool,
    #[serde(default)]
    pub schedule_rules: Vec<BandwidthScheduleRule>,
    #[serde(default)]
    pub metered_network_action: PacingConditionAction,
    #[serde(default = "default_metered_upload_kbps")]
    pub metered_upload_kbps: u64,
    #[serde(default = "default_metered_download_kbps")]
    pub metered_download_kbps: u64,
    /// Action when unplugged on battery above `low_battery_threshold_pct` (or when battery % is unknown).
    #[serde(default)]
    pub on_battery_action: PacingConditionAction,
    #[serde(default = "default_on_battery_upload_kbps")]
    pub on_battery_upload_kbps: u64,
    #[serde(default = "default_on_battery_download_kbps")]
    pub on_battery_download_kbps: u64,
    /// Action when unplugged on battery at or below `low_battery_threshold_pct`.
    #[serde(default)]
    pub low_battery_action: PacingConditionAction,
    #[serde(default = "default_low_battery_threshold_pct")]
    pub low_battery_threshold_pct: u8,
    #[serde(
        default = "default_low_battery_upload_kbps",
        alias = "battery_upload_kbps"
    )]
    pub low_battery_upload_kbps: u64,
    #[serde(
        default = "default_low_battery_download_kbps",
        alias = "battery_download_kbps"
    )]
    pub low_battery_download_kbps: u64,
}

impl Default for AdaptivePacingPolicy {
    fn default() -> Self {
        Self {
            schedule_enabled: false,
            schedule_rules: Vec::new(),
            metered_network_action: PacingConditionAction::Ignore,
            metered_upload_kbps: DEFAULT_METERED_UPLOAD_KBPS,
            metered_download_kbps: DEFAULT_METERED_DOWNLOAD_KBPS,
            on_battery_action: PacingConditionAction::Ignore,
            on_battery_upload_kbps: DEFAULT_ON_BATTERY_UPLOAD_KBPS,
            on_battery_download_kbps: DEFAULT_ON_BATTERY_DOWNLOAD_KBPS,
            low_battery_action: PacingConditionAction::Ignore,
            low_battery_threshold_pct: DEFAULT_LOW_BATTERY_THRESHOLD_PCT,
            low_battery_upload_kbps: DEFAULT_LOW_BATTERY_UPLOAD_KBPS,
            low_battery_download_kbps: DEFAULT_LOW_BATTERY_DOWNLOAD_KBPS,
        }
    }
}

impl AdaptivePacingPolicy {
    /// Returns `true` if any schedule, metered-network, or battery pacing rule is active.
    pub fn has_any_active_automation(&self) -> bool {
        self.has_active_schedule() || self.needs_environment_probe()
    }

    pub fn has_active_schedule(&self) -> bool {
        self.schedule_enabled && self.schedule_rules.iter().any(|r| r.enabled)
    }

    pub fn needs_metered_probe(&self) -> bool {
        self.metered_network_action != PacingConditionAction::Ignore
    }

    pub fn needs_battery_probe(&self) -> bool {
        self.on_battery_action != PacingConditionAction::Ignore
            || self.low_battery_action != PacingConditionAction::Ignore
    }

    pub fn needs_environment_probe(&self) -> bool {
        self.needs_metered_probe() || self.needs_battery_probe()
    }

    pub fn normalized(mut self) -> Result<Self, String> {
        if self.schedule_rules.len() > MAX_BANDWIDTH_SCHEDULE_RULES {
            return Err(format!(
                "at most {MAX_BANDWIDTH_SCHEDULE_RULES} bandwidth schedule rules are allowed"
            ));
        }
        for rule in &mut self.schedule_rules {
            rule.label = rule.label.trim().chars().take(64).collect();
            rule.validate()?;
        }
        self.low_battery_threshold_pct = self
            .low_battery_threshold_pct
            .clamp(MIN_LOW_BATTERY_THRESHOLD_PCT, MAX_LOW_BATTERY_THRESHOLD_PCT);
        Ok(self)
    }
}

/// Live OS network & power probe snapshot used by [`evaluate_effective_pacing`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemPacingEnvironment {
    /// `Some(true)` on cellular hotspots / metered Wi-Fi; `Some(false)` on unmetered networks;
    /// `None` when unknown or NetworkManager/NLM is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metered_network: Option<bool>,
    /// `Some(true)` when running unplugged on battery; `Some(false)` on AC power or desktop/server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_battery: Option<bool>,
    /// Current battery charge percentage (`0..=100`) when a battery is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_percent: Option<u8>,
}

/// Computed runtime bandwidth & auto-pause decision for the current moment and environment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectivePacingDecision {
    pub effective_upload_kbps: u64,
    pub effective_download_kbps: u64,
    pub auto_pause: bool,
    pub active_reason: Option<String>,
    pub active_rule_label: Option<String>,
    pub schedule_triggered: bool,
    pub metered_triggered: bool,
    pub battery_triggered: bool,
}

fn combine_strictest_nonzero(current: u64, cap: u64) -> u64 {
    match (current, cap) {
        (0, c) => c,
        (cur, 0) => cur,
        (cur, c) => cur.min(c),
    }
}

/// Evaluates effective upload/download caps and auto-pause status deterministically from base
/// transfer caps, [`AdaptivePacingPolicy`], live [`SystemPacingEnvironment`], and local wall time.
pub fn evaluate_effective_pacing(
    base_upload_kbps: u64,
    base_download_kbps: u64,
    policy: &AdaptivePacingPolicy,
    env: SystemPacingEnvironment,
    local_weekday: Weekday,
    local_minute_of_day: u16,
) -> EffectivePacingDecision {
    let mut eff_up = base_upload_kbps;
    let mut eff_down = base_download_kbps;
    let mut auto_pause = false;
    let mut reasons: Vec<String> = Vec::new();
    let mut active_rule_label: Option<String> = None;
    let mut schedule_triggered = false;
    let mut metered_triggered = false;
    let mut battery_triggered = false;

    // 1. Time-of-day schedules override base limits (strictest positive cap wins on overlap,
    //    while a matching `0` unlimited rule intentionally lifts a daytime base cap).
    if policy.schedule_enabled {
        let matching: Vec<&BandwidthScheduleRule> = policy
            .schedule_rules
            .iter()
            .filter(|r| r.matches_local_time(local_weekday, local_minute_of_day))
            .collect();
        if !matching.is_empty() {
            schedule_triggered = true;
            if let Some(pause_rule) = matching.iter().find(|r| r.pause_sync) {
                auto_pause = true;
                let name = pause_rule.display_name();
                active_rule_label = Some(name.clone());
                reasons.push(format!("Scheduled pause: {name}"));
            } else {
                let mut sched_up = 0u64;
                let mut sched_down = 0u64;
                for r in &matching {
                    sched_up = combine_strictest_nonzero(sched_up, r.max_upload_kbps);
                    sched_down = combine_strictest_nonzero(sched_down, r.max_download_kbps);
                }
                eff_up = sched_up;
                eff_down = sched_down;
                let names: Vec<String> = matching.iter().map(|r| r.display_name()).collect();
                let joined = names.join(", ");
                active_rule_label = Some(joined.clone());
                reasons.push(format!("Schedule active: {joined}"));
            }
        }
    }

    // 2. Metered-network constraint (strictly tightens or pauses on top of schedule/base).
    if env.metered_network == Some(true) {
        match policy.metered_network_action {
            PacingConditionAction::Ignore => {}
            PacingConditionAction::Pause => {
                metered_triggered = true;
                auto_pause = true;
                reasons.push("Metered network (sync paused)".to_string());
            }
            PacingConditionAction::Throttle => {
                metered_triggered = true;
                eff_up = combine_strictest_nonzero(eff_up, policy.metered_upload_kbps);
                eff_down = combine_strictest_nonzero(eff_down, policy.metered_download_kbps);
                reasons.push("Metered network (throttled)".to_string());
            }
        }
    }

    // 3. Three-tier laptop power constraint:
    //    - Plugged in (AC power / desktop / server): full base or scheduled speed.
    //    - On battery (unplugged, above low-battery threshold): applies `on_battery_action`.
    //    - Low battery (unplugged, at or below `low_battery_threshold_pct`): applies the stricter
    //      of `low_battery_action` and `on_battery_action` (so low battery can pause while normal
    //      battery throttles, or tighten caps further).
    if env.on_battery == Some(true) {
        let is_low_battery = env
            .battery_percent
            .is_some_and(|pct| pct <= policy.low_battery_threshold_pct);
        let pct_label = env
            .battery_percent
            .map(|p| format!(" ({p}%)"))
            .unwrap_or_default();

        if is_low_battery && policy.low_battery_action == PacingConditionAction::Pause {
            battery_triggered = true;
            auto_pause = true;
            reasons.push(format!("Low battery{pct_label} (sync paused)"));
        } else if policy.on_battery_action == PacingConditionAction::Pause {
            battery_triggered = true;
            auto_pause = true;
            reasons.push(format!("On battery{pct_label} (sync paused)"));
        } else if is_low_battery && policy.low_battery_action == PacingConditionAction::Throttle {
            battery_triggered = true;
            if policy.on_battery_action == PacingConditionAction::Throttle {
                eff_up = combine_strictest_nonzero(eff_up, policy.on_battery_upload_kbps);
                eff_down = combine_strictest_nonzero(eff_down, policy.on_battery_download_kbps);
            }
            eff_up = combine_strictest_nonzero(eff_up, policy.low_battery_upload_kbps);
            eff_down = combine_strictest_nonzero(eff_down, policy.low_battery_download_kbps);
            reasons.push(format!("Low battery{pct_label} (throttled)"));
        } else if policy.on_battery_action == PacingConditionAction::Throttle {
            battery_triggered = true;
            eff_up = combine_strictest_nonzero(eff_up, policy.on_battery_upload_kbps);
            eff_down = combine_strictest_nonzero(eff_down, policy.on_battery_download_kbps);
            reasons.push(format!("On battery{pct_label} (throttled)"));
        }
    }

    EffectivePacingDecision {
        effective_upload_kbps: eff_up,
        effective_download_kbps: eff_down,
        auto_pause,
        active_reason: (!reasons.is_empty()).then(|| reasons.join(" + ")),
        active_rule_label,
        schedule_triggered,
        metered_triggered,
        battery_triggered,
    }
}

/// Returns the current local `(Weekday, minute_of_day)` and seconds past the current minute.
pub fn current_local_clock_minute() -> (Weekday, u16, u8) {
    let now = Local::now();
    let minute = (now.hour() * 60 + now.minute()).min(1439) as u16;
    let second = now.second().min(59) as u8;
    (now.weekday(), minute, second)
}

/// Computes the exact sleep duration until the next minute boundary where an enabled schedule rule
/// starts or ends (capped at `max_cap`, e.g. 15 minutes, so DST/system clock adjustments are caught
/// cleanly while maintaining near-zero wakeups).
pub fn next_schedule_transition_delay(
    policy: &AdaptivePacingPolicy,
    local_weekday: Weekday,
    local_minute_of_day: u16,
    local_second: u8,
    max_cap: Duration,
) -> Option<Duration> {
    if !policy.has_active_schedule() {
        return None;
    }
    let mut best_minutes_ahead: Option<u32> = None;
    let cur_min = u32::from(local_minute_of_day.min(1439));
    for rule in policy.schedule_rules.iter().filter(|r| r.enabled) {
        for &boundary in &[rule.start_minute, rule.end_minute % 1440] {
            let b = u32::from(boundary);
            let delta_mins = if b > cur_min {
                b - cur_min
            } else {
                1440 - cur_min + b
            };
            let delta_mins = delta_mins.max(1);
            best_minutes_ahead = Some(match best_minutes_ahead {
                Some(prev) => prev.min(delta_mins),
                None => delta_mins,
            });
        }
    }
    // Also check midnight boundary on weekday/weekend-specific rules so day transitions never miss.
    if policy
        .schedule_rules
        .iter()
        .any(|r| r.enabled && r.days != ScheduleDays::EveryDay)
    {
        let _ = local_weekday;
        let to_midnight = (1440 - cur_min).max(1);
        best_minutes_ahead = Some(match best_minutes_ahead {
            Some(prev) => prev.min(to_midnight),
            None => to_midnight,
        });
    }
    let mins = best_minutes_ahead?;
    let secs = u64::from(mins)
        .saturating_mul(60)
        .saturating_sub(u64::from(local_second.min(59)))
        .max(1);
    Some(Duration::from_secs(secs).min(max_cap))
}

/// Parses Linux `/sys/class/power_supply` directory contents into `(on_battery, battery_percent)`.
/// Purely filesystem-based (zero D-Bus or subprocess calls); desktops/servers without batteries
/// return `(Some(false), None)`.
pub fn parse_linux_power_supply_dir(dir: &Path) -> (Option<bool>, Option<u8>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return (None, None);
    };
    let mut saw_battery = false;
    let mut any_discharging = false;
    let mut any_ac_online = false;
    let mut capacities: Vec<u8> = Vec::new();

    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(kind) = std::fs::read_to_string(p.join("type")) else {
            continue;
        };
        let kind_trimmed = kind.trim();
        if kind_trimmed.eq_ignore_ascii_case("Mains") {
            if let Ok(online) = std::fs::read_to_string(p.join("online")) {
                if online.trim() == "1" {
                    any_ac_online = true;
                }
            }
        } else if kind_trimmed.eq_ignore_ascii_case("Battery") {
            // Skip peripheral batteries (wireless mice/keyboards) whose scope is `Device`.
            if let Ok(scope) = std::fs::read_to_string(p.join("scope")) {
                if scope.trim().eq_ignore_ascii_case("Device") {
                    continue;
                }
            }
            saw_battery = true;
            if let Ok(status) = std::fs::read_to_string(p.join("status")) {
                if status.trim().eq_ignore_ascii_case("Discharging") {
                    any_discharging = true;
                }
            }
            if let Ok(cap) = std::fs::read_to_string(p.join("capacity")) {
                if let Ok(pct) = cap.trim().parse::<u8>() {
                    capacities.push(pct.min(100));
                }
            }
        }
    }

    if !saw_battery {
        return (Some(false), None);
    }
    let avg_pct = if capacities.is_empty() {
        None
    } else {
        let sum: u32 = capacities.iter().map(|&c| u32::from(c)).sum();
        Some((sum / capacities.len() as u32).min(100) as u8)
    };
    let on_battery = any_discharging && !any_ac_online;
    (Some(on_battery), avg_pct)
}

/// Probes local battery power state synchronously on the current OS (Linux sysfs or Windows
/// `GetSystemPowerStatus`). Does not touch network/D-Bus.
pub fn probe_local_power_state() -> (Option<bool>, Option<u8>) {
    #[cfg(target_os = "linux")]
    {
        parse_linux_power_supply_dir(Path::new("/sys/class/power_supply"))
    }
    #[cfg(windows)]
    {
        probe_windows_power_state()
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        (None, None)
    }
}

/// Probes both power state and metered-network status synchronously on Windows via Win32
/// `GetSystemPowerStatus` and COM `INetworkCostManager::GetCost`.
#[cfg(windows)]
pub fn probe_windows_pacing_environment() -> SystemPacingEnvironment {
    let (on_battery, battery_percent) = probe_windows_power_state();
    let metered_network = probe_windows_metered_network();
    SystemPacingEnvironment {
        metered_network,
        on_battery,
        battery_percent,
    }
}

#[cfg(windows)]
fn probe_windows_power_state() -> (Option<bool>, Option<u8>) {
    use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

    let mut st = SYSTEM_POWER_STATUS {
        ACLineStatus: 255,
        BatteryFlag: 255,
        BatteryLifePercent: 255,
        SystemStatusFlag: 0,
        BatteryLifeTime: u32::MAX,
        BatteryFullLifeTime: u32::MAX,
    };
    // SAFETY: `st` is a valid mutable `SYSTEM_POWER_STATUS` struct passed to Win32 `GetSystemPowerStatus`.
    let ok = unsafe { GetSystemPowerStatus(&mut st) };
    if ok == 0 {
        return (None, None);
    }
    // Bit 128 indicates no system battery (desktop/server).
    if st.BatteryFlag != 255 && (st.BatteryFlag & 128) != 0 {
        return (Some(false), None);
    }
    let on_battery = match st.ACLineStatus {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    };
    let pct = (st.BatteryLifePercent <= 100).then_some(st.BatteryLifePercent);
    (on_battery, pct)
}

#[cfg(windows)]
fn probe_windows_metered_network() -> Option<bool> {
    use std::ffi::c_void;
    use windows_sys::core::{GUID, HRESULT};
    use windows_sys::Win32::Foundation::RPC_E_CHANGED_MODE;
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
    };

    const CLSID_NETWORK_LIST_MANAGER: GUID = GUID {
        data1: 0xDCB0_0C01,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };
    const IID_INETWORK_COST_MANAGER: GUID = GUID {
        data1: 0xDCB0_0008,
        data2: 0x570F,
        data3: 0x4A9B,
        data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
    };

    const NLM_CONNECTION_COST_UNRESTRICTED: u32 = 0x1;
    const NLM_CONNECTION_COST_FIXED: u32 = 0x2;
    const NLM_CONNECTION_COST_VARIABLE: u32 = 0x4;
    const NLM_CONNECTION_COST_OVERDATALIMIT: u32 = 0x0001_0000;
    const NLM_CONNECTION_COST_ROAMING: u32 = 0x0004_0000;

    #[repr(C)]
    struct INetworkCostManagerVtbl {
        _query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        _add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
        get_cost: unsafe extern "system" fn(*mut c_void, *mut u32, *const c_void) -> HRESULT,
    }

    // SAFETY: Standard Win32 COM initialization + `INetworkCostManager::GetCost(cost, NULL)` +
    // deterministic `Release` and balanced `CoUninitialize`.
    unsafe {
        let co_hr = CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32);
        let must_uninit = co_hr >= 0;
        if co_hr < 0 && co_hr != RPC_E_CHANGED_MODE {
            return None;
        }
        let mut raw_mgr: *mut c_void = std::ptr::null_mut();
        let create_hr = CoCreateInstance(
            &CLSID_NETWORK_LIST_MANAGER,
            std::ptr::null_mut(),
            CLSCTX_ALL,
            &IID_INETWORK_COST_MANAGER,
            &mut raw_mgr,
        );
        let result = if create_hr >= 0 && !raw_mgr.is_null() {
            let vtbl = *(raw_mgr as *const *const INetworkCostManagerVtbl);
            let mut cost: u32 = 0;
            let cost_hr = ((*vtbl).get_cost)(raw_mgr, &mut cost, std::ptr::null());
            ((*vtbl).release)(raw_mgr);
            if cost_hr >= 0 {
                if (cost
                    & (NLM_CONNECTION_COST_FIXED
                        | NLM_CONNECTION_COST_VARIABLE
                        | NLM_CONNECTION_COST_OVERDATALIMIT
                        | NLM_CONNECTION_COST_ROAMING))
                    != 0
                {
                    Some(true)
                } else if (cost & NLM_CONNECTION_COST_UNRESTRICTED) != 0 {
                    Some(false)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if must_uninit {
            CoUninitialize();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_hhmm_parsing_and_overnight_weekday_wrap_around() {
        assert_eq!(parse_hhmm_minute("08:30", false).unwrap(), 510);
        assert_eq!(parse_hhmm_minute("24:00", true).unwrap(), 1440);
        assert!(parse_hhmm_minute("24:00", false).is_err());
        assert!(parse_hhmm_minute("25:00", true).is_err());
        assert_eq!(format_minute_hhmm(1440), "24:00");
        assert_eq!(format_minute_hhmm(65), "01:05");

        let overnight_weekdays = BandwidthScheduleRule {
            label: "Weeknight full".to_string(),
            enabled: true,
            days: ScheduleDays::Weekdays,
            start_minute: 22 * 60,
            end_minute: 6 * 60,
            max_upload_kbps: 0,
            max_download_kbps: 0,
            pause_sync: false,
        };
        // Friday 23:00 matches (evening of weekday).
        assert!(overnight_weekdays.matches_local_time(Weekday::Fri, 23 * 60));
        // Saturday 02:00 matches (early morning after Friday).
        assert!(overnight_weekdays.matches_local_time(Weekday::Sat, 2 * 60));
        // Saturday 23:00 does NOT match (weekend evening).
        assert!(!overnight_weekdays.matches_local_time(Weekday::Sat, 23 * 60));
        // Monday 02:00 does NOT match (early morning after Sunday).
        assert!(!overnight_weekdays.matches_local_time(Weekday::Mon, 2 * 60));
    }

    #[test]
    fn test_evaluate_effective_pacing_precedence_and_strictest_overlap() {
        let mut policy = AdaptivePacingPolicy {
            schedule_enabled: true,
            schedule_rules: vec![
                BandwidthScheduleRule::preset_work_hours(2048, 4096),
                BandwidthScheduleRule::preset_overnight_unlimited(),
            ],
            metered_network_action: PacingConditionAction::Throttle,
            metered_upload_kbps: 512,
            metered_download_kbps: 1024,
            on_battery_action: PacingConditionAction::Throttle,
            on_battery_upload_kbps: 1024,
            on_battery_download_kbps: 2048,
            low_battery_action: PacingConditionAction::Pause,
            low_battery_threshold_pct: 20,
            low_battery_upload_kbps: 256,
            low_battery_download_kbps: 512,
        };

        // Daytime weekday with base=10240 -> Work hours rule overrides to 2048/4096.
        let day = evaluate_effective_pacing(
            10240,
            10240,
            &policy,
            SystemPacingEnvironment::default(),
            Weekday::Wed,
            10 * 60,
        );
        assert_eq!(day.effective_upload_kbps, 2048);
        assert_eq!(day.effective_download_kbps, 4096);
        assert!(!day.auto_pause);
        assert!(day.schedule_triggered);

        // Overnight with base=10240 -> Overnight unlimited rule lifts base cap to 0/0!
        let night = evaluate_effective_pacing(
            10240,
            10240,
            &policy,
            SystemPacingEnvironment::default(),
            Weekday::Wed,
            23 * 60,
        );
        assert_eq!(night.effective_upload_kbps, 0);
        assert_eq!(night.effective_download_kbps, 0);
        assert!(!night.auto_pause);

        // Metered network during work hours strictly tightens 2048 -> 512 and 4096 -> 1024.
        let metered = evaluate_effective_pacing(
            10240,
            10240,
            &policy,
            SystemPacingEnvironment {
                metered_network: Some(true),
                on_battery: Some(false),
                battery_percent: Some(90),
            },
            Weekday::Wed,
            10 * 60,
        );
        assert_eq!(metered.effective_upload_kbps, 512);
        assert_eq!(metered.effective_download_kbps, 1024);
        assert!(metered.metered_triggered);
        assert!(!metered.auto_pause);

        // Normal battery (65% > 20%, discharging) triggers On-Battery Throttle (1024/2048), NOT Pause!
        let normal_batt = evaluate_effective_pacing(
            0,
            0,
            &policy,
            SystemPacingEnvironment {
                metered_network: Some(false),
                on_battery: Some(true),
                battery_percent: Some(65),
            },
            Weekday::Sat,
            14 * 60,
        );
        assert!(!normal_batt.auto_pause);
        assert!(normal_batt.battery_triggered);
        assert_eq!(normal_batt.effective_upload_kbps, 1024);
        assert_eq!(normal_batt.effective_download_kbps, 2048);
        assert!(normal_batt
            .active_reason
            .as_deref()
            .is_some_and(|r| r.contains("On battery (65%)")));

        // Low battery (18% <= 20%, discharging) escalates from On-Battery Throttle to Low-Battery Pause.
        let low_batt = evaluate_effective_pacing(
            0,
            0,
            &policy,
            SystemPacingEnvironment {
                metered_network: Some(false),
                on_battery: Some(true),
                battery_percent: Some(18),
            },
            Weekday::Sat,
            14 * 60,
        );
        assert!(low_batt.auto_pause);
        assert!(low_batt.battery_triggered);
        assert!(low_batt
            .active_reason
            .as_deref()
            .is_some_and(|r| r.contains("Low battery (18%)")));

        // Battery at 18% while PLUGGED IN (AC power) triggers NEITHER battery tier!
        let charging = evaluate_effective_pacing(
            0,
            0,
            &policy,
            SystemPacingEnvironment {
                metered_network: Some(false),
                on_battery: Some(false),
                battery_percent: Some(18),
            },
            Weekday::Sat,
            14 * 60,
        );
        assert!(!charging.auto_pause);
        assert!(!charging.battery_triggered);
        assert_eq!(charging.effective_upload_kbps, 0);
        assert_eq!(charging.effective_download_kbps, 0);

        // Low battery set to Throttle tightens strictly below On-Battery Throttle.
        let mut dual_throttle = policy.clone();
        dual_throttle.low_battery_action = PacingConditionAction::Throttle;
        let low_throttled = evaluate_effective_pacing(
            0,
            0,
            &dual_throttle,
            SystemPacingEnvironment {
                metered_network: Some(false),
                on_battery: Some(true),
                battery_percent: Some(15),
            },
            Weekday::Sat,
            14 * 60,
        );
        assert!(!low_throttled.auto_pause);
        assert_eq!(low_throttled.effective_upload_kbps, 256);
        assert_eq!(low_throttled.effective_download_kbps, 512);

        // Overlapping weekday rule with stricter cap wins over looser cap.
        policy.schedule_rules.push(BandwidthScheduleRule {
            label: "Meeting hour".to_string(),
            enabled: true,
            days: ScheduleDays::Weekdays,
            start_minute: 9 * 60,
            end_minute: 11 * 60,
            max_upload_kbps: 256,
            max_download_kbps: 0,
            pause_sync: false,
        });
        let overlap = evaluate_effective_pacing(
            0,
            0,
            &policy,
            SystemPacingEnvironment::default(),
            Weekday::Wed,
            10 * 60,
        );
        assert_eq!(overlap.effective_upload_kbps, 256);
        assert_eq!(overlap.effective_download_kbps, 4096);
    }

    #[test]
    fn test_next_schedule_transition_delay_computes_exact_boundary() {
        let policy = AdaptivePacingPolicy {
            schedule_enabled: true,
            schedule_rules: vec![BandwidthScheduleRule::preset_work_hours(1024, 1024)],
            ..Default::default()
        };
        // At 07:55:20 -> 08:00:00 is 4m40s = 280s away.
        let delay = next_schedule_transition_delay(
            &policy,
            Weekday::Tue,
            7 * 60 + 55,
            20,
            Duration::from_secs(900),
        )
        .unwrap();
        assert_eq!(delay, Duration::from_secs(280));

        // Capped at max_cap (15m) when next boundary is hours away.
        let capped = next_schedule_transition_delay(
            &policy,
            Weekday::Tue,
            10 * 60,
            0,
            Duration::from_secs(900),
        )
        .unwrap();
        assert_eq!(capped, Duration::from_secs(900));
    }

    #[test]
    fn test_parse_linux_power_supply_dir_handles_desktop_discharging_charging_and_device_batteries()
    {
        // 1. Desktop/server with only AC Mains -> not on battery, None percent.
        let tmp = TempDir::new().unwrap();
        std::fs::create_dir_all(tmp.path().join("AC")).unwrap();
        std::fs::write(tmp.path().join("AC/type"), "Mains\n").unwrap();
        std::fs::write(tmp.path().join("AC/online"), "1\n").unwrap();
        assert_eq!(
            parse_linux_power_supply_dir(tmp.path()),
            (Some(false), None)
        );

        // 2. Wireless mouse (`scope = Device`) must NOT trick desktop into thinking it's on battery.
        std::fs::create_dir_all(tmp.path().join("hidpp_battery_0")).unwrap();
        std::fs::write(tmp.path().join("hidpp_battery_0/type"), "Battery\n").unwrap();
        std::fs::write(tmp.path().join("hidpp_battery_0/scope"), "Device\n").unwrap();
        std::fs::write(tmp.path().join("hidpp_battery_0/status"), "Discharging\n").unwrap();
        std::fs::write(tmp.path().join("hidpp_battery_0/capacity"), "10\n").unwrap();
        assert_eq!(
            parse_linux_power_supply_dir(tmp.path()),
            (Some(false), None)
        );

        // 3. Laptop discharging at 17% (AC offline).
        std::fs::write(tmp.path().join("AC/online"), "0\n").unwrap();
        std::fs::create_dir_all(tmp.path().join("BAT0")).unwrap();
        std::fs::write(tmp.path().join("BAT0/type"), "Battery\n").unwrap();
        std::fs::write(tmp.path().join("BAT0/status"), "Discharging\n").unwrap();
        std::fs::write(tmp.path().join("BAT0/capacity"), "17\n").unwrap();
        assert_eq!(
            parse_linux_power_supply_dir(tmp.path()),
            (Some(true), Some(17))
        );

        // 4. Plugged back in (AC online) -> on_battery == Some(false), retains 17%.
        std::fs::write(tmp.path().join("AC/online"), "1\n").unwrap();
        std::fs::write(tmp.path().join("BAT0/status"), "Charging\n").unwrap();
        assert_eq!(
            parse_linux_power_supply_dir(tmp.path()),
            (Some(false), Some(17))
        );
    }
}
