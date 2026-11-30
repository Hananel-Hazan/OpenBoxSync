use ksni::menu::{CheckmarkItem, StandardItem};
use ksni::{Category, Icon, MenuItem, Status, ToolTip, Tray, TrayMethods};
use openboxsync_core::ipc::{DaemonPhase, DaemonStatus};
use std::time::Duration;
use tokio::sync::mpsc;

pub const STATUS_NOTIFIER_WATCHER_BUS_NAMES: &[&str] = &[
    "org.kde.StatusNotifierWatcher",
    "org.freedesktop.StatusNotifierWatcher",
];

/// Returns `true` if any bus name in `names` matches a known FreeDesktop/KDE `StatusNotifierWatcher`.
pub fn has_status_notifier_watcher_name<S: AsRef<str>>(names: &[S]) -> bool {
    names.iter().any(|n| {
        let s = n.as_ref();
        STATUS_NOTIFIER_WATCHER_BUS_NAMES.contains(&s)
    })
}

/// Probes the user D-Bus session bus (pure-Rust `zbus`, zero `libdbus` C dependency)
/// to determine whether a `StatusNotifierWatcher` system tray host is available.
pub async fn probe_tray_watcher_available() -> bool {
    let probe = async {
        let conn = zbus::Connection::session().await.ok()?;
        let dbus = zbus::fdo::DBusProxy::new(&conn).await.ok()?;

        for &raw_name in STATUS_NOTIFIER_WATCHER_BUS_NAMES {
            if let Ok(bus_name) = zbus::names::BusName::try_from(raw_name) {
                if dbus.name_has_owner(bus_name).await.unwrap_or(false) {
                    return Some(true);
                }
            }
        }

        if let Ok(activatable) = dbus.list_activatable_names().await {
            let as_strs: Vec<&str> = activatable.iter().map(|n| n.as_str()).collect();
            if has_status_notifier_watcher_name(&as_strs) {
                return Some(true);
            }
        }

        Some(false)
    };

    matches!(
        tokio::time::timeout(Duration::from_millis(750), probe).await,
        Ok(Some(true))
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayVisualState {
    Idle,
    Syncing,
    Paused,
    Attention,
    NeedsSetup,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraySnapshot {
    pub phase: DaemonPhase,
    pub paused: bool,
    pub autostart_enabled: bool,
    pub desktop_shortcut_enabled: bool,
    pub pin_tray_icon: bool,
    pub watched_roots_count: usize,
    pub fast_in_flight: usize,
    pub heavy_in_flight: usize,
    pub pending_conflicts: usize,
    pub rejected_uploads_count: usize,
    pub recovery_issues_count: usize,
    pub last_error: Option<String>,
}

impl Default for TraySnapshot {
    fn default() -> Self {
        Self {
            phase: DaemonPhase::Starting,
            paused: false,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            pin_tray_icon: false,
            watched_roots_count: 0,
            fast_in_flight: 0,
            heavy_in_flight: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            recovery_issues_count: 0,
            last_error: None,
        }
    }
}

impl From<&DaemonStatus> for TraySnapshot {
    fn from(s: &DaemonStatus) -> Self {
        Self {
            phase: s.phase,
            paused: s.paused,
            autostart_enabled: s.autostart_enabled,
            desktop_shortcut_enabled: s.desktop_shortcut_enabled,
            pin_tray_icon: false,
            watched_roots_count: s.watched_roots_count,
            fast_in_flight: s.queue.fast_in_flight,
            heavy_in_flight: s.queue.heavy_in_flight,
            pending_conflicts: s.pending_conflicts,
            rejected_uploads_count: s.rejected_uploads_count,
            recovery_issues_count: s.recovery_issues.len(),
            last_error: s.last_error.clone(),
        }
    }
}

impl TraySnapshot {
    pub fn visual_state(&self) -> TrayVisualState {
        if self.recovery_issues_count > 0
            || self.pending_conflicts > 0
            || matches!(
                self.phase,
                DaemonPhase::PausedNeedsRecovery | DaemonPhase::AuthRequired | DaemonPhase::Error
            )
        {
            return TrayVisualState::Attention;
        }
        if self.phase == DaemonPhase::NeedsFirstRunSetup {
            return TrayVisualState::NeedsSetup;
        }
        if self.paused || self.phase == DaemonPhase::Paused {
            return TrayVisualState::Paused;
        }
        if self.phase == DaemonPhase::Syncing || self.fast_in_flight > 0 || self.heavy_in_flight > 0
        {
            return TrayVisualState::Syncing;
        }
        TrayVisualState::Idle
    }

    pub fn status_line(&self) -> String {
        match self.visual_state() {
            TrayVisualState::Idle => {
                let base = format!(
                    "Up to date ({} active folder{})",
                    self.watched_roots_count,
                    if self.watched_roots_count == 1 {
                        ""
                    } else {
                        "s"
                    }
                );
                if self.rejected_uploads_count > 0 {
                    format!(
                        "{base} — {} skipped upload{}",
                        self.rejected_uploads_count,
                        if self.rejected_uploads_count == 1 {
                            ""
                        } else {
                            "s"
                        }
                    )
                } else {
                    base
                }
            }
            TrayVisualState::Syncing => {
                let total = self.fast_in_flight + self.heavy_in_flight;
                if total > 0 {
                    format!(
                        "Syncing ({total} active: {} fast, {} heavy)",
                        self.fast_in_flight, self.heavy_in_flight
                    )
                } else {
                    "Syncing changes...".to_string()
                }
            }
            TrayVisualState::Paused => "Paused".to_string(),
            TrayVisualState::NeedsSetup => "First-run setup required".to_string(),
            TrayVisualState::Attention => {
                if self.recovery_issues_count > 0 {
                    format!(
                        "Recovery required ({} issue{})",
                        self.recovery_issues_count,
                        if self.recovery_issues_count == 1 {
                            ""
                        } else {
                            "s"
                        }
                    )
                } else if self.pending_conflicts > 0 {
                    format!(
                        "{} large conflict{} awaiting choice",
                        self.pending_conflicts,
                        if self.pending_conflicts == 1 { "" } else { "s" }
                    )
                } else if self.phase == DaemonPhase::AuthRequired {
                    "Box re-authentication required".to_string()
                } else if let Some(ref err) = self.last_error {
                    format!("Sync attention: {err}")
                } else {
                    "Attention needed".to_string()
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCommand {
    SyncNow,
    TogglePause,
    SetAutostart(bool),
    SetDesktopShortcut(bool),
    SetPinTrayIcon(bool),
    OpenUi(&'static str),
    Quit,
}

pub struct OpenBoxSyncTray {
    pub snapshot: TraySnapshot,
    cmd_tx: mpsc::UnboundedSender<TrayCommand>,
}

impl OpenBoxSyncTray {
    pub fn new(snapshot: TraySnapshot, cmd_tx: mpsc::UnboundedSender<TrayCommand>) -> Self {
        Self { snapshot, cmd_tx }
    }

    fn send_cmd(&self, cmd: TrayCommand) {
        let _ = self.cmd_tx.send(cmd);
    }
}

impl Tray for OpenBoxSyncTray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "openboxsync".to_string()
    }

    fn category(&self) -> Category {
        Category::ApplicationStatus
    }

    fn title(&self) -> String {
        "OpenBoxSync".to_string()
    }

    fn status(&self) -> Status {
        match self.snapshot.visual_state() {
            TrayVisualState::Attention => Status::NeedsAttention,
            TrayVisualState::NeedsSetup => Status::Active,
            _ if self.snapshot.pin_tray_icon => Status::Active,
            _ => Status::Passive,
        }
    }

    fn icon_name(&self) -> String {
        String::new()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        render_tray_icon(self.snapshot.visual_state())
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            icon_name: String::new(),
            icon_pixmap: Vec::new(),
            title: "OpenBoxSync".to_string(),
            description: self.snapshot.status_line(),
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items = Vec::new();

        items.push(
            StandardItem {
                label: format!("OpenBoxSync — {}", self.snapshot.status_line()),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);

        let can_sync = self.snapshot.recovery_issues_count == 0
            && self.snapshot.phase != DaemonPhase::NeedsFirstRunSetup;
        items.push(
            StandardItem {
                label: "Sync Now".to_string(),
                icon_name: "view-refresh".to_string(),
                enabled: can_sync,
                activate: Box::new(|this: &mut Self| this.send_cmd(TrayCommand::SyncNow)),
                ..Default::default()
            }
            .into(),
        );

        let pause_label = if self.snapshot.paused {
            "Resume Sync"
        } else {
            "Pause Sync"
        };
        let pause_icon = if self.snapshot.paused {
            "media-playback-start"
        } else {
            "media-playback-pause"
        };
        items.push(
            StandardItem {
                label: pause_label.to_string(),
                icon_name: pause_icon.to_string(),
                enabled: self.snapshot.recovery_issues_count == 0,
                activate: Box::new(|this: &mut Self| this.send_cmd(TrayCommand::TogglePause)),
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        items.push(
            StandardItem {
                label: "Select Folders...".to_string(),
                icon_name: "folder-sync".to_string(),
                activate: Box::new(|this: &mut Self| {
                    this.send_cmd(TrayCommand::OpenUi("--folders"))
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            StandardItem {
                label: "Move Root / Folder...".to_string(),
                icon_name: "folder-move".to_string(),
                activate: Box::new(|this: &mut Self| {
                    this.send_cmd(TrayCommand::OpenUi("--folders"))
                }),
                ..Default::default()
            }
            .into(),
        );

        if self.snapshot.pending_conflicts > 0 {
            items.push(
                StandardItem {
                    label: format!("Resolve Conflicts ({})...", self.snapshot.pending_conflicts),
                    icon_name: "dialog-warning".to_string(),
                    activate: Box::new(|this: &mut Self| {
                        this.send_cmd(TrayCommand::OpenUi("--conflicts"))
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        if self.snapshot.recovery_issues_count > 0 {
            items.push(
                StandardItem {
                    label: "Open Recovery...".to_string(),
                    icon_name: "dialog-error".to_string(),
                    activate: Box::new(|this: &mut Self| {
                        this.send_cmd(TrayCommand::OpenUi("--recovery"))
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        if self.snapshot.phase == DaemonPhase::NeedsFirstRunSetup {
            items.push(
                StandardItem {
                    label: "Run Setup Wizard...".to_string(),
                    icon_name: "tools-wizard".to_string(),
                    activate: Box::new(|this: &mut Self| {
                        this.send_cmd(TrayCommand::OpenUi("--setup"))
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);

        items.push(
            CheckmarkItem {
                label: "Start on Login".to_string(),
                checked: self.snapshot.autostart_enabled,
                activate: Box::new(|this: &mut Self| {
                    let next = !this.snapshot.autostart_enabled;
                    this.snapshot.autostart_enabled = next;
                    this.send_cmd(TrayCommand::SetAutostart(next));
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(
            CheckmarkItem {
                label: "Show in Application Menu".to_string(),
                checked: self.snapshot.desktop_shortcut_enabled,
                activate: Box::new(|this: &mut Self| {
                    let next = !this.snapshot.desktop_shortcut_enabled;
                    this.snapshot.desktop_shortcut_enabled = next;
                    this.send_cmd(TrayCommand::SetDesktopShortcut(next));
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(
            CheckmarkItem {
                label: "Pin Icon to Panel".to_string(),
                checked: self.snapshot.pin_tray_icon,
                activate: Box::new(|this: &mut Self| {
                    let next = !this.snapshot.pin_tray_icon;
                    this.snapshot.pin_tray_icon = next;
                    this.send_cmd(TrayCommand::SetPinTrayIcon(next));
                }),
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        items.push(
            StandardItem {
                label: "Quit OpenBoxSync".to_string(),
                icon_name: "application-exit".to_string(),
                activate: Box::new(|this: &mut Self| this.send_cmd(TrayCommand::Quit)),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

pub async fn spawn_tray(
    initial: TraySnapshot,
    cmd_tx: mpsc::UnboundedSender<TrayCommand>,
) -> Option<ksni::Handle<OpenBoxSyncTray>> {
    let tray = OpenBoxSyncTray::new(initial, cmd_tx);
    match tray.assume_sni_available(true).spawn().await {
        Ok(handle) => {
            tracing::info!("registered StatusNotifierItem system tray icon");
            Some(handle)
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to register StatusNotifierItem tray; continuing headless");
            None
        }
    }
}

/// Renders crisp 4x4-supersampled 32x32 and 64x64 ARGB32 (network byte order) 3D open-box icons
/// with state-specific status symbol badges (`✓`, `⇄`, `‖`, `+`, `!`).
pub fn render_tray_icon(state: TrayVisualState) -> Vec<Icon> {
    vec![
        render_tray_icon_at_size(state, 32),
        render_tray_icon_at_size(state, 64),
    ]
}

fn render_tray_icon_at_size(state: TrayVisualState, size: i32) -> Icon {
    let mut data = vec![0u8; (size * size * 4) as usize];
    let inv_size = 1.0 / (size as f32);

    for y in 0..size {
        for x in 0..size {
            let mut r_acc: u32 = 0;
            let mut g_acc: u32 = 0;
            let mut b_acc: u32 = 0;
            let mut hits: u32 = 0;

            for sy in 0..4 {
                for sx in 0..4 {
                    let u = ((x as f32) + ((sx as f32) + 0.5) * 0.25) * inv_size;
                    let v = ((y as f32) + ((sy as f32) + 0.5) * 0.25) * inv_size;
                    if let Some([r, g, b]) = sample_open_box_icon(u, v, state) {
                        r_acc += r as u32;
                        g_acc += g as u32;
                        b_acc += b as u32;
                        hits += 1;
                    }
                }
            }

            if let (Some(r), Some(g), Some(b)) = (
                r_acc.checked_div(hits),
                g_acc.checked_div(hits),
                b_acc.checked_div(hits),
            ) {
                let idx = ((y * size + x) * 4) as usize;
                let alpha = ((hits * 255 + 8) / 16) as u8;
                data[idx..idx + 4].copy_from_slice(&[alpha, r as u8, g as u8, b as u8]);
            }
        }
    }

    Icon {
        width: size,
        height: size,
        data,
    }
}

fn sample_open_box_icon(u: f32, v: f32, state: TrayVisualState) -> Option<[u8; 3]> {
    // 3D isometric open-box vertices shifted slightly up-left so the bottom-right status badge sits cleanly
    const T: (f32, f32) = (0.46, 0.24);
    const L: (f32, f32) = (0.17, 0.39);
    const R: (f32, f32) = (0.75, 0.39);
    const F: (f32, f32) = (0.46, 0.54);
    const BL: (f32, f32) = (0.17, 0.73);
    const BC: (f32, f32) = (0.46, 0.88);
    const BR: (f32, f32) = (0.75, 0.73);

    const BACK_LEFT_FLAP: [(f32, f32); 4] = [T, L, (0.07, 0.25), (0.36, 0.10)];
    const BACK_RIGHT_FLAP: [(f32, f32); 4] = [T, (0.56, 0.10), (0.85, 0.25), R];
    const FRONT_LEFT_FLAP: [(f32, f32); 4] = [L, F, (0.36, 0.67), (0.07, 0.52)];
    const FRONT_RIGHT_FLAP: [(f32, f32); 4] = [F, R, (0.85, 0.52), (0.56, 0.67)];
    const CAVITY: [(f32, f32); 4] = [T, R, F, L];
    const LEFT_WALL: [(f32, f32); 4] = [L, F, BC, BL];
    const RIGHT_WALL: [(f32, f32); 4] = [F, R, BR, BC];

    let (c_left_wall, c_right_wall, c_flap_top, c_flap_front, c_cavity) = match state {
        TrayVisualState::Paused => (
            [120, 113, 108],
            [87, 83, 78],
            [168, 162, 158],
            [140, 133, 127],
            [41, 37, 36],
        ),
        _ => (
            [181, 114, 52],
            [138, 81, 31],
            [224, 169, 109],
            [201, 138, 75],
            [59, 33, 12],
        ),
    };

    const WIRE_HALF_WIDTH: f32 = 0.024;
    const WHITE: [u8; 3] = [255, 255, 255];

    let mut color: Option<[u8; 3]> = None;

    // 1. Back open flaps + hollow interior cavity
    if point_in_quad(u, v, &BACK_LEFT_FLAP) || point_in_quad(u, v, &BACK_RIGHT_FLAP) {
        color = Some(c_flap_top);
    }
    if point_in_quad(u, v, &CAVITY) {
        color = Some(c_cavity);
    }
    for &(a, b) in &[
        ((0.07, 0.25), (0.36, 0.10)),
        ((0.36, 0.10), T),
        (T, (0.56, 0.10)),
        ((0.56, 0.10), (0.85, 0.25)),
        (L, (0.07, 0.25)),
        (R, (0.85, 0.25)),
        (T, L),
        (T, R),
    ] {
        if dist_to_segment(u, v, a, b) <= WIRE_HALF_WIDTH {
            color = Some(WHITE);
        }
    }

    // 2. Lower 3D cube walls + vertical/bottom isometric wireframe edges
    if point_in_quad(u, v, &LEFT_WALL) {
        color = Some(c_left_wall);
    }
    if point_in_quad(u, v, &RIGHT_WALL) {
        color = Some(c_right_wall);
    }
    for &(a, b) in &[(L, BL), (BL, BC), (BC, BR), (BR, R), (F, BC)] {
        if dist_to_segment(u, v, a, b) <= WIRE_HALF_WIDTH {
            color = Some(WHITE);
        }
    }

    // 3. Front open flaps + crisp front wireframe strokes
    if point_in_quad(u, v, &FRONT_LEFT_FLAP) || point_in_quad(u, v, &FRONT_RIGHT_FLAP) {
        color = Some(c_flap_front);
    }
    for &(a, b) in &[
        (L, F),
        (F, (0.36, 0.67)),
        ((0.36, 0.67), (0.07, 0.52)),
        ((0.07, 0.52), L),
        (F, R),
        (R, (0.85, 0.52)),
        ((0.85, 0.52), (0.56, 0.67)),
        ((0.56, 0.67), F),
    ] {
        if dist_to_segment(u, v, a, b) <= WIRE_HALF_WIDTH {
            color = Some(WHITE);
        }
    }

    // 4. Bottom-right status symbol badge centered at (0.76, 0.76)
    let bx = u - 0.76;
    let by = v - 0.76;
    let badge_dist = (bx * bx + by * by).sqrt();
    if badge_dist <= 0.225 {
        color = Some([15, 23, 42]);
    }
    if badge_dist <= 0.190 {
        let badge_rgb = match state {
            TrayVisualState::Idle => [34, 197, 94],
            TrayVisualState::Syncing => [14, 165, 233],
            TrayVisualState::Paused => [245, 158, 11],
            TrayVisualState::NeedsSetup => [99, 102, 241],
            TrayVisualState::Attention => [239, 68, 68],
        };
        color = Some(badge_rgb);

        let on_glyph = match state {
            TrayVisualState::Idle => {
                // Checkmark (✓)
                dist_to_segment(u, v, (0.685, 0.765), (0.740, 0.820)) <= 0.026
                    || dist_to_segment(u, v, (0.740, 0.820), (0.845, 0.705)) <= 0.026
            }
            TrayVisualState::Syncing => {
                // Twin sync arrows (⇄)
                dist_to_segment(u, v, (0.685, 0.725), (0.835, 0.725)) <= 0.022
                    || dist_to_segment(u, v, (0.795, 0.690), (0.835, 0.725)) <= 0.022
                    || dist_to_segment(u, v, (0.685, 0.795), (0.835, 0.795)) <= 0.022
                    || dist_to_segment(u, v, (0.725, 0.830), (0.685, 0.795)) <= 0.022
            }
            TrayVisualState::Paused => {
                // Pause bars (‖)
                ((0.710..=0.742).contains(&u) && (0.695..=0.825).contains(&v))
                    || ((0.778..=0.810).contains(&u) && (0.695..=0.825).contains(&v))
            }
            TrayVisualState::NeedsSetup => {
                // Plus (+)
                dist_to_segment(u, v, (0.76, 0.69), (0.76, 0.83)) <= 0.024
                    || dist_to_segment(u, v, (0.69, 0.76), (0.83, 0.76)) <= 0.024
            }
            TrayVisualState::Attention => {
                // Exclamation (!)
                let dot_dx = u - 0.76;
                let dot_dy = v - 0.830;
                dist_to_segment(u, v, (0.76, 0.685), (0.76, 0.775)) <= 0.026
                    || (dot_dx * dot_dx + dot_dy * dot_dy).sqrt() <= 0.028
            }
        };
        if on_glyph {
            color = Some(WHITE);
        }
    }

    color
}

fn point_in_quad(x: f32, y: f32, poly: &[(f32, f32); 4]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if ((yi > y) != (yj > y)) && (x < (xj - xi) * (y - yi) / (yj - yi) + xi) {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn dist_to_segment(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let vx = b.0 - a.0;
    let vy = b.1 - a.1;
    let wx = px - a.0;
    let wy = py - a.1;
    let c1 = vx * wx + vy * wy;
    if c1 <= 0.0 {
        return ((px - a.0).powi(2) + (py - a.1).powi(2)).sqrt();
    }
    let c2 = vx * vx + vy * vy;
    if c2 <= c1 {
        return ((px - b.0).powi(2) + (py - b.1).powi(2)).sqrt();
    }
    let t = c1 / c2;
    let proj_x = a.0 + t * vx;
    let proj_y = a.1 + t * vy;
    ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tray_icons_valid_argb32_and_distinct_per_state() {
        let idle = render_tray_icon(TrayVisualState::Idle);
        let syncing = render_tray_icon(TrayVisualState::Syncing);
        let paused = render_tray_icon(TrayVisualState::Paused);
        let needs_setup = render_tray_icon(TrayVisualState::NeedsSetup);
        let attention = render_tray_icon(TrayVisualState::Attention);

        for icons in [&idle, &syncing, &paused, &needs_setup, &attention] {
            assert_eq!(icons.len(), 2);
            assert_eq!(icons[0].width, 32);
            assert_eq!(icons[0].height, 32);
            assert_eq!(icons[0].data.len(), 32 * 32 * 4);
            assert_eq!(icons[1].width, 64);
            assert_eq!(icons[1].height, 64);
            assert_eq!(icons[1].data.len(), 64 * 64 * 4);

            // Top-left corner (0, 0) is transparent (no boxy square tile background)
            assert_eq!(&icons[0].data[0..4], &[0, 0, 0, 0]);
            assert_eq!(&icons[1].data[0..4], &[0, 0, 0, 0]);

            // Center-interior pixels of the 3D open box are opaque
            let center_idx_32 = ((16 * 32 + 15) * 4) as usize;
            assert_eq!(icons[0].data[center_idx_32], 255);
        }

        assert_ne!(idle[0].data, syncing[0].data);
        assert_ne!(idle[0].data, paused[0].data);
        assert_ne!(idle[0].data, needs_setup[0].data);
        assert_ne!(idle[0].data, attention[0].data);
        assert_ne!(paused[0].data, needs_setup[0].data);
    }

    #[test]
    fn test_tray_passive_auto_tuck_and_pin_override() {
        let (tx, _rx) = mpsc::unbounded_channel();

        // Default (`pin_tray_icon == false`): Idle, Syncing, and Paused report Passive
        // so KDE Plasma tucks OpenBoxSync into "Status and Notifications" like Dropbox.
        let idle_tray = OpenBoxSyncTray::new(
            TraySnapshot {
                phase: DaemonPhase::Idle,
                ..TraySnapshot::default()
            },
            tx.clone(),
        );
        assert_eq!(idle_tray.status(), Status::Passive);

        let syncing_tray = OpenBoxSyncTray::new(
            TraySnapshot {
                phase: DaemonPhase::Syncing,
                fast_in_flight: 1,
                ..TraySnapshot::default()
            },
            tx.clone(),
        );
        assert_eq!(syncing_tray.status(), Status::Passive);

        let paused_tray = OpenBoxSyncTray::new(
            TraySnapshot {
                phase: DaemonPhase::Paused,
                paused: true,
                ..TraySnapshot::default()
            },
            tx.clone(),
        );
        assert_eq!(paused_tray.status(), Status::Passive);

        // First-run setup stays visible (`Active`), and errors/conflicts promote to `NeedsAttention`.
        let setup_tray = OpenBoxSyncTray::new(
            TraySnapshot {
                phase: DaemonPhase::NeedsFirstRunSetup,
                ..TraySnapshot::default()
            },
            tx.clone(),
        );
        assert_eq!(setup_tray.status(), Status::Active);

        // Pinning to panel promotes normal states to `Active` while keeping `NeedsAttention` on issues.
        let pinned_idle_tray = OpenBoxSyncTray::new(
            TraySnapshot {
                phase: DaemonPhase::Idle,
                pin_tray_icon: true,
                ..TraySnapshot::default()
            },
            tx,
        );
        assert_eq!(pinned_idle_tray.status(), Status::Active);
    }

    #[test]
    fn test_tray_menu_reflects_attention_and_pause_states() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut tray = OpenBoxSyncTray::new(
            TraySnapshot {
                phase: DaemonPhase::PausedNeedsRecovery,
                paused: true,
                autostart_enabled: true,
                desktop_shortcut_enabled: false,
                pin_tray_icon: false,
                watched_roots_count: 0,
                fast_in_flight: 0,
                heavy_in_flight: 0,
                pending_conflicts: 2,
                rejected_uploads_count: 0,
                recovery_issues_count: 1,
                last_error: None,
            },
            tx,
        );

        assert_eq!(tray.status(), Status::NeedsAttention);
        let mut menu = tray.menu();
        let labels: Vec<String> = menu
            .iter()
            .filter_map(|item| match item {
                MenuItem::Standard(s) => Some(s.label.clone()),
                MenuItem::Checkmark(c) => Some(c.label.clone()),
                _ => None,
            })
            .collect();

        assert!(labels.iter().any(|l| l == "Resume Sync"));
        assert!(labels.iter().any(|l| l == "Resolve Conflicts (2)..."));
        assert!(labels.iter().any(|l| l == "Open Recovery..."));
        assert!(labels.iter().any(|l| l == "Start on Login"));
        assert!(labels.iter().any(|l| l == "Show in Application Menu"));
        assert!(labels.iter().any(|l| l == "Pin Icon to Panel"));
        assert!(labels.iter().any(|l| l == "Quit OpenBoxSync"));
        assert!(!labels.iter().any(|l| l.contains("KDE")));

        // Verify clicking "Pin Icon to Panel" toggles state and emits SetPinTrayIcon(true)
        let pin_item = menu
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::Checkmark(c) if c.label == "Pin Icon to Panel" => Some(c),
                _ => None,
            })
            .expect("Pin Icon to Panel checkmark item");
        assert!(!pin_item.checked);
        (pin_item.activate)(&mut tray);
        assert!(tray.snapshot.pin_tray_icon);
        assert_eq!(rx.try_recv().ok(), Some(TrayCommand::SetPinTrayIcon(true)));
    }

    #[test]
    fn test_has_status_notifier_watcher_name() {
        assert!(has_status_notifier_watcher_name(&[
            "org.freedesktop.DBus",
            "org.kde.StatusNotifierWatcher"
        ]));
        assert!(has_status_notifier_watcher_name(&[
            "org.freedesktop.StatusNotifierWatcher"
        ]));
        assert!(!has_status_notifier_watcher_name(&[
            "org.freedesktop.DBus",
            "org.gnome.Shell"
        ]));
    }
}
