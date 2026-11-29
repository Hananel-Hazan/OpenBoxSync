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
            _ => Status::Active,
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

/// Renders a crisp 32x32 ARGB32 (network byte order) OpenBoxSync icon with a status badge dot.
pub fn render_tray_icon(state: TrayVisualState) -> Vec<Icon> {
    const SIZE: i32 = 32;
    let mut data = vec![0u8; (SIZE * SIZE * 4) as usize];

    let base_rgb: [u8; 3] = match state {
        TrayVisualState::Paused => [100, 116, 139], // Muted slate
        _ => [0, 97, 213],                          // Box blue
    };
    let badge_rgb: [u8; 3] = match state {
        TrayVisualState::Idle => [34, 197, 94],     // Green
        TrayVisualState::Syncing => [56, 189, 248], // Cyan
        TrayVisualState::Paused | TrayVisualState::NeedsSetup => [245, 158, 11], // Amber
        TrayVisualState::Attention => [239, 68, 68], // Red
    };

    for y in 0..SIZE {
        for x in 0..SIZE {
            let idx = ((y * SIZE + x) * 4) as usize;
            let mut pixel = [0u8, 0, 0, 0]; // ARGB

            // Rounded tile body: [2..30) with corner radius 6
            if in_rounded_rect(x, y, 2, 2, 28, 28, 6) {
                pixel = [255, base_rgb[0], base_rgb[1], base_rgb[2]];

                // Crisp white geometric cube/box emblem in center
                let in_outer_box = (9..=22).contains(&x) && (9..=21).contains(&y);
                let on_box_border = in_outer_box && (x <= 10 || x >= 21 || y <= 10 || y >= 20);
                let on_crossbar = (11..=20).contains(&x) && (14..=15).contains(&y);
                if on_box_border || on_crossbar {
                    pixel = [255, 255, 255, 255];
                }
            }

            // Bottom-right status badge dot centered at (24, 24), radius 5 + 1px dark ring
            let dx = x - 24;
            let dy = y - 24;
            let dist_sq = dx * dx + dy * dy;
            if dist_sq <= 20 {
                pixel = [255, badge_rgb[0], badge_rgb[1], badge_rgb[2]];
            } else if dist_sq <= 30 {
                pixel = [255, 15, 23, 42];
            }

            data[idx..idx + 4].copy_from_slice(&pixel);
        }
    }

    vec![Icon {
        width: SIZE,
        height: SIZE,
        data,
    }]
}

fn in_rounded_rect(x: i32, y: i32, rx: i32, ry: i32, rw: i32, rh: i32, radius: i32) -> bool {
    if x < rx || y < ry || x >= rx + rw || y >= ry + rh {
        return false;
    }
    let left = rx + radius;
    let right = rx + rw - 1 - radius;
    let top = ry + radius;
    let bottom = ry + rh - 1 - radius;

    let cx = if x < left {
        left
    } else if x > right {
        right
    } else {
        return true;
    };
    let cy = if y < top {
        top
    } else if y > bottom {
        bottom
    } else {
        return true;
    };

    let dx = x - cx;
    let dy = y - cy;
    dx * dx + dy * dy <= radius * radius
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tray_icons_valid_argb32_and_distinct_per_state() {
        let idle = render_tray_icon(TrayVisualState::Idle);
        let syncing = render_tray_icon(TrayVisualState::Syncing);
        let paused = render_tray_icon(TrayVisualState::Paused);
        let attention = render_tray_icon(TrayVisualState::Attention);

        for icons in [&idle, &syncing, &paused, &attention] {
            assert_eq!(icons.len(), 1);
            assert_eq!(icons[0].width, 32);
            assert_eq!(icons[0].height, 32);
            assert_eq!(icons[0].data.len(), 32 * 32 * 4);
        }

        assert_ne!(idle[0].data, syncing[0].data);
        assert_ne!(idle[0].data, paused[0].data);
        assert_ne!(idle[0].data, attention[0].data);
    }

    #[test]
    fn test_tray_menu_reflects_attention_and_pause_states() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let tray = OpenBoxSyncTray::new(
            TraySnapshot {
                phase: DaemonPhase::PausedNeedsRecovery,
                paused: true,
                autostart_enabled: true,
                desktop_shortcut_enabled: false,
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
        let menu = tray.menu();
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
        assert!(labels.iter().any(|l| l == "Quit OpenBoxSync"));
        assert!(!labels.iter().any(|l| l.contains("KDE")));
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
