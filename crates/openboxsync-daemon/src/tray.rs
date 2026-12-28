#[cfg(unix)]
use chrono::{DateTime, Utc};
#[cfg(unix)]
use ksni::menu::{CheckmarkItem, StandardItem, SubMenu};
#[cfg(unix)]
use ksni::{Category, Icon, MenuItem, Status, ToolTip, Tray, TrayMethods};
use openboxsync_core::db::{StateStore, TransferDirection};
#[cfg(unix)]
use openboxsync_core::ipc::collect_active_and_recent_transfers;
use openboxsync_core::ipc::{
    ActiveTransferSummary, DaemonPhase, DaemonStatus, RecentTransferSummary,
};
use openboxsync_core::startup::format_waiting_mount_points;
#[cfg(unix)]
use openboxsync_core::transfers::format_human_bytes;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::time::Duration;
use tokio::sync::mpsc;

#[cfg(unix)]
const MAX_INLINE_ACTIVE_TRANSFERS: usize = 3;
#[cfg(unix)]
const MAX_TRAY_RECENT_TRANSFERS: usize = 15;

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

/// Probes whether a system tray host is available on the current OS:
/// - **Unix:** Probes D-Bus session bus (pure-Rust `zbus`, zero `libdbus` C dependency) for
///   `StatusNotifierWatcher`.
/// - **Windows:** Always `true` (native Explorer notification area).
pub async fn probe_tray_watcher_available() -> bool {
    #[cfg(windows)]
    {
        true
    }
    #[cfg(unix)]
    {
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
    pub circuit_breaker_active: bool,
    pub waiting_mounts: Vec<String>,
    pub last_error: Option<String>,
    pub active_operation_label: Option<String>,
    pub queued_operations_total: usize,
    pub update_available_version: Option<String>,
    pub active_transfers: Vec<ActiveTransferSummary>,
    pub recent_transfers: Vec<RecentTransferSummary>,
    pub pacing_active_reason: Option<String>,
    pub disk_health_unacked_failing: usize,
    pub disk_health_unacked_watch: usize,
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
            circuit_breaker_active: false,
            waiting_mounts: Vec::new(),
            last_error: None,
            active_operation_label: None,
            queued_operations_total: 0,
            update_available_version: None,
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            pacing_active_reason: None,
            disk_health_unacked_failing: 0,
            disk_health_unacked_watch: 0,
        }
    }
}

impl From<&DaemonStatus> for TraySnapshot {
    fn from(s: &DaemonStatus) -> Self {
        let waiting_mounts = if s.phase == DaemonPhase::WaitingForDrive {
            format_waiting_mount_points(&s.recovery_issues)
        } else {
            format_waiting_mount_points(&s.waiting_folders)
        };
        let active_operation_label = s.active_operation.as_ref().map(|op| {
            op.detail
                .as_deref()
                .filter(|d| !d.is_empty())
                .unwrap_or(&op.label)
                .to_string()
        });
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
            circuit_breaker_active: s.circuit_breaker.is_some() || !s.circuit_breakers.is_empty(),
            waiting_mounts,
            last_error: s.last_error.clone(),
            active_operation_label,
            queued_operations_total: s.queued_operations_total,
            update_available_version: s
                .update_status
                .as_ref()
                .filter(|u| u.update_available)
                .and_then(|u| u.available_release.as_ref())
                .map(|r| r.version.clone()),
            active_transfers: s.active_transfers.clone(),
            recent_transfers: s.recent_transfers.clone(),
            pacing_active_reason: s
                .transfer_settings
                .as_ref()
                .and_then(|t| t.pacing_active_reason.clone()),
            disk_health_unacked_failing: s
                .disk_health
                .as_ref()
                .map(|dh| {
                    dh.disks
                        .iter()
                        .filter(|d| {
                            d.state == openboxsync_core::disk_health::DiskHealthState::Failing
                                && !d.snoozed
                        })
                        .count()
                })
                .unwrap_or(0),
            disk_health_unacked_watch: s
                .disk_health
                .as_ref()
                .map(|dh| {
                    dh.disks
                        .iter()
                        .filter(|d| {
                            d.state == openboxsync_core::disk_health::DiskHealthState::Watch
                                && !d.snoozed
                        })
                        .count()
                })
                .unwrap_or(0),
        }
    }
}

impl TraySnapshot {
    pub fn visual_state(&self) -> TrayVisualState {
        if self.phase == DaemonPhase::WaitingForDrive {
            return TrayVisualState::Paused;
        }
        if self.recovery_issues_count > 0
            || self.pending_conflicts > 0
            || self.disk_health_unacked_failing > 0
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
            TrayVisualState::Idle if self.last_error.is_some() => {
                "Not everything is synced yet; trying again".to_string()
            }
            TrayVisualState::Idle if !self.waiting_mounts.is_empty() => format!(
                "Up to date, but waiting for drive ({})",
                self.waiting_mounts.join(", ")
            ),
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
                if self.disk_health_unacked_watch > 0 {
                    format!(
                        "{base} — {} disk warning{}",
                        self.disk_health_unacked_watch,
                        if self.disk_health_unacked_watch == 1 {
                            ""
                        } else {
                            "s"
                        }
                    )
                } else if self.rejected_uploads_count > 0 {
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
                if let Some(first) = self.active_transfers.first() {
                    let arrow = transfer_direction_arrow(first.direction);
                    let name = truncate_label(leaf_display_name(&first.rel_path), 36);
                    if first.total_parts > 0 {
                        let pct = percentage_done(first.completed_bytes, first.total_bytes);
                        format!(
                            "Syncing: {arrow} {name} ({}/{} • {pct}%)",
                            first.completed_parts, first.total_parts
                        )
                    } else if first.total_bytes > 0 {
                        let pct = percentage_done(first.completed_bytes, first.total_bytes);
                        format!("Syncing: {arrow} {name} ({pct}%)")
                    } else {
                        format!("Syncing: {arrow} {name}")
                    }
                } else if let Some(ref op_label) = self.active_operation_label {
                    let short = truncate_label(op_label, 48);
                    if self.queued_operations_total > 0 {
                        format!("{short} (+{} queued)", self.queued_operations_total)
                    } else {
                        short
                    }
                } else {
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
            }
            TrayVisualState::Paused => {
                if self.phase == DaemonPhase::WaitingForDrive {
                    if self.waiting_mounts.is_empty() {
                        "Waiting for drive to mount…".to_string()
                    } else {
                        format!("Waiting for drive ({})…", self.waiting_mounts.join(", "))
                    }
                } else if let Some(ref reason) = self.pacing_active_reason {
                    format!("Paused ({reason})")
                } else {
                    "Paused".to_string()
                }
            }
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
                } else if self.disk_health_unacked_failing > 0 {
                    format!(
                        "Disk failing ({} disk{}) — open Overview for details",
                        self.disk_health_unacked_failing,
                        if self.disk_health_unacked_failing == 1 {
                            ""
                        } else {
                            "s"
                        }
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
    OpenPath(PathBuf),
    RevalidateMounts,
    RefreshSnapshot,
    Quit,
}

#[cfg(unix)]
pub struct OpenBoxSyncTray {
    pub snapshot: TraySnapshot,
    cmd_tx: mpsc::UnboundedSender<TrayCommand>,
    store: Option<Arc<StateStore>>,
}

#[cfg(unix)]
impl OpenBoxSyncTray {
    pub fn new(snapshot: TraySnapshot, cmd_tx: mpsc::UnboundedSender<TrayCommand>) -> Self {
        Self {
            snapshot,
            cmd_tx,
            store: None,
        }
    }

    pub fn with_store(
        snapshot: TraySnapshot,
        cmd_tx: mpsc::UnboundedSender<TrayCommand>,
        store: Option<Arc<StateStore>>,
    ) -> Self {
        Self {
            snapshot,
            cmd_tx,
            store,
        }
    }

    fn send_cmd(&self, cmd: TrayCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    fn refresh_transfers_from_store(&mut self) {
        let Some(ref store) = self.store else {
            return;
        };
        if let Ok(roots) = store.list_sync_roots() {
            let (active, recent) = collect_active_and_recent_transfers(
                store,
                &roots,
                Utc::now(),
                MAX_TRAY_RECENT_TRANSFERS,
            );
            self.snapshot.active_transfers = active;
            self.snapshot.recent_transfers = recent;
        }
    }
}

#[cfg(unix)]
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
            title: format!("OpenBoxSync v{}", openboxsync_core::APP_VERSION),
            description: self.snapshot.status_line(),
        }
    }

    fn menu_about_to_show(&mut self) {
        if self.store.is_some() {
            self.refresh_transfers_from_store();
        } else {
            self.send_cmd(TrayCommand::RefreshSnapshot);
        }
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items = Vec::new();
        let now = Utc::now();

        items.push(
            StandardItem {
                label: escape_dbusmenu_label(&format!(
                    "OpenBoxSync v{} — {}",
                    openboxsync_core::APP_VERSION,
                    self.snapshot.status_line()
                )),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        items.push(
            StandardItem {
                label: "Open OpenBoxSync".to_string(),
                icon_name: "window-new".to_string(),
                activate: Box::new(|this: &mut Self| this.send_cmd(TrayCommand::OpenUi(""))),
                ..Default::default()
            }
            .into(),
        );

        // Show live active uploads/downloads inline right below the status line.
        if !self.snapshot.active_transfers.is_empty() {
            for active in self
                .snapshot
                .active_transfers
                .iter()
                .take(MAX_INLINE_ACTIVE_TRANSFERS)
            {
                let label = escape_dbusmenu_label(&format_active_transfer_label(active));
                let icon_name = transfer_direction_icon(active.direction).to_string();
                let target_dir = active.local_dir_path.clone().map(PathBuf::from);
                let enabled = target_dir.is_some();
                items.push(
                    StandardItem {
                        label,
                        icon_name,
                        enabled,
                        activate: Box::new(move |this: &mut Self| {
                            if let Some(ref dir) = target_dir {
                                this.send_cmd(TrayCommand::OpenPath(dir.clone()));
                            }
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            if self.snapshot.active_transfers.len() > MAX_INLINE_ACTIVE_TRANSFERS {
                let extra = self.snapshot.active_transfers.len() - MAX_INLINE_ACTIVE_TRANSFERS;
                items.push(
                    StandardItem {
                        label: format!("… and {extra} more active transfer(s)"),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        // Submenu listing recent uploads & downloads (clicking opens the file's containing folder).
        let mut recent_submenu: Vec<MenuItem<Self>> = Vec::new();
        if self.snapshot.recent_transfers.is_empty() {
            recent_submenu.push(
                StandardItem {
                    label: "No recent uploads or downloads yet".to_string(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        } else {
            for rec in self
                .snapshot
                .recent_transfers
                .iter()
                .take(MAX_TRAY_RECENT_TRANSFERS)
            {
                let label = escape_dbusmenu_label(&format_recent_transfer_label(rec, now));
                let icon_name = transfer_direction_icon(rec.direction).to_string();
                let target_dir = rec.local_dir_path.clone().map(PathBuf::from);
                let enabled = target_dir.is_some();
                recent_submenu.push(
                    StandardItem {
                        label,
                        icon_name,
                        enabled,
                        activate: Box::new(move |this: &mut Self| {
                            if let Some(ref dir) = target_dir {
                                this.send_cmd(TrayCommand::OpenPath(dir.clone()));
                            }
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }
        recent_submenu.push(MenuItem::Separator);
        recent_submenu.push(
            StandardItem {
                label: "View Full Activity Log...".to_string(),
                icon_name: "view-list-details".to_string(),
                activate: Box::new(|this: &mut Self| {
                    this.send_cmd(TrayCommand::OpenUi("--recovery"))
                }),
                ..Default::default()
            }
            .into(),
        );

        let recent_title = if self.snapshot.recent_transfers.is_empty() {
            "Recent Transfers".to_string()
        } else {
            format!(
                "Recent Transfers ({})",
                self.snapshot
                    .recent_transfers
                    .len()
                    .min(MAX_TRAY_RECENT_TRANSFERS)
            )
        };
        items.push(
            SubMenu {
                label: recent_title,
                icon_name: "document-open-recent".to_string(),
                submenu: recent_submenu,
                ..Default::default()
            }
            .into(),
        );

        items.push(MenuItem::Separator);

        let can_sync = self.snapshot.recovery_issues_count == 0
            && !self.snapshot.circuit_breaker_active
            && !matches!(
                self.snapshot.phase,
                DaemonPhase::NeedsFirstRunSetup | DaemonPhase::AuthRequired
            );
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

        if !self.snapshot.waiting_mounts.is_empty()
            || self.snapshot.phase == DaemonPhase::WaitingForDrive
        {
            items.push(
                StandardItem {
                    label: "Check Drives Now".to_string(),
                    icon_name: "drive-harddisk".to_string(),
                    activate: Box::new(|this: &mut Self| {
                        this.send_cmd(TrayCommand::RevalidateMounts)
                    }),
                    ..Default::default()
                }
                .into(),
            );
            items.push(
                StandardItem {
                    label: "Drive & Safety Status...".to_string(),
                    icon_name: "dialog-information".to_string(),
                    activate: Box::new(|this: &mut Self| {
                        this.send_cmd(TrayCommand::OpenUi("--recovery"))
                    }),
                    ..Default::default()
                }
                .into(),
            );
        } else if self.snapshot.recovery_issues_count > 0 {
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

        if self.snapshot.circuit_breaker_active {
            items.push(
                StandardItem {
                    label: "Review Mass-Delete Safety Pause...".to_string(),
                    icon_name: "dialog-warning".to_string(),
                    activate: Box::new(|this: &mut Self| {
                        this.send_cmd(TrayCommand::OpenUi("--recovery"))
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        if self.snapshot.phase == DaemonPhase::AuthRequired {
            items.push(
                StandardItem {
                    label: "Sign In to Box...".to_string(),
                    icon_name: "dialog-password".to_string(),
                    activate: Box::new(|this: &mut Self| {
                        this.send_cmd(TrayCommand::OpenUi("--setup"))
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

        if let Some(ref next_ver) = self.snapshot.update_available_version {
            items.push(
                StandardItem {
                    label: format!("Update Available (v{next_ver})..."),
                    icon_name: "system-software-update".to_string(),
                    activate: Box::new(|this: &mut Self| this.send_cmd(TrayCommand::OpenUi(""))),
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

/// Cross-platform system tray handle (`ksni` StatusNotifierItem on Unix, Win32 `Shell_NotifyIconW` on Windows).
#[derive(Clone)]
pub struct TrayHandle {
    #[cfg(unix)]
    inner: ksni::Handle<OpenBoxSyncTray>,
    #[cfg(windows)]
    inner: windows_tray::Win32TrayHandle,
}

impl TrayHandle {
    pub async fn update_snapshot(&self, next_snap: TraySnapshot) {
        #[cfg(unix)]
        {
            let _ = self
                .inner
                .update(move |tray| {
                    tray.snapshot = next_snap;
                })
                .await;
        }
        #[cfg(windows)]
        {
            self.inner.update_snapshot(next_snap);
        }
    }

    pub async fn shutdown(self) {
        #[cfg(unix)]
        {
            self.inner.shutdown().await;
        }
        #[cfg(windows)]
        {
            let _ = tokio::task::spawn_blocking(move || self.inner.shutdown()).await;
        }
    }
}

pub async fn spawn_tray(
    initial: TraySnapshot,
    cmd_tx: mpsc::UnboundedSender<TrayCommand>,
    store: Option<Arc<StateStore>>,
) -> Option<TrayHandle> {
    #[cfg(unix)]
    {
        let tray = OpenBoxSyncTray::with_store(initial, cmd_tx, store);
        match tray.assume_sni_available(true).spawn().await {
            Ok(handle) => {
                tracing::info!("registered StatusNotifierItem system tray icon");
                Some(TrayHandle { inner: handle })
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to register StatusNotifierItem tray; continuing headless");
                None
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = store;
        match windows_tray::spawn_win32_tray(initial, cmd_tx) {
            Ok(handle) => {
                tracing::info!("registered Windows Shell_NotifyIconW system tray icon");
                Some(TrayHandle { inner: handle })
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to register Windows tray icon; continuing headless");
                None
            }
        }
    }
}

fn transfer_direction_arrow(dir: TransferDirection) -> &'static str {
    match dir {
        TransferDirection::Upload => "↑",
        TransferDirection::Download => "↓",
    }
}

#[cfg(unix)]
fn transfer_direction_icon(dir: TransferDirection) -> &'static str {
    match dir {
        TransferDirection::Upload => "go-up",
        TransferDirection::Download => "go-down",
    }
}

fn leaf_display_name(rel_path: &str) -> &str {
    Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(rel_path)
}

fn truncate_label(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars || max_chars < 4 {
        return text.to_string();
    }
    let keep = max_chars - 1;
    let mut out: String = text.chars().take(keep).collect();
    out.push('…');
    out
}

/// DBusMenu treats single `_` characters as mnemonic access keys and hides them;
/// doubling `_` -> `__` preserves literal underscores in filenames.
#[cfg(unix)]
fn escape_dbusmenu_label(label: &str) -> String {
    label.replace('_', "__")
}

fn percentage_done(completed: u64, total: u64) -> u64 {
    if total == 0 {
        return 0;
    }
    completed.saturating_mul(100).min(total.saturating_mul(100)) / total
}

#[cfg(unix)]
fn format_relative_age(raw_rfc3339: &str, now: DateTime<Utc>) -> String {
    let Ok(parsed) = DateTime::parse_from_rfc3339(raw_rfc3339.trim()) else {
        return String::new();
    };
    let secs = (now - parsed.with_timezone(&Utc)).num_seconds().max(0);
    if secs < 45 {
        "just now".to_string()
    } else if secs < 3600 {
        format!("{}m ago", secs / 60)
    } else if secs < 86_400 {
        format!("{}h ago", secs / 3600)
    } else {
        format!("{}d ago", secs / 86_400)
    }
}

#[cfg(unix)]
fn format_active_transfer_label(active: &ActiveTransferSummary) -> String {
    let arrow = transfer_direction_arrow(active.direction);
    let verb = match active.direction {
        TransferDirection::Upload => "Uploading",
        TransferDirection::Download => "Downloading",
    };
    let name = truncate_label(leaf_display_name(&active.rel_path), 40);
    if active.total_parts > 0 && active.total_bytes > 0 {
        let pct = percentage_done(active.completed_bytes, active.total_bytes);
        format!(
            "{arrow} {verb} {name} ({}/{} • {} / {} • {pct}%)",
            active.completed_parts,
            active.total_parts,
            format_human_bytes(active.completed_bytes),
            format_human_bytes(active.total_bytes)
        )
    } else if active.total_bytes > 0 {
        let pct = percentage_done(active.completed_bytes, active.total_bytes);
        format!(
            "{arrow} {verb} {name} ({} / {} • {pct}%)",
            format_human_bytes(active.completed_bytes),
            format_human_bytes(active.total_bytes)
        )
    } else {
        format!("{arrow} {verb} {name}")
    }
}

#[cfg(unix)]
fn format_recent_transfer_label(rec: &RecentTransferSummary, now: DateTime<Utc>) -> String {
    let arrow = transfer_direction_arrow(rec.direction);
    let name = truncate_label(leaf_display_name(&rec.rel_path), 42);
    let size_part = rec
        .size_bytes
        .map(|sz| format!(" ({})", format_human_bytes(sz)))
        .unwrap_or_default();
    let age = format_relative_age(&rec.completed_at, now);
    if age.is_empty() {
        format!("{arrow} {name}{size_part}")
    } else {
        format!("{arrow} {name}{size_part} — {age}")
    }
}

/// Renders crisp 4x4-supersampled 32x32 and 64x64 ARGB32 (network byte order) 3D open-box icons
/// with state-specific status symbol badges (`✓`, `⇄`, `‖`, `+`, `!`).
#[cfg(unix)]
pub fn render_tray_icon(state: TrayVisualState) -> Vec<Icon> {
    vec![
        render_tray_icon_at_size(state, 32),
        render_tray_icon_at_size(state, 64),
    ]
}

#[cfg(unix)]
fn render_tray_icon_at_size(state: TrayVisualState, size: i32) -> Icon {
    Icon {
        width: size,
        height: size,
        data: render_tray_icon_argb32(state, size),
    }
}

/// Renders a crisp 4x4-supersampled `size x size` ARGB32 (big-endian `[A, R, G, B]`) 3D open-box
/// tray icon buffer with state-specific status symbol badges.
pub fn render_tray_icon_argb32(state: TrayVisualState, size: i32) -> Vec<u8> {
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

    data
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

#[cfg(windows)]
mod windows_tray {
    use super::{render_tray_icon_argb32, TrayCommand, TraySnapshot, TrayVisualState};
    use openboxsync_core::ipc::DaemonPhase;
    use std::cell::Cell;
    use std::ffi::OsStr;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::sync::mpsc;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        CreateBitmap, CreateDIBSection, DeleteObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        DIB_RGB_COLORS, HBITMAP,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
        NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
        GetWindowLongPtrW, IsWindow, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SetForegroundWindow, SetWindowLongPtrW, TrackPopupMenu,
        TranslateMessage, GWLP_USERDATA, HICON, ICONINFO, MF_CHECKED, MF_GRAYED, MF_SEPARATOR,
        MF_STRING, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP,
        WM_CLOSE, WM_DESTROY, WM_LBUTTONDBLCLK, WM_NULL, WM_RBUTTONUP, WNDCLASSW,
    };

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_TRAY_REFRESH: u32 = WM_APP + 2;
    const TRAY_UID: u32 = 1;

    const CMD_OPEN_UI: usize = 1001;
    const CMD_SYNC_NOW: usize = 1002;
    const CMD_TOGGLE_PAUSE: usize = 1003;
    const CMD_FOLDERS: usize = 1004;
    const CMD_RECOVERY: usize = 1005;
    const CMD_SETUP: usize = 1006;
    const CMD_AUTOSTART: usize = 1007;
    const CMD_QUIT: usize = 1008;

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn write_tip_utf16(dst: &mut [u16; 128], text: &str) {
        dst.fill(0);
        for (slot, code_unit) in dst.iter_mut().take(127).zip(text.encode_utf16()) {
            *slot = code_unit;
        }
    }

    fn create_hicon_from_state(state: TrayVisualState) -> HICON {
        let size = 32i32;
        let argb = render_tray_icon_argb32(state, size);
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size,
                biHeight: -size, // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [unsafe { std::mem::zeroed() }],
        };
        let mut bits: *mut std::ffi::c_void = ptr::null_mut();
        let color_bmp: HBITMAP = unsafe {
            CreateDIBSection(
                ptr::null_mut(),
                &bmi,
                DIB_RGB_COLORS,
                &mut bits,
                ptr::null_mut(),
                0,
            )
        };
        if color_bmp.is_null() || bits.is_null() {
            return ptr::null_mut();
        }
        // Convert big-endian [A, R, G, B] to Windows BGRA [B, G, R, A]
        let bgra_slice = unsafe {
            std::slice::from_raw_parts_mut(bits.cast::<u8>(), (size * size * 4) as usize)
        };
        for (src, dst) in argb
            .as_chunks::<4>()
            .0
            .iter()
            .zip(bgra_slice.as_chunks_mut::<4>().0.iter_mut())
        {
            dst[0] = src[3]; // B
            dst[1] = src[2]; // G
            dst[2] = src[1]; // R
            dst[3] = src[0]; // A
        }
        let mask_stride = (size as usize).div_ceil(16) * 2;
        let mask_bits = vec![0u8; (size as usize) * mask_stride];
        let mask_bmp: HBITMAP =
            unsafe { CreateBitmap(size, size, 1, 1, mask_bits.as_ptr().cast()) };
        let icon_info = ICONINFO {
            fIcon: 1,
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp,
            hbmColor: color_bmp,
        };
        let hicon = unsafe { CreateIconIndirect(&icon_info) };
        unsafe {
            DeleteObject(color_bmp);
            if !mask_bmp.is_null() {
                DeleteObject(mask_bmp);
            }
        }
        hicon
    }

    struct TrayWindowState {
        snapshot: Arc<Mutex<TraySnapshot>>,
        cmd_tx: mpsc::UnboundedSender<TrayCommand>,
        current_icon: Cell<HICON>,
        current_visual_state: Cell<TrayVisualState>,
        taskbar_created_msg: u32,
    }

    #[derive(Clone)]
    pub struct Win32TrayHandle {
        hwnd_raw: Arc<AtomicIsize>,
        snapshot: Arc<Mutex<TraySnapshot>>,
        thread: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
    }

    impl Win32TrayHandle {
        pub fn update_snapshot(&self, next: TraySnapshot) {
            if let Ok(mut guard) = self.snapshot.lock() {
                *guard = next;
            }
            let raw = self.hwnd_raw.load(Ordering::SeqCst);
            if raw != 0 {
                unsafe {
                    PostMessageW(raw as HWND, WM_TRAY_REFRESH, 0, 0);
                }
            }
        }

        pub fn shutdown(self) {
            let raw = self.hwnd_raw.load(Ordering::SeqCst);
            if raw != 0 {
                unsafe {
                    PostMessageW(raw as HWND, WM_CLOSE, 0, 0);
                }
            }
            if let Ok(mut guard) = self.thread.lock() {
                if let Some(handle) = guard.take() {
                    if handle.thread().id() != std::thread::current().id() {
                        let _ = handle.join();
                    }
                }
            }
        }
    }

    unsafe fn show_context_menu(
        hwnd: HWND,
        snap: &TraySnapshot,
        cmd_tx: &mpsc::UnboundedSender<TrayCommand>,
    ) {
        let hmenu = CreatePopupMenu();
        if hmenu.is_null() {
            return;
        }

        let header = to_wide_null(&format!(
            "OpenBoxSync v{} — {}",
            openboxsync_core::APP_VERSION,
            snap.status_line()
        ));
        AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, header.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

        let open_lbl = to_wide_null("Open OpenBoxSync");
        AppendMenuW(hmenu, MF_STRING, CMD_OPEN_UI, open_lbl.as_ptr());
        let folders_lbl = to_wide_null("Select Folders...");
        AppendMenuW(hmenu, MF_STRING, CMD_FOLDERS, folders_lbl.as_ptr());
        let sync_lbl = to_wide_null("Sync Now");
        AppendMenuW(hmenu, MF_STRING, CMD_SYNC_NOW, sync_lbl.as_ptr());
        let pause_lbl = to_wide_null(if snap.paused {
            "Resume Syncing"
        } else {
            "Pause Syncing"
        });
        AppendMenuW(hmenu, MF_STRING, CMD_TOGGLE_PAUSE, pause_lbl.as_ptr());

        if snap.phase == DaemonPhase::NeedsFirstRunSetup {
            let setup_lbl = to_wide_null("Run Setup Wizard...");
            AppendMenuW(hmenu, MF_STRING, CMD_SETUP, setup_lbl.as_ptr());
        } else if snap.phase == DaemonPhase::AuthRequired {
            let auth_lbl = to_wide_null("Sign In to Box...");
            AppendMenuW(hmenu, MF_STRING, CMD_SETUP, auth_lbl.as_ptr());
        }
        if snap.circuit_breaker_active {
            let cb_lbl = to_wide_null("Review Mass-Delete Safety Pause...");
            AppendMenuW(hmenu, MF_STRING, CMD_RECOVERY, cb_lbl.as_ptr());
        } else if snap.recovery_issues_count > 0 {
            let rec_lbl = to_wide_null("Open Recovery...");
            AppendMenuW(hmenu, MF_STRING, CMD_RECOVERY, rec_lbl.as_ptr());
        }

        AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());
        let autostart_lbl = to_wide_null("Start on Login");
        let autostart_flags = if snap.autostart_enabled {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        AppendMenuW(
            hmenu,
            autostart_flags,
            CMD_AUTOSTART,
            autostart_lbl.as_ptr(),
        );
        AppendMenuW(hmenu, MF_SEPARATOR, 0, ptr::null());

        let quit_lbl = to_wide_null("Quit OpenBoxSync");
        AppendMenuW(hmenu, MF_STRING, CMD_QUIT, quit_lbl.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let chosen = TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            ptr::null(),
        ) as usize;
        // KB135788: force a task switch after TrackPopupMenu so subsequent clicks outside dismiss reliably.
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(hmenu);

        let cmd = match chosen {
            CMD_OPEN_UI => Some(TrayCommand::OpenUi("")),
            CMD_FOLDERS => Some(TrayCommand::OpenUi("--folders")),
            CMD_SYNC_NOW => Some(TrayCommand::SyncNow),
            CMD_TOGGLE_PAUSE => Some(TrayCommand::TogglePause),
            CMD_SETUP => Some(TrayCommand::OpenUi("--setup")),
            CMD_RECOVERY => Some(TrayCommand::OpenUi("--recovery")),
            CMD_AUTOSTART => Some(TrayCommand::SetAutostart(!snap.autostart_enabled)),
            CMD_QUIT => Some(TrayCommand::Quit),
            _ => None,
        };
        if let Some(c) = cmd {
            let _ = cmd_tx.send(c);
        }
    }

    unsafe fn add_tray_icon_for_state(hwnd: HWND, state: &TrayWindowState) -> bool {
        let snap = state.snapshot.lock().map(|g| g.clone()).unwrap_or_default();
        let visual = snap.visual_state();
        let mut icon = state.current_icon.get();
        if icon.is_null() || visual != state.current_visual_state.get() {
            let new_icon = create_hicon_from_state(visual);
            if !new_icon.is_null() {
                let old_icon = state.current_icon.replace(new_icon);
                state.current_visual_state.set(visual);
                if !old_icon.is_null() {
                    DestroyIcon(old_icon);
                }
                icon = new_icon;
            }
        }
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_UID;
        nid.uFlags = NIF_MESSAGE | NIF_TIP | if !icon.is_null() { NIF_ICON } else { 0 };
        nid.uCallbackMessage = WM_TRAY_CALLBACK;
        nid.hIcon = icon;
        write_tip_utf16(
            &mut nid.szTip,
            &format!("OpenBoxSync — {}", snap.status_line()),
        );
        Shell_NotifyIconW(NIM_ADD, &nid) != 0
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let user_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TrayWindowState;
            if !user_ptr.is_null() {
                let state = &*user_ptr;
                if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg {
                    // Explorer restarted and rebuilt the taskbar; re-register the tray icon.
                    let _ = add_tray_icon_for_state(hwnd, state);
                    return 0;
                }
            }
            match msg {
                WM_TRAY_CALLBACK if !user_ptr.is_null() => {
                    let event = (lparam as u32) & 0xFFFF;
                    if event == WM_RBUTTONUP {
                        let (snap, cmd_tx) = {
                            let state = &*user_ptr;
                            let snap = state.snapshot.lock().map(|g| g.clone()).unwrap_or_default();
                            (snap, state.cmd_tx.clone())
                        };
                        show_context_menu(hwnd, &snap, &cmd_tx);
                    } else if event == WM_LBUTTONDBLCLK {
                        let state = &*user_ptr;
                        let _ = state.cmd_tx.send(TrayCommand::OpenUi("--folders"));
                    }
                    0
                }
                WM_TRAY_REFRESH if !user_ptr.is_null() => {
                    let state = &*user_ptr;
                    let snap = state.snapshot.lock().map(|g| g.clone()).unwrap_or_default();
                    let next_visual = snap.visual_state();
                    let mut new_icon: HICON = ptr::null_mut();
                    if next_visual != state.current_visual_state.get()
                        || state.current_icon.get().is_null()
                    {
                        new_icon = create_hicon_from_state(next_visual);
                    }
                    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                    nid.hWnd = hwnd;
                    nid.uID = TRAY_UID;
                    nid.uFlags = NIF_TIP | if !new_icon.is_null() { NIF_ICON } else { 0 };
                    if !new_icon.is_null() {
                        nid.hIcon = new_icon;
                    }
                    write_tip_utf16(
                        &mut nid.szTip,
                        &format!("OpenBoxSync — {}", snap.status_line()),
                    );
                    Shell_NotifyIconW(NIM_MODIFY, &nid);
                    if !new_icon.is_null() {
                        let old_icon = state.current_icon.replace(new_icon);
                        state.current_visual_state.set(next_visual);
                        if !old_icon.is_null() {
                            DestroyIcon(old_icon);
                        }
                    }
                    0
                }
                WM_CLOSE => {
                    let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                    nid.hWnd = hwnd;
                    nid.uID = TRAY_UID;
                    Shell_NotifyIconW(NIM_DELETE, &nid);
                    DestroyWindow(hwnd);
                    0
                }
                WM_DESTROY => {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            }
        }))
        .unwrap_or(0)
    }

    pub fn spawn_win32_tray(
        initial: TraySnapshot,
        cmd_tx: mpsc::UnboundedSender<TrayCommand>,
    ) -> io::Result<Win32TrayHandle> {
        let snapshot = Arc::new(Mutex::new(initial.clone()));
        let hwnd_raw = Arc::new(AtomicIsize::new(0));
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<io::Result<()>>();

        let snap_for_thread = Arc::clone(&snapshot);
        let hwnd_for_thread = Arc::clone(&hwnd_raw);

        let thread_handle = std::thread::Builder::new()
            .name("obs-win32-tray".to_string())
            .spawn(move || {
                let class_name = to_wide_null("OpenBoxSyncTrayWindowClass");
                let hinstance = unsafe { GetModuleHandleW(ptr::null()) };
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(tray_wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinstance,
                    hIcon: ptr::null_mut(),
                    hCursor: ptr::null_mut(),
                    hbrBackground: ptr::null_mut(),
                    lpszMenuName: ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                };
                unsafe {
                    RegisterClassW(&wc);
                }
                let hwnd = unsafe {
                    CreateWindowExW(
                        0,
                        class_name.as_ptr(),
                        class_name.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        hinstance,
                        ptr::null(),
                    )
                };
                if hwnd.is_null() {
                    let _ = ready_tx.send(Err(io::Error::last_os_error()));
                    return;
                }

                let initial_visual = initial.visual_state();
                let initial_icon = create_hicon_from_state(initial_visual);
                let taskbar_created_w = to_wide_null("TaskbarCreated");
                let taskbar_created_msg =
                    unsafe { RegisterWindowMessageW(taskbar_created_w.as_ptr()) };
                let state = Box::new(TrayWindowState {
                    snapshot: snap_for_thread,
                    cmd_tx,
                    current_icon: Cell::new(initial_icon),
                    current_visual_state: Cell::new(initial_visual),
                    taskbar_created_msg,
                });
                let state_ptr = Box::into_raw(state);
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
                }

                let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = TRAY_UID;
                nid.uFlags =
                    NIF_MESSAGE | NIF_TIP | if !initial_icon.is_null() { NIF_ICON } else { 0 };
                nid.uCallbackMessage = WM_TRAY_CALLBACK;
                nid.hIcon = initial_icon;
                write_tip_utf16(
                    &mut nid.szTip,
                    &format!("OpenBoxSync — {}", initial.status_line()),
                );
                let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
                if added == 0 {
                    let err = io::Error::last_os_error();
                    unsafe {
                        DestroyWindow(hwnd);
                        let boxed = Box::from_raw(state_ptr);
                        let icon = boxed.current_icon.get();
                        if !icon.is_null() {
                            DestroyIcon(icon);
                        }
                    }
                    let _ = ready_tx.send(Err(err));
                    return;
                }

                hwnd_for_thread.store(hwnd as isize, Ordering::SeqCst);
                let _ = ready_tx.send(Ok(()));

                let mut msg: MSG = unsafe { std::mem::zeroed() };
                while unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) } > 0 {
                    unsafe {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }

                hwnd_for_thread.store(0, Ordering::SeqCst);
                unsafe {
                    if IsWindow(hwnd) != 0 {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                        DestroyWindow(hwnd);
                    }
                    let boxed = Box::from_raw(state_ptr);
                    let icon = boxed.current_icon.get();
                    if !icon.is_null() {
                        DestroyIcon(icon);
                    }
                }
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Win32TrayHandle {
                hwnd_raw,
                snapshot,
                thread: Arc::new(Mutex::new(Some(thread_handle))),
            }),
            Ok(Err(err)) => {
                let _ = thread_handle.join();
                Err(err)
            }
            Err(_) => {
                let _ = thread_handle.join();
                Err(io::Error::other("Win32 tray thread exited during startup"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tray_icon_argb32_cross_platform_rendering() {
        let idle = render_tray_icon_argb32(TrayVisualState::Idle, 32);
        let syncing = render_tray_icon_argb32(TrayVisualState::Syncing, 32);
        let attention = render_tray_icon_argb32(TrayVisualState::Attention, 32);
        assert_eq!(idle.len(), 32 * 32 * 4);
        assert_eq!(&idle[0..4], &[0, 0, 0, 0]);
        assert_ne!(idle, syncing);
        assert_ne!(idle, attention);
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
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

    #[cfg(unix)]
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
                ..TraySnapshot::default()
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

        assert_eq!(
            tray.tool_tip().title,
            format!("OpenBoxSync v{}", openboxsync_core::APP_VERSION)
        );
        assert!(labels.first().is_some_and(|l| l.starts_with(&format!(
            "OpenBoxSync v{} — ",
            openboxsync_core::APP_VERSION
        ))));
        assert!(labels.iter().any(|l| l == "Open OpenBoxSync"));
        assert!(labels.iter().any(|l| l == "Resume Sync"));
        assert!(labels.iter().any(|l| l == "Resolve Conflicts (2)..."));
        assert!(labels.iter().any(|l| l == "Open Recovery..."));
        assert!(labels.iter().any(|l| l == "Start on Login"));
        assert!(labels.iter().any(|l| l == "Show in Application Menu"));
        assert!(labels.iter().any(|l| l == "Pin Icon to Panel"));
        assert!(labels.iter().any(|l| l == "Quit OpenBoxSync"));
        assert!(!labels.iter().any(|l| l.contains("KDE")));

        // Verify clicking "Open OpenBoxSync" launches the default UI view.
        let open_item = menu
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::Standard(s) if s.label == "Open OpenBoxSync" => Some(s),
                _ => None,
            })
            .expect("Open OpenBoxSync item");
        assert!(open_item.enabled);
        (open_item.activate)(&mut tray);
        assert_eq!(rx.try_recv().ok(), Some(TrayCommand::OpenUi("")));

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

    #[cfg(unix)]
    #[test]
    fn test_tray_active_and_recent_transfers_submenu_escaping_and_open_path() {
        use openboxsync_core::db::{
            format_utc, ActivityLevel, NewActivityEntry, NewSyncRoot, SyncMode, TransferSession,
        };
        use openboxsync_core::transfers::{
            ACTIVITY_CATEGORY_FILE_DOWNLOADED, ACTIVITY_CATEGORY_FILE_UPLOADED,
        };
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(StateStore::open(&tmp.path().join("state.sqlite")).unwrap());
        let root_dir = tmp.path().join("Box");
        std::fs::create_dir_all(root_dir.join("Backups")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "Box".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: root_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-tray-1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let now = Utc::now();
        store
            .upsert_transfer_session(&TransferSession {
                session_id: "sess-live-1".to_string(),
                sync_root_id: root.id,
                box_item_id: None,
                rel_path: "Backups/signal_backup_2025.backup".to_string(),
                direction: TransferDirection::Upload,
                local_temp_path: None,
                total_size: 256 * 1024 * 1024,
                part_size: 64 * 1024 * 1024,
                completed_parts_json: serde_json::json!({
                    "endpoints": {
                        "upload_part": "https://upload.box.com/1",
                        "commit": "https://upload.box.com/1/commit",
                        "abort": "https://upload.box.com/1"
                    },
                    "parts": [
                        { "part_id": "p0", "offset": 0, "size": 67108864 }
                    ]
                })
                .to_string(),
                etag: None,
                expires_at: format_utc(now + chrono::Duration::hours(6)),
                created_at: format_utc(now),
                updated_at: format_utc(now),
            })
            .unwrap();

        store
            .log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: ACTIVITY_CATEGORY_FILE_DOWNLOADED.to_string(),
                sync_root_id: Some(root.id),
                box_id: Some("f-dl-1".to_string()),
                rel_path: Some("Docs/Lab_Policy_2026.pdf".to_string()),
                message: "Downloaded 'Docs/Lab_Policy_2026.pdf' (2.0 MiB)".to_string(),
                details_json: Some(serde_json::json!({ "size": 2 * 1024 * 1024 }).to_string()),
            })
            .unwrap();
        store
            .log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: ACTIVITY_CATEGORY_FILE_UPLOADED.to_string(),
                sync_root_id: Some(root.id),
                box_id: Some("f-up-1".to_string()),
                rel_path: Some("Backups/notes_final.txt".to_string()),
                message: "Uploaded 'Backups/notes_final.txt' (4.0 KiB)".to_string(),
                details_json: Some(serde_json::json!({ "size": 4096 }).to_string()),
            })
            .unwrap();

        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut tray = OpenBoxSyncTray::with_store(
            TraySnapshot {
                phase: DaemonPhase::Syncing,
                heavy_in_flight: 1,
                ..TraySnapshot::default()
            },
            tx,
            Some(Arc::clone(&store)),
        );

        // `menu_about_to_show` refreshes live active & recent transfers directly from SQLite.
        tray.menu_about_to_show();
        assert_eq!(tray.snapshot.active_transfers.len(), 1);
        assert_eq!(tray.snapshot.recent_transfers.len(), 2);
        assert!(
            tray.snapshot
                .status_line()
                .contains("signal_backup_2025.backup (1/4 • 25%)"),
            "unexpected status_line: {}",
            tray.snapshot.status_line()
        );

        let mut menu = tray.menu();
        let active_item = menu
            .iter()
            .find_map(|item| match item {
                MenuItem::Standard(s) if s.label.contains("Uploading") => Some(s),
                _ => None,
            })
            .expect("inline active transfer item");
        // Underscores must be doubled for DBusMenu so filenames render intact.
        assert!(
            active_item.label.contains("signal__backup__2025.backup")
                && active_item.label.contains("1/4")
                && active_item.label.contains("25%"),
            "unexpected active transfer label: {}",
            active_item.label
        );
        assert_eq!(active_item.icon_name, "go-up");

        let recent_sub = menu
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::SubMenu(sub) if sub.label == "Recent Transfers (2)" => Some(sub),
                _ => None,
            })
            .expect("Recent Transfers (2) submenu");
        assert_eq!(recent_sub.icon_name, "document-open-recent");

        let sub_labels: Vec<String> = recent_sub
            .submenu
            .iter()
            .filter_map(|item| match item {
                MenuItem::Standard(s) => Some(s.label.clone()),
                _ => None,
            })
            .collect();
        assert!(
            sub_labels[0].contains("↑ notes__final.txt (4.0 KiB)"),
            "expected newest upload first with escaped underscore: {sub_labels:?}"
        );
        assert!(
            sub_labels[1].contains("↓ Lab__Policy__2026.pdf (2.0 MiB)"),
            "expected download second with escaped underscores: {sub_labels:?}"
        );
        assert!(sub_labels.iter().any(|l| l == "View Full Activity Log..."));

        // Clicking a recent transfer emits OpenPath for its local containing directory.
        let first_recent = recent_sub
            .submenu
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::Standard(s) if s.label.contains("notes__final.txt") => Some(s),
                _ => None,
            })
            .expect("notes_final.txt recent transfer entry");
        (first_recent.activate)(&mut tray);
        assert_eq!(
            rx.try_recv().ok(),
            Some(TrayCommand::OpenPath(root_dir.join("Backups")))
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_tray_waiting_for_drive_is_calm_paused_state_with_check_drives_action() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let tray = OpenBoxSyncTray::new(
            TraySnapshot {
                phase: DaemonPhase::WaitingForDrive,
                paused: true,
                recovery_issues_count: 1,
                waiting_mounts: vec!["/mnt/data".to_string()],
                ..TraySnapshot::default()
            },
            tx,
        );

        assert_eq!(tray.snapshot.visual_state(), TrayVisualState::Paused);
        assert_eq!(tray.status(), Status::Passive);
        assert!(
            tray.snapshot.status_line().contains("/mnt/data"),
            "unexpected status line: {}",
            tray.snapshot.status_line()
        );

        let mut tray = tray;
        let mut menu = tray.menu();
        let check_item = menu
            .iter_mut()
            .find_map(|item| match item {
                MenuItem::Standard(s) if s.label == "Check Drives Now" => Some(s),
                _ => None,
            })
            .expect("Check Drives Now item should appear while waiting for drive");
        (check_item.activate)(&mut tray);
        assert_eq!(rx.try_recv().ok(), Some(TrayCommand::RevalidateMounts));
    }
}
