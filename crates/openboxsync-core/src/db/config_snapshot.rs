use super::{
    format_utc, BackupDeletePolicy, DbError, ExclusionRuleType, HydrationSettings,
    RootScanPriority, StateStore, SyncMode, TransferRuntimeSettings,
};
use crate::ignore::{validate_user_ignore_pattern, IgnorePresetId};
use crate::ipc::NotificationMode;
use crate::paths::AppPaths;
use crate::updater::{
    is_auto_update_check_enabled, set_auto_update_check_enabled, set_skipped_update_version,
    skipped_update_version,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Current schema version for serialized [`AppConfigSnapshot`] exports.
pub const APP_CONFIG_SNAPSHOT_VERSION: u32 = 1;

/// Non-secret hydration cache preferences captured in [`AppConfigSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrationConfigSnapshot {
    pub custom_cache_dir: Option<String>,
    pub max_cache_bytes: u64,
    pub idle_evict_secs: u64,
    pub thumbnailer_guard_bytes: u64,
}

/// Non-secret per-root exclusion rule entry captured in [`RootConfigSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootExclusionRuleSnapshot {
    pub rule_type: ExclusionRuleType,
    pub pattern: String,
}

/// Non-secret sync-root configuration, policies, and exclusions captured in [`AppConfigSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootConfigSnapshot {
    pub box_folder_id: String,
    pub name: String,
    pub sync_mode: SyncMode,
    pub local_path: String,
    pub local_override_path: Option<String>,
    pub enabled: bool,
    pub scan_priority: RootScanPriority,
    pub backup_delete_policy: BackupDeletePolicy,
    pub exclusion_rules: Vec<RootExclusionRuleSnapshot>,
}

/// Versioned, strictly non-secret snapshot of user preferences, ignore policies, hydration
/// settings, and sync-root definitions shared across Settings UI, CLI inspection, and profile
/// export/import.
///
/// Explicitly excludes OAuth/CCG/JWT tokens, client secrets, private keys, alert passwords,
/// and machine-specific safety markers (`machine_id`, `root_marker_uuid`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfigSnapshot {
    pub snapshot_version: u32,
    pub app_version: String,
    pub exported_at: String,
    pub autostart_enabled: bool,
    pub desktop_shortcut_enabled: bool,
    pub file_manager_badges_enabled: bool,
    pub pin_tray_icon: bool,
    pub notification_mode: NotificationMode,
    pub systemd_service_enabled: bool,
    pub auto_update_check_enabled: bool,
    pub skipped_update_version: Option<String>,
    pub transfer_settings: TransferRuntimeSettings,
    pub hydration: HydrationConfigSnapshot,
    pub enabled_ignore_presets: Vec<IgnorePresetId>,
    pub global_ignore_patterns: Vec<String>,
    pub roots: Vec<RootConfigSnapshot>,
}

impl StateStore {
    /// Exports a versioned, strictly non-secret [`AppConfigSnapshot`] from SQLite.
    pub fn export_config_snapshot(&self, paths: &AppPaths) -> Result<AppConfigSnapshot, DbError> {
        let hydration_live = self.load_hydration_settings(paths)?;
        let custom_cache_dir = self
            .custom_hydration_cache_dir()?
            .map(|p| p.display().to_string());
        let ignore_cfg = self.load_global_ignore_config()?;
        let global_ignore_patterns = ignore_cfg
            .custom_rules
            .into_iter()
            .filter(|r| r.enabled)
            .map(|r| r.pattern)
            .collect();

        let sync_roots = self.list_sync_roots()?;
        let mut roots = Vec::with_capacity(sync_roots.len());
        for root in sync_roots {
            let scan_priority = self.get_root_scan_priority(root.id)?;
            let backup_delete_policy = self.get_root_backup_delete_policy(root.id)?;
            let exclusion_rules = self
                .list_exclusion_rules(root.id)?
                .into_iter()
                .map(|r| RootExclusionRuleSnapshot {
                    rule_type: r.rule_type,
                    pattern: r.pattern,
                })
                .collect();
            roots.push(RootConfigSnapshot {
                box_folder_id: root.box_folder_id,
                name: root.name,
                sync_mode: root.sync_mode,
                local_path: root.local_path,
                local_override_path: root.local_override_path,
                enabled: root.enabled,
                scan_priority,
                backup_delete_policy,
                exclusion_rules,
            });
        }

        Ok(AppConfigSnapshot {
            snapshot_version: APP_CONFIG_SNAPSHOT_VERSION,
            app_version: crate::APP_VERSION.to_string(),
            exported_at: format_utc(Utc::now()),
            autostart_enabled: self.autostart_enabled()?,
            desktop_shortcut_enabled: self.desktop_shortcut_enabled()?,
            file_manager_badges_enabled: self.file_manager_badges_enabled()?,
            pin_tray_icon: self.pin_tray_icon()?,
            notification_mode: self.notification_mode()?,
            systemd_service_enabled: self.systemd_service_enabled()?,
            auto_update_check_enabled: is_auto_update_check_enabled(self)?,
            skipped_update_version: skipped_update_version(self)?,
            transfer_settings: self.transfer_runtime_settings()?,
            hydration: HydrationConfigSnapshot {
                custom_cache_dir,
                max_cache_bytes: hydration_live.max_cache_bytes,
                idle_evict_secs: hydration_live.idle_evict_secs,
                thumbnailer_guard_bytes: hydration_live.thumbnailer_guard_bytes,
            },
            enabled_ignore_presets: ignore_cfg.enabled_presets,
            global_ignore_patterns,
            roots,
        })
    }

    /// Applies runtime, desktop, notification, update, transfer, hydration, and global-ignore
    /// preferences from a validated [`AppConfigSnapshot`] without touching sync roots or secrets.
    pub fn apply_runtime_preferences_from_snapshot(
        &self,
        paths: &AppPaths,
        snapshot: &AppConfigSnapshot,
    ) -> Result<(), DbError> {
        if snapshot.snapshot_version != APP_CONFIG_SNAPSHOT_VERSION {
            return Err(DbError::InvalidEnum(format!(
                "unsupported AppConfigSnapshot version `{}` (expected `{APP_CONFIG_SNAPSHOT_VERSION}`)",
                snapshot.snapshot_version
            )));
        }

        let mut validated_patterns = Vec::with_capacity(snapshot.global_ignore_patterns.len());
        for pat in &snapshot.global_ignore_patterns {
            let trimmed = pat.trim();
            if !trimmed.is_empty() {
                let clean = validate_user_ignore_pattern(trimmed).map_err(|e| {
                    DbError::InvalidEnum(format!("ignore pattern `{trimmed}`: {e}"))
                })?;
                validated_patterns.push(clean);
            }
        }

        self.set_autostart_enabled_meta(snapshot.autostart_enabled)?;
        self.set_desktop_shortcut_enabled_meta(snapshot.desktop_shortcut_enabled)?;
        self.set_file_manager_badges_enabled_meta(snapshot.file_manager_badges_enabled)?;
        self.set_pin_tray_icon_meta(snapshot.pin_tray_icon)?;
        self.set_notification_mode_meta(snapshot.notification_mode)?;
        self.set_systemd_service_enabled_meta(snapshot.systemd_service_enabled)?;
        set_auto_update_check_enabled(self, snapshot.auto_update_check_enabled)?;
        set_skipped_update_version(self, snapshot.skipped_update_version.as_deref())?;
        self.set_transfer_runtime_settings(&snapshot.transfer_settings)?;

        let cache_dir = snapshot
            .hydration
            .custom_cache_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| paths.default_hydration_cache_dir());
        self.save_hydration_settings(
            paths,
            &HydrationSettings {
                cache_dir,
                max_cache_bytes: snapshot.hydration.max_cache_bytes,
                idle_evict_secs: snapshot.hydration.idle_evict_secs,
                thumbnailer_guard_bytes: snapshot.hydration.thumbnailer_guard_bytes,
            },
        )?;

        for &preset in IgnorePresetId::ALL {
            let enabled = snapshot.enabled_ignore_presets.contains(&preset);
            self.set_ignore_preset_enabled(preset, enabled)?;
        }
        self.replace_global_ignore_rules(&validated_patterns)?;
        Ok(())
    }
}
