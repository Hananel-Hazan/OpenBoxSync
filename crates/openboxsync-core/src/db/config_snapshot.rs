use super::{
    format_utc, ActivityLevel, BackupDeletePolicy, DbError, ExclusionRuleType, HydrationSettings,
    NewActivityEntry, NewSyncRoot, RootScanPriority, StateStore, SyncMode, TransferRuntimeSettings,
};
use crate::ignore::{validate_user_ignore_pattern, IgnorePresetId};
use crate::ipc::NotificationMode;
use crate::paths::AppPaths;
use crate::safe_namemap::IncompatibleNamePolicy;
use crate::sharing::SharedLinkAccess;
use crate::split_backup::{OversizedFilePolicy, MIN_USER_SPLIT_PART_SIZE_BYTES};
use crate::startup::{
    effective_sync_root_path, is_path_inside, normalize_lexical_path, paths_overlap,
    probe_fuse_available, resolve_existing_prefix, sync_root_paths_conflict,
};
use crate::updater::{
    is_auto_update_check_enabled, set_auto_update_check_enabled, set_skipped_update_version,
    skipped_update_version,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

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
    #[serde(default)]
    pub oversized_file_policy: OversizedFilePolicy,
    #[serde(default)]
    pub incompatible_name_policy: IncompatibleNamePolicy,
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
    #[serde(default)]
    pub default_shared_link_access: SharedLinkAccess,
    pub systemd_service_enabled: bool,
    pub auto_update_check_enabled: bool,
    pub skipped_update_version: Option<String>,
    pub transfer_settings: TransferRuntimeSettings,
    pub hydration: HydrationConfigSnapshot,
    pub enabled_ignore_presets: Vec<IgnorePresetId>,
    pub global_ignore_patterns: Vec<String>,
    pub roots: Vec<RootConfigSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigImportIssueSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigImportValidationIssue {
    pub severity: ConfigImportIssueSeverity,
    pub code: String,
    pub field: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigImportRootAction {
    CreateNew,
    UpdateExisting { existing_root_id: i64 },
    SkippedConflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigImportRootPlan {
    pub box_folder_id: String,
    pub name: String,
    pub sync_mode: SyncMode,
    pub effective_local_path: String,
    pub enabled: bool,
    pub exclusion_rule_count: usize,
    pub action: ConfigImportRootAction,
}

/// Structured pre-flight / execution report returned by
/// [`StateStore::validate_and_import_config_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigImportDryRunReport {
    pub dry_run: bool,
    pub applied: bool,
    pub valid: bool,
    pub include_roots: bool,
    pub snapshot_version: u32,
    pub source_app_version: String,
    pub preferences_changed: Vec<String>,
    pub root_plans: Vec<ConfigImportRootPlan>,
    pub issues: Vec<ConfigImportValidationIssue>,
    pub roots_created: usize,
    pub roots_updated: usize,
}

impl ConfigImportDryRunReport {
    pub fn has_errors(&self) -> bool {
        self.issues
            .iter()
            .any(|i| i.severity == ConfigImportIssueSeverity::Error)
    }

    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == ConfigImportIssueSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == ConfigImportIssueSeverity::Warning)
            .count()
    }
}

fn symmetric_root_paths_conflict(
    mode_a: SyncMode,
    path_a: &Path,
    mode_b: SyncMode,
    path_b: &Path,
) -> bool {
    sync_root_paths_conflict(mode_a, path_a, mode_b, path_b)
        && sync_root_paths_conflict(mode_b, path_b, mode_a, path_a)
}

fn diff_runtime_preferences(
    current: &AppConfigSnapshot,
    incoming: &AppConfigSnapshot,
) -> Vec<String> {
    let mut changes = Vec::new();
    if current.autostart_enabled != incoming.autostart_enabled {
        changes.push(format!(
            "autostart_enabled: {} -> {}",
            current.autostart_enabled, incoming.autostart_enabled
        ));
    }
    if current.desktop_shortcut_enabled != incoming.desktop_shortcut_enabled {
        changes.push(format!(
            "desktop_shortcut_enabled: {} -> {}",
            current.desktop_shortcut_enabled, incoming.desktop_shortcut_enabled
        ));
    }
    if current.file_manager_badges_enabled != incoming.file_manager_badges_enabled {
        changes.push(format!(
            "file_manager_badges_enabled: {} -> {}",
            current.file_manager_badges_enabled, incoming.file_manager_badges_enabled
        ));
    }
    if current.pin_tray_icon != incoming.pin_tray_icon {
        changes.push(format!(
            "pin_tray_icon: {} -> {}",
            current.pin_tray_icon, incoming.pin_tray_icon
        ));
    }
    if current.notification_mode != incoming.notification_mode {
        changes.push(format!(
            "notification_mode: {:?} -> {:?}",
            current.notification_mode, incoming.notification_mode
        ));
    }
    if current.default_shared_link_access != incoming.default_shared_link_access {
        changes.push(format!(
            "default_shared_link_access: {} -> {}",
            current.default_shared_link_access.as_box_api_str(),
            incoming.default_shared_link_access.as_box_api_str()
        ));
    }
    if current.systemd_service_enabled != incoming.systemd_service_enabled {
        changes.push(format!(
            "systemd_service_enabled: {} -> {}",
            current.systemd_service_enabled, incoming.systemd_service_enabled
        ));
    }
    if current.auto_update_check_enabled != incoming.auto_update_check_enabled {
        changes.push(format!(
            "auto_update_check_enabled: {} -> {}",
            current.auto_update_check_enabled, incoming.auto_update_check_enabled
        ));
    }
    if current.skipped_update_version != incoming.skipped_update_version {
        changes.push(format!(
            "skipped_update_version: {:?} -> {:?}",
            current.skipped_update_version, incoming.skipped_update_version
        ));
    }
    if current.transfer_settings != incoming.transfer_settings {
        changes.push("transfer_settings updated".to_string());
    }
    if current.hydration != incoming.hydration {
        changes.push(format!(
            "hydration cache settings updated (max_cache_bytes: {} -> {}, idle_evict_secs: {} -> {})",
            current.hydration.max_cache_bytes,
            incoming.hydration.max_cache_bytes,
            current.hydration.idle_evict_secs,
            incoming.hydration.idle_evict_secs
        ));
    }
    if current.enabled_ignore_presets != incoming.enabled_ignore_presets {
        changes.push(format!(
            "enabled_ignore_presets: {} -> {}",
            current.enabled_ignore_presets.len(),
            incoming.enabled_ignore_presets.len()
        ));
    }
    if current.global_ignore_patterns != incoming.global_ignore_patterns {
        changes.push(format!(
            "global_ignore_patterns: {} -> {}",
            current.global_ignore_patterns.len(),
            incoming.global_ignore_patterns.len()
        ));
    }
    changes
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
            let oversized_file_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
                self.get_root_oversized_file_policy(root.id)?
            } else {
                OversizedFilePolicy::Skip
            };
            let incompatible_name_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
                self.get_root_incompatible_name_policy(root.id)?
            } else {
                IncompatibleNamePolicy::Skip
            };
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
                oversized_file_policy,
                incompatible_name_policy,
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
            default_shared_link_access: self.default_shared_link_access()?,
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
        self.set_default_shared_link_access_meta(snapshot.default_shared_link_access)?;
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

    /// Validates a serialized non-secret [`AppConfigSnapshot`] (checking schema version, ignore
    /// patterns, hydration cache directory safety, path overlaps, and missing parent directories)
    /// and optionally applies it to SQLite when `dry_run` is `false` and zero errors are found.
    ///
    /// Guarantees ZERO SQLite mutations when `dry_run == true` or when validation reports any
    /// error. Secrets, tokens, passwords, and machine markers are never read or written.
    pub fn validate_and_import_config_snapshot(
        &self,
        paths: &AppPaths,
        snapshot: &AppConfigSnapshot,
        dry_run: bool,
        include_roots: bool,
    ) -> Result<ConfigImportDryRunReport, DbError> {
        let mut issues: Vec<ConfigImportValidationIssue> = Vec::new();
        let current = self.export_config_snapshot(paths)?;
        let preferences_changed = diff_runtime_preferences(&current, snapshot);

        if snapshot.snapshot_version != APP_CONFIG_SNAPSHOT_VERSION {
            issues.push(ConfigImportValidationIssue {
                severity: ConfigImportIssueSeverity::Error,
                code: "unsupported_snapshot_version".to_string(),
                field: "snapshot_version".to_string(),
                message: format!(
                    "Unsupported config profile version `{}` (expected `{APP_CONFIG_SNAPSHOT_VERSION}`).",
                    snapshot.snapshot_version
                ),
            });
        }

        if let Err(err) = snapshot.transfer_settings.pacing.clone().normalized() {
            issues.push(ConfigImportValidationIssue {
                severity: ConfigImportIssueSeverity::Error,
                code: "invalid_pacing_policy".to_string(),
                field: "transfer_settings.pacing".to_string(),
                message: format!("Invalid bandwidth schedule or power pacing policy: {err}"),
            });
        }

        for (idx, pat) in snapshot.global_ignore_patterns.iter().enumerate() {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Err(err) = validate_user_ignore_pattern(trimmed) {
                issues.push(ConfigImportValidationIssue {
                    severity: ConfigImportIssueSeverity::Error,
                    code: "invalid_ignore_pattern".to_string(),
                    field: format!("global_ignore_patterns[{idx}]"),
                    message: format!("Invalid global ignore pattern `{trimmed}`: {err}"),
                });
            }
        }

        let existing_roots = self.list_sync_roots()?;
        let existing_by_box_id: HashMap<&str, &super::SyncRoot> = existing_roots
            .iter()
            .map(|r| (r.box_folder_id.as_str(), r))
            .collect();

        let state_root = paths.root();
        let mut root_plans: Vec<ConfigImportRootPlan> = Vec::new();
        let mut accepted_imported_paths: Vec<(String, SyncMode, PathBuf)> = Vec::new();
        let mut seen_box_ids: HashSet<String> = HashSet::new();

        if include_roots {
            let fuse_ok = probe_fuse_available();
            for (idx, root) in snapshot.roots.iter().enumerate() {
                let field_prefix = format!("roots[{idx}]");
                let box_id = root.box_folder_id.trim();
                let name = root.name.trim();
                let eff_str = root
                    .local_override_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| root.local_path.trim());
                let eff_path = PathBuf::from(eff_str);
                let mut root_has_error = false;

                if box_id.is_empty() {
                    root_has_error = true;
                    issues.push(ConfigImportValidationIssue {
                        severity: ConfigImportIssueSeverity::Error,
                        code: "missing_box_folder_id".to_string(),
                        field: format!("{field_prefix}.box_folder_id"),
                        message: "Sync folder entry is missing a Box folder ID.".to_string(),
                    });
                } else if !seen_box_ids.insert(box_id.to_string()) {
                    root_has_error = true;
                    issues.push(ConfigImportValidationIssue {
                        severity: ConfigImportIssueSeverity::Error,
                        code: "duplicate_box_folder_id".to_string(),
                        field: format!("{field_prefix}.box_folder_id"),
                        message: format!(
                            "Profile contains duplicate sync root entry for Box folder ID `{box_id}`."
                        ),
                    });
                }

                if name.is_empty() {
                    root_has_error = true;
                    issues.push(ConfigImportValidationIssue {
                        severity: ConfigImportIssueSeverity::Error,
                        code: "missing_root_name".to_string(),
                        field: format!("{field_prefix}.name"),
                        message: "Sync folder entry is missing a display name.".to_string(),
                    });
                }

                if eff_str.is_empty() || !eff_path.is_absolute() {
                    root_has_error = true;
                    issues.push(ConfigImportValidationIssue {
                        severity: ConfigImportIssueSeverity::Error,
                        code: "invalid_local_path".to_string(),
                        field: format!("{field_prefix}.local_path"),
                        message: format!(
                            "Local path `{eff_str}` for folder `{name}` must be an absolute path."
                        ),
                    });
                } else {
                    if resolve_existing_prefix(&eff_path) == resolve_existing_prefix(state_root)
                        || normalize_lexical_path(&eff_path) == normalize_lexical_path(state_root)
                        || is_path_inside(&eff_path, state_root)
                        || is_path_inside(state_root, &eff_path)
                    {
                        root_has_error = true;
                        issues.push(ConfigImportValidationIssue {
                            severity: ConfigImportIssueSeverity::Error,
                            code: "path_inside_state_root".to_string(),
                            field: format!("{field_prefix}.local_path"),
                            message: format!(
                                "Local path `{}` for `{name}` overlaps OpenBoxSync's internal state directory.",
                                eff_path.display()
                            ),
                        });
                    }

                    if !eff_path.exists() && eff_path.parent().is_none_or(|p| !p.exists()) {
                        root_has_error = true;
                        issues.push(ConfigImportValidationIssue {
                            severity: ConfigImportIssueSeverity::Error,
                            code: "missing_parent_directory".to_string(),
                            field: format!("{field_prefix}.local_path"),
                            message: format!(
                                "Parent directory for `{}` (folder `{name}`) does not exist on this machine. Create the parent directory, update the path, or import preferences without folders.",
                                eff_path.display()
                            ),
                        });
                    }

                    for (prev_id, prev_mode, prev_path) in &accepted_imported_paths {
                        if symmetric_root_paths_conflict(
                            root.sync_mode,
                            &eff_path,
                            *prev_mode,
                            prev_path,
                        ) {
                            root_has_error = true;
                            issues.push(ConfigImportValidationIssue {
                                severity: ConfigImportIssueSeverity::Error,
                                code: "path_overlap_in_profile".to_string(),
                                field: format!("{field_prefix}.local_path"),
                                message: format!(
                                    "Local path `{}` for `{name}` overlaps another folder in the profile (`{prev_id}` at `{}`).",
                                    eff_path.display(),
                                    prev_path.display()
                                ),
                            });
                        }
                    }

                    for existing in &existing_roots {
                        if existing.box_folder_id == box_id {
                            continue;
                        }
                        let existing_eff = effective_sync_root_path(existing);
                        if symmetric_root_paths_conflict(
                            root.sync_mode,
                            &eff_path,
                            existing.sync_mode,
                            existing_eff,
                        ) {
                            root_has_error = true;
                            issues.push(ConfigImportValidationIssue {
                                severity: ConfigImportIssueSeverity::Error,
                                code: "path_overlap_with_existing_root".to_string(),
                                field: format!("{field_prefix}.local_path"),
                                message: format!(
                                    "Local path `{}` for `{name}` overlaps existing synced folder `{}` at `{}`.",
                                    eff_path.display(),
                                    existing.name,
                                    existing_eff.display()
                                ),
                            });
                        }
                    }
                }

                if root.oversized_file_policy.is_split()
                    && root.sync_mode != SyncMode::BackupUploadOnly
                {
                    root_has_error = true;
                    issues.push(ConfigImportValidationIssue {
                        severity: ConfigImportIssueSeverity::Error,
                        code: "unsupported_oversized_file_policy".to_string(),
                        field: format!("{field_prefix}.oversized_file_policy"),
                        message: format!(
                            "Folder `{name}` configures oversized-file splitting, which applies strictly to `backup-upload-only` roots (mode is `{}`).",
                            root.sync_mode.as_str()
                        ),
                    });
                }

                if root.incompatible_name_policy.is_safe_map()
                    && root.sync_mode != SyncMode::BackupUploadOnly
                {
                    root_has_error = true;
                    issues.push(ConfigImportValidationIssue {
                        severity: ConfigImportIssueSeverity::Error,
                        code: "unsupported_incompatible_name_policy".to_string(),
                        field: format!("{field_prefix}.incompatible_name_policy"),
                        message: format!(
                            "Folder `{name}` configures Box-incompatible filename safe mapping, which applies strictly to `backup-upload-only` roots (mode is `{}`).",
                            root.sync_mode.as_str()
                        ),
                    });
                }

                if let Some(bytes) = root.oversized_file_policy.override_part_size_bytes() {
                    if bytes < MIN_USER_SPLIT_PART_SIZE_BYTES {
                        root_has_error = true;
                        issues.push(ConfigImportValidationIssue {
                            severity: ConfigImportIssueSeverity::Error,
                            code: "invalid_split_part_size".to_string(),
                            field: format!("{field_prefix}.oversized_file_policy"),
                            message: format!(
                                "Custom split part size ({bytes} bytes) for folder `{name}` must be at least {MIN_USER_SPLIT_PART_SIZE_BYTES} bytes (1 MiB)."
                            ),
                        });
                    }
                }

                if root.sync_mode == SyncMode::OnlineOnly && !fuse_ok {
                    issues.push(ConfigImportValidationIssue {
                        severity: ConfigImportIssueSeverity::Warning,
                        code: "online_only_fuse_unavailable".to_string(),
                        field: format!("{field_prefix}.sync_mode"),
                        message: format!(
                            "Folder `{name}` uses Online-Only mode, but {}.",
                            crate::startup::online_only_unavailable_message()
                        ),
                    });
                }

                for rule in &root.exclusion_rules {
                    if rule.pattern.trim().is_empty() {
                        issues.push(ConfigImportValidationIssue {
                            severity: ConfigImportIssueSeverity::Warning,
                            code: "empty_exclusion_rule".to_string(),
                            field: format!("{field_prefix}.exclusion_rules"),
                            message: format!(
                                "Ignoring blank exclusion rule entry on folder `{name}`."
                            ),
                        });
                    }
                }

                let action = if root_has_error {
                    ConfigImportRootAction::SkippedConflict
                } else if let Some(existing) = existing_by_box_id.get(box_id) {
                    accepted_imported_paths.push((
                        box_id.to_string(),
                        root.sync_mode,
                        eff_path.clone(),
                    ));
                    ConfigImportRootAction::UpdateExisting {
                        existing_root_id: existing.id,
                    }
                } else {
                    accepted_imported_paths.push((
                        box_id.to_string(),
                        root.sync_mode,
                        eff_path.clone(),
                    ));
                    ConfigImportRootAction::CreateNew
                };

                root_plans.push(ConfigImportRootPlan {
                    box_folder_id: box_id.to_string(),
                    name: name.to_string(),
                    sync_mode: root.sync_mode,
                    effective_local_path: eff_str.to_string(),
                    enabled: root.enabled,
                    exclusion_rule_count: root
                        .exclusion_rules
                        .iter()
                        .filter(|r| !r.pattern.trim().is_empty())
                        .count(),
                    action,
                });
            }
        }

        // Validate custom hydration cache directory against state root and all effective sync roots.
        if let Some(raw_cache) = snapshot
            .hydration
            .custom_cache_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let cache_path = Path::new(raw_cache);
            if !cache_path.is_absolute() {
                issues.push(ConfigImportValidationIssue {
                    severity: ConfigImportIssueSeverity::Error,
                    code: "invalid_cache_dir".to_string(),
                    field: "hydration.custom_cache_dir".to_string(),
                    message: format!(
                        "Custom hydration cache directory `{raw_cache}` must be an absolute path."
                    ),
                });
            } else {
                if resolve_existing_prefix(cache_path) == resolve_existing_prefix(state_root)
                    || normalize_lexical_path(cache_path) == normalize_lexical_path(state_root)
                    || is_path_inside(state_root, cache_path)
                {
                    issues.push(ConfigImportValidationIssue {
                        severity: ConfigImportIssueSeverity::Error,
                        code: "cache_dir_overlaps_state_root".to_string(),
                        field: "hydration.custom_cache_dir".to_string(),
                        message: format!(
                            "Custom hydration cache directory `{raw_cache}` cannot equal or enclose OpenBoxSync's state root."
                        ),
                    });
                }

                let mut checked_roots: Vec<PathBuf> = existing_roots
                    .iter()
                    .map(|r| effective_sync_root_path(r).to_path_buf())
                    .collect();
                for (_, _, p) in &accepted_imported_paths {
                    checked_roots.push(p.clone());
                }
                for root_path in &checked_roots {
                    if paths_overlap(cache_path, root_path) {
                        issues.push(ConfigImportValidationIssue {
                            severity: ConfigImportIssueSeverity::Error,
                            code: "cache_dir_overlaps_sync_root".to_string(),
                            field: "hydration.custom_cache_dir".to_string(),
                            message: format!(
                                "Custom hydration cache directory `{raw_cache}` overlaps sync folder `{}`.",
                                root_path.display()
                            ),
                        });
                        break;
                    }
                }

                if !cache_path.exists() && cache_path.parent().is_none_or(|p| !p.exists()) {
                    issues.push(ConfigImportValidationIssue {
                        severity: ConfigImportIssueSeverity::Error,
                        code: "missing_cache_parent_directory".to_string(),
                        field: "hydration.custom_cache_dir".to_string(),
                        message: format!(
                            "Parent directory for custom hydration cache `{raw_cache}` does not exist on this machine."
                        ),
                    });
                }
            }
        }

        let valid = !issues
            .iter()
            .any(|i| i.severity == ConfigImportIssueSeverity::Error);

        let mut report = ConfigImportDryRunReport {
            dry_run,
            applied: false,
            valid,
            include_roots,
            snapshot_version: snapshot.snapshot_version,
            source_app_version: snapshot.app_version.clone(),
            preferences_changed,
            root_plans,
            issues,
            roots_created: 0,
            roots_updated: 0,
        };

        if dry_run || !valid {
            return Ok(report);
        }

        self.apply_runtime_preferences_from_snapshot(paths, snapshot)?;

        if include_roots {
            for root in &snapshot.roots {
                let box_id = root.box_folder_id.trim();
                let name = root.name.trim();
                let local_path = root.local_path.trim();
                let local_override = root
                    .local_override_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                let target_root_id =
                    if let Some(existing) = self.get_sync_root_by_box_folder_id(box_id)? {
                        if existing.name != name {
                            self.update_sync_root_name(existing.id, name)?;
                        }
                        if existing.sync_mode != root.sync_mode {
                            self.update_sync_root_mode(existing.id, root.sync_mode)?;
                        }
                        if existing.local_path != local_path
                            || existing.local_override_path.as_deref() != local_override
                        {
                            self.update_sync_root_paths(
                                existing.id,
                                local_path,
                                local_override,
                                existing.expected_mount_point.as_deref(),
                                existing.expected_device_id,
                            )?;
                        }
                        self.set_sync_root_enabled(existing.id, root.enabled)?;
                        report.roots_updated += 1;
                        existing.id
                    } else {
                        let created = self.insert_sync_root(&NewSyncRoot {
                            box_folder_id: box_id.to_string(),
                            name: name.to_string(),
                            sync_mode: root.sync_mode,
                            local_path: local_path.to_string(),
                            local_override_path: local_override.map(ToString::to_string),
                            root_marker_uuid: uuid::Uuid::new_v4().to_string(),
                            expected_mount_point: None,
                            expected_device_id: None,
                            enabled: root.enabled,
                        })?;
                        report.roots_created += 1;
                        created.id
                    };

                self.set_root_scan_priority(target_root_id, root.scan_priority)?;
                self.set_root_backup_delete_policy(target_root_id, root.backup_delete_policy)?;
                let effective_oversized = if root.sync_mode == SyncMode::BackupUploadOnly {
                    root.oversized_file_policy
                } else {
                    OversizedFilePolicy::Skip
                };
                self.set_root_oversized_file_policy(target_root_id, effective_oversized)?;
                let effective_name_policy = if root.sync_mode == SyncMode::BackupUploadOnly {
                    root.incompatible_name_policy
                } else {
                    IncompatibleNamePolicy::Skip
                };
                self.set_root_incompatible_name_policy(target_root_id, effective_name_policy)?;

                // Synchronize exclusion rules cleanly for this root.
                let desired_rules: Vec<(ExclusionRuleType, String)> = root
                    .exclusion_rules
                    .iter()
                    .filter_map(|r| {
                        let p = r.pattern.trim();
                        (!p.is_empty()).then(|| (r.rule_type, p.to_string()))
                    })
                    .collect();
                let existing_rules = self.list_exclusion_rules(target_root_id)?;
                for old in existing_rules {
                    if !desired_rules
                        .iter()
                        .any(|(rt, pat)| *rt == old.rule_type && pat == &old.pattern)
                    {
                        let _ = self.remove_exclusion_rule(old.id)?;
                    }
                }
                for (rt, pat) in desired_rules {
                    let _ = self.add_exclusion_rule(target_root_id, rt, &pat)?;
                }
            }
        }

        report.applied = true;
        let _ = self.log_activity(&NewActivityEntry {
            level: ActivityLevel::Info,
            category: "config_snapshot_imported".to_string(),
            sync_root_id: None,
            box_id: None,
            rel_path: None,
            message: format!(
                "Imported settings profile (v{} from OpenBoxSync v{}; {} pref change(s), {} root(s) created, {} root(s) updated)",
                report.snapshot_version,
                report.source_app_version,
                report.preferences_changed.len(),
                report.roots_created,
                report.roots_updated
            ),
            details_json: None,
        });
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_config_snapshot_oversized_file_policy_roundtrip_and_validation() {
        let tmp = TempDir::new().unwrap();
        let src_paths = AppPaths::from_root(tmp.path().join("src_state"));
        src_paths.ensure_dirs().unwrap();
        let src_store = StateStore::open_in_app_paths(&src_paths).unwrap();

        let backup_dir = tmp.path().join("backup_data");
        let two_way_dir = tmp.path().join("two_way_data");
        std::fs::create_dir_all(&backup_dir).unwrap();
        std::fs::create_dir_all(&two_way_dir).unwrap();

        let backup_root = src_store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-b1".to_string(),
                name: "ServerBackup".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: backup_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-b1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let two_way_root = src_store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-tw1".to_string(),
                name: "Projects".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: two_way_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-tw1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let custom_policy = OversizedFilePolicy::Split {
            part_size_bytes: Some(2 * 1024 * 1024 * 1024),
        };
        src_store
            .set_root_oversized_file_policy(backup_root.id, custom_policy)
            .unwrap();
        // Even if a stale key existed on a non-backup root, export normalizes it to Skip.
        src_store
            .set_root_oversized_file_policy(
                two_way_root.id,
                OversizedFilePolicy::Split {
                    part_size_bytes: None,
                },
            )
            .unwrap();

        let snap = src_store.export_config_snapshot(&src_paths).unwrap();
        let snap_backup = snap
            .roots
            .iter()
            .find(|r| r.box_folder_id == "box-b1")
            .unwrap();
        assert_eq!(snap_backup.oversized_file_policy, custom_policy);
        let snap_tw = snap
            .roots
            .iter()
            .find(|r| r.box_folder_id == "box-tw1")
            .unwrap();
        assert_eq!(snap_tw.oversized_file_policy, OversizedFilePolicy::Skip);

        // Import cleanly into a fresh destination store.
        let dst_paths = AppPaths::from_root(tmp.path().join("dst_state"));
        dst_paths.ensure_dirs().unwrap();
        let dst_store = StateStore::open_in_app_paths(&dst_paths).unwrap();
        let rep = dst_store
            .validate_and_import_config_snapshot(&dst_paths, &snap, false, true)
            .unwrap();
        assert!(rep.valid, "issues: {:?}", rep.issues);
        assert!(rep.applied);
        let imported_b = dst_store
            .get_sync_root_by_box_folder_id("box-b1")
            .unwrap()
            .unwrap();
        assert_eq!(
            dst_store
                .get_root_oversized_file_policy(imported_b.id)
                .unwrap(),
            custom_policy
        );

        // Reject split policy on non-backup root AND part_size < 1 MiB with zero DB mutations.
        let mut bad_snap = snap.clone();
        bad_snap
            .roots
            .iter_mut()
            .find(|r| r.box_folder_id == "box-tw1")
            .unwrap()
            .oversized_file_policy = OversizedFilePolicy::Split {
            part_size_bytes: None,
        };
        bad_snap
            .roots
            .iter_mut()
            .find(|r| r.box_folder_id == "box-b1")
            .unwrap()
            .oversized_file_policy = OversizedFilePolicy::Split {
            part_size_bytes: Some(512 * 1024),
        };
        let bad_rep = dst_store
            .validate_and_import_config_snapshot(&dst_paths, &bad_snap, false, true)
            .unwrap();
        assert!(!bad_rep.valid);
        assert!(!bad_rep.applied);
        assert!(bad_rep
            .issues
            .iter()
            .any(|i| i.code == "unsupported_oversized_file_policy"
                && i.severity == ConfigImportIssueSeverity::Error));
        assert!(bad_rep
            .issues
            .iter()
            .any(|i| i.code == "invalid_split_part_size"
                && i.severity == ConfigImportIssueSeverity::Error));
        // Original valid policy remains intact after rejected import.
        assert_eq!(
            dst_store
                .get_root_oversized_file_policy(imported_b.id)
                .unwrap(),
            custom_policy
        );

        // Legacy snapshot JSON without `oversized_file_policy` deserializes cleanly as `Skip`.
        let mut val = serde_json::to_value(&snap).unwrap();
        for r in val["roots"].as_array_mut().unwrap() {
            r.as_object_mut().unwrap().remove("oversized_file_policy");
        }
        let legacy: AppConfigSnapshot = serde_json::from_value(val).unwrap();
        assert!(legacy
            .roots
            .iter()
            .all(|r| r.oversized_file_policy == OversizedFilePolicy::Skip));
    }

    #[test]
    fn test_config_snapshot_incompatible_name_policy_roundtrip_and_validation() {
        let tmp = TempDir::new().unwrap();
        let src_paths = AppPaths::from_root(tmp.path().join("src_state"));
        src_paths.ensure_dirs().unwrap();
        let src_store = StateStore::open_in_app_paths(&src_paths).unwrap();

        let backup_dir = tmp.path().join("backup_data");
        let two_way_dir = tmp.path().join("two_way_data");
        std::fs::create_dir_all(&backup_dir).unwrap();
        std::fs::create_dir_all(&two_way_dir).unwrap();

        let backup_root = src_store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-b1".to_string(),
                name: "ServerBackup".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: backup_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-b1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let two_way_root = src_store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-tw1".to_string(),
                name: "Projects".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: two_way_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-tw1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        src_store
            .set_root_incompatible_name_policy(backup_root.id, IncompatibleNamePolicy::SafeMap)
            .unwrap();
        // Stale SafeMap meta key on a non-backup root must normalize to Skip on export.
        src_store
            .set_root_incompatible_name_policy(two_way_root.id, IncompatibleNamePolicy::SafeMap)
            .unwrap();

        let snap = src_store.export_config_snapshot(&src_paths).unwrap();
        let snap_backup = snap
            .roots
            .iter()
            .find(|r| r.box_folder_id == "box-b1")
            .unwrap();
        assert_eq!(
            snap_backup.incompatible_name_policy,
            IncompatibleNamePolicy::SafeMap
        );
        let snap_tw = snap
            .roots
            .iter()
            .find(|r| r.box_folder_id == "box-tw1")
            .unwrap();
        assert_eq!(
            snap_tw.incompatible_name_policy,
            IncompatibleNamePolicy::Skip
        );

        // Import cleanly into a fresh destination store.
        let dst_paths = AppPaths::from_root(tmp.path().join("dst_state"));
        dst_paths.ensure_dirs().unwrap();
        let dst_store = StateStore::open_in_app_paths(&dst_paths).unwrap();
        let rep = dst_store
            .validate_and_import_config_snapshot(&dst_paths, &snap, false, true)
            .unwrap();
        assert!(rep.valid, "issues: {:?}", rep.issues);
        assert!(rep.applied);
        let imported_b = dst_store
            .get_sync_root_by_box_folder_id("box-b1")
            .unwrap()
            .unwrap();
        let imported_tw = dst_store
            .get_sync_root_by_box_folder_id("box-tw1")
            .unwrap()
            .unwrap();
        assert_eq!(
            dst_store
                .get_root_incompatible_name_policy(imported_b.id)
                .unwrap(),
            IncompatibleNamePolicy::SafeMap
        );
        assert_eq!(
            dst_store
                .get_root_incompatible_name_policy(imported_tw.id)
                .unwrap(),
            IncompatibleNamePolicy::Skip
        );

        // Validation rejects SafeMap on a non-backup root with zero DB mutations.
        let mut bad_snap = snap.clone();
        bad_snap
            .roots
            .iter_mut()
            .find(|r| r.box_folder_id == "box-tw1")
            .unwrap()
            .incompatible_name_policy = IncompatibleNamePolicy::SafeMap;
        bad_snap
            .roots
            .iter_mut()
            .find(|r| r.box_folder_id == "box-b1")
            .unwrap()
            .incompatible_name_policy = IncompatibleNamePolicy::Skip;
        let bad_rep = dst_store
            .validate_and_import_config_snapshot(&dst_paths, &bad_snap, false, true)
            .unwrap();
        assert!(!bad_rep.valid);
        assert!(!bad_rep.applied);
        assert!(bad_rep
            .issues
            .iter()
            .any(|i| i.code == "unsupported_incompatible_name_policy"
                && i.severity == ConfigImportIssueSeverity::Error));
        // Existing valid policy on backup root remains untouched after rejected import.
        assert_eq!(
            dst_store
                .get_root_incompatible_name_policy(imported_b.id)
                .unwrap(),
            IncompatibleNamePolicy::SafeMap
        );

        // Legacy snapshot JSON without `incompatible_name_policy` deserializes cleanly as `Skip`.
        let mut val = serde_json::to_value(&snap).unwrap();
        for r in val["roots"].as_array_mut().unwrap() {
            r.as_object_mut()
                .unwrap()
                .remove("incompatible_name_policy");
        }
        let legacy: AppConfigSnapshot = serde_json::from_value(val).unwrap();
        assert!(legacy
            .roots
            .iter()
            .all(|r| r.incompatible_name_policy == IncompatibleNamePolicy::Skip));
    }
}
