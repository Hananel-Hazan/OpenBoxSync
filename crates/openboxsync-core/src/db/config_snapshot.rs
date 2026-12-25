use super::schema::normalize_db_path;
use super::tracked::rel_path_prefix_bounds;
use super::TableHint;
use super::{
    format_utc, ActivityLevel, BackupDeletePolicy, DbError, ExclusionRuleType, NewActivityEntry,
    RootScanPriority, StateStore, SyncMode, TransferRuntimeSettings,
    MIN_LOW_FREQ_SCAN_INTERVAL_SECS,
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
    is_auto_update_check_enabled, skipped_update_version, SemVer, META_UPDATE_AUTO_CHECK_ENABLED,
    META_UPDATE_SKIPPED_VERSION,
};
use chrono::Utc;
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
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
    /// preferences from a validated [`AppConfigSnapshot`] atomically in a single SQLite
    /// transaction without touching sync roots or secrets.
    pub fn apply_runtime_preferences_from_snapshot(
        &self,
        paths: &AppPaths,
        snapshot: &AppConfigSnapshot,
    ) -> Result<(), DbError> {
        let mut conn = self.lock_conn();
        let now = format_utc(Utc::now());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        apply_runtime_preferences_tx(&tx, paths, snapshot, &now)?;
        tx.commit()?;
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
        let mut accepted_imported_local_paths: Vec<(String, String)> = Vec::new();
        let mut seen_box_ids: HashSet<String> = HashSet::new();

        if include_roots {
            let fuse_ok = probe_fuse_available();
            for (idx, root) in snapshot.roots.iter().enumerate() {
                let field_prefix = format!("roots[{idx}]");
                let box_id = root.box_folder_id.trim();
                let name = root.name.trim();
                let raw_local_path = root.local_path.trim();
                let eff_str = root
                    .local_override_path
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(raw_local_path);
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

                if raw_local_path.is_empty() || eff_str.is_empty() || !eff_path.is_absolute() {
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

                    for (prev_id, prev_local_path) in &accepted_imported_local_paths {
                        if prev_local_path == raw_local_path {
                            root_has_error = true;
                            issues.push(ConfigImportValidationIssue {
                                severity: ConfigImportIssueSeverity::Error,
                                code: "duplicate_local_path_in_profile".to_string(),
                                field: format!("{field_prefix}.local_path"),
                                message: format!(
                                    "Base local path `{raw_local_path}` for `{name}` duplicates another folder in the profile (`{prev_id}`)."
                                ),
                            });
                        }
                    }

                    for existing in &existing_roots {
                        if existing.box_folder_id == box_id {
                            continue;
                        }
                        let existing_eff = effective_sync_root_path(existing);
                        let overlapped = symmetric_root_paths_conflict(
                            root.sync_mode,
                            &eff_path,
                            existing.sync_mode,
                            existing_eff,
                        );
                        if overlapped {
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
                        if !overlapped && existing.local_path == raw_local_path {
                            root_has_error = true;
                            issues.push(ConfigImportValidationIssue {
                                severity: ConfigImportIssueSeverity::Error,
                                code: "duplicate_local_path_with_existing_root".to_string(),
                                field: format!("{field_prefix}.local_path"),
                                message: format!(
                                    "Base local path `{raw_local_path}` for `{name}` collides with existing synced folder `{}`.",
                                    existing.name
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
                    accepted_imported_local_paths
                        .push((box_id.to_string(), raw_local_path.to_string()));
                    ConfigImportRootAction::UpdateExisting {
                        existing_root_id: existing.id,
                    }
                } else {
                    accepted_imported_paths.push((
                        box_id.to_string(),
                        root.sync_mode,
                        eff_path.clone(),
                    ));
                    accepted_imported_local_paths
                        .push((box_id.to_string(), raw_local_path.to_string()));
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

        if snapshot.hydration.max_cache_bytes == 0 {
            issues.push(ConfigImportValidationIssue {
                severity: ConfigImportIssueSeverity::Error,
                code: "invalid_max_cache_bytes".to_string(),
                field: "hydration.max_cache_bytes".to_string(),
                message:
                    "Hydration max cache size (`hydration.max_cache_bytes`) must be greater than 0."
                        .to_string(),
            });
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

        // Apply preferences, sync roots, per-root policies, and exclusion rules atomically inside
        // a single `BEGIN IMMEDIATE ... COMMIT` SQLite transaction so any mid-import failure rolls
        // back cleanly with zero partial mutations.
        {
            let mut conn = self.lock_conn();
            let now = format_utc(Utc::now());
            let mut refresh_split_hint = false;
            let mut refresh_mapped_hint = false;
            {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                apply_runtime_preferences_tx(&tx, paths, snapshot, &now)?;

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

                        struct ExistingSyncRootTxRow {
                            id: i64,
                            name: String,
                            sync_mode: SyncMode,
                            local_path: String,
                            local_override_path: Option<String>,
                            expected_mount_point: Option<String>,
                            expected_device_id: Option<i64>,
                        }

                        let existing_row: Option<ExistingSyncRootTxRow> = tx
                            .query_row(
                                "SELECT id, name, sync_mode, local_path, local_override_path,
                                        expected_mount_point, expected_device_id
                                 FROM sync_roots
                                 WHERE box_folder_id = ?1;",
                                [box_id],
                                |row| {
                                    let mode_str: String = row.get(2)?;
                                    Ok((
                                        row.get::<_, i64>(0)?,
                                        row.get::<_, String>(1)?,
                                        mode_str,
                                        row.get::<_, String>(3)?,
                                        row.get::<_, Option<String>>(4)?,
                                        row.get::<_, Option<String>>(5)?,
                                        row.get::<_, Option<i64>>(6)?,
                                    ))
                                },
                            )
                            .optional()?
                            .map(|(id, n, ms, lp, lop, emp, edev)| -> Result<_, DbError> {
                                Ok(ExistingSyncRootTxRow {
                                    id,
                                    name: n,
                                    sync_mode: SyncMode::parse(&ms)?,
                                    local_path: lp,
                                    local_override_path: lop,
                                    expected_mount_point: emp,
                                    expected_device_id: edev,
                                })
                            })
                            .transpose()?;

                        let mut preserved_safety_box_item_ids: Vec<String> = Vec::new();
                        let target_root_id = if let Some(ExistingSyncRootTxRow {
                            id: existing_id,
                            name: existing_name,
                            sync_mode: existing_mode,
                            local_path: existing_local_path,
                            local_override_path: existing_local_override,
                            expected_mount_point: existing_expected_mp,
                            expected_device_id: existing_expected_dev,
                        }) = existing_row
                        {
                            if existing_name != name {
                                tx.execute(
                                    "UPDATE sync_roots SET name = ?1, updated_at = ?2 WHERE id = ?3;",
                                    params![name, now, existing_id],
                                )?;
                            }
                            if existing_mode != root.sync_mode {
                                tx.execute(
                                    "UPDATE sync_roots SET sync_mode = ?1, updated_at = ?2 WHERE id = ?3;",
                                    params![root.sync_mode.as_str(), now, existing_id],
                                )?;
                                if existing_mode == SyncMode::BackupUploadOnly
                                    && root.sync_mode != SyncMode::BackupUploadOnly
                                {
                                    let _ = tx.execute(
                                        "DELETE FROM meta WHERE key IN (?1, ?2, ?3);",
                                        params![
                                            format!("oversized_file_policy:{existing_id}"),
                                            format!("incompatible_name_policy:{existing_id}"),
                                            format!("pending_namemap_parents:{existing_id}"),
                                        ],
                                    )?;
                                    if self.may_have(TableHint::SplitBackups) {
                                        let split_folder_ids: Vec<String> = {
                                            let mut stmt = tx.prepare_cached(
                                                "SELECT split_folder_box_id FROM split_backups WHERE sync_root_id = ?1;",
                                            )?;
                                            let rows = stmt.query_map([existing_id], |r| {
                                                r.get::<_, String>(0)
                                            })?;
                                            rows.collect::<Result<Vec<_>, _>>()?
                                        };
                                        if !split_folder_ids.is_empty() {
                                            let mut del_tracked = tx.prepare_cached(
                                                "DELETE FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
                                            )?;
                                            let mut ins_excl = tx.prepare_cached(
                                                "INSERT OR IGNORE INTO exclusion_rules (sync_root_id, rule_type, pattern, created_at)
                                                 VALUES (?1, 'box_item_id', ?2, ?3);",
                                            )?;
                                            for folder_id in &split_folder_ids {
                                                let _ = del_tracked
                                                    .execute(params![folder_id, existing_id])?;
                                                let _ = ins_excl.execute(params![
                                                    existing_id,
                                                    folder_id,
                                                    now
                                                ])?;
                                                preserved_safety_box_item_ids
                                                    .push(folder_id.clone());
                                            }
                                            let removed = tx.execute(
                                                "DELETE FROM split_backups WHERE sync_root_id = ?1;",
                                                [existing_id],
                                            )?;
                                            let _ = tx.execute(
                                                "DELETE FROM transfer_sessions
                                                 WHERE sync_root_id = ?1 AND instr(rel_path, '#split:') > 0;",
                                                [existing_id],
                                            )?;
                                            if removed > 0 {
                                                refresh_split_hint = true;
                                            }
                                        }
                                    }
                                    if self.may_have(TableHint::MappedNames) {
                                        let mapped_items: Vec<(String, String, String)> = {
                                            let mut stmt = tx.prepare_cached(
                                                "SELECT box_id, item_type, rel_path
                                                 FROM tracked_items
                                                 WHERE sync_root_id = ?1 AND remote_name IS NOT NULL;",
                                            )?;
                                            let rows = stmt.query_map([existing_id], |r| {
                                                Ok((
                                                    r.get::<_, String>(0)?,
                                                    r.get::<_, String>(1)?,
                                                    r.get::<_, String>(2)?,
                                                ))
                                            })?;
                                            rows.collect::<Result<Vec<_>, _>>()?
                                        };
                                        if !mapped_items.is_empty() {
                                            let mut del_exact = tx.prepare_cached(
                                                "DELETE FROM tracked_items WHERE box_id = ?1 AND sync_root_id = ?2;",
                                            )?;
                                            let mut del_desc = tx.prepare_cached(
                                                "DELETE FROM tracked_items
                                                 WHERE sync_root_id = ?1 AND rel_path >= ?2 AND rel_path < ?3;",
                                            )?;
                                            let mut ins_excl = tx.prepare_cached(
                                                "INSERT OR IGNORE INTO exclusion_rules (sync_root_id, rule_type, pattern, created_at)
                                                 VALUES (?1, 'box_item_id', ?2, ?3);",
                                            )?;
                                            for (item_box_id, item_type_s, rel_path) in
                                                &mapped_items
                                            {
                                                let _ = ins_excl.execute(params![
                                                    existing_id,
                                                    item_box_id,
                                                    now
                                                ])?;
                                                preserved_safety_box_item_ids
                                                    .push(item_box_id.clone());
                                                let _ = del_exact
                                                    .execute(params![item_box_id, existing_id])?;
                                                if item_type_s == "folder" {
                                                    if let Some((_, lower, upper)) =
                                                        rel_path_prefix_bounds(rel_path)
                                                    {
                                                        let _ = del_desc.execute(params![
                                                            existing_id,
                                                            lower,
                                                            upper
                                                        ])?;
                                                    }
                                                }
                                            }
                                        }
                                        refresh_mapped_hint = true;
                                    }
                                }
                            }
                            if existing_local_path != local_path
                                || existing_local_override.as_deref() != local_override
                            {
                                tx.execute(
                                    "UPDATE sync_roots
                                     SET local_path = ?1,
                                         local_override_path = ?2,
                                         expected_mount_point = ?3,
                                         expected_device_id = ?4,
                                         updated_at = ?5
                                     WHERE id = ?6;",
                                    params![
                                        local_path,
                                        local_override,
                                        existing_expected_mp.as_deref(),
                                        existing_expected_dev,
                                        now,
                                        existing_id
                                    ],
                                )?;
                            }
                            tx.execute(
                                "UPDATE sync_roots SET enabled = ?1, updated_at = ?2 WHERE id = ?3;",
                                params![if root.enabled { 1 } else { 0 }, now, existing_id],
                            )?;
                            report.roots_updated += 1;
                            existing_id
                        } else {
                            let new_uuid = uuid::Uuid::new_v4().to_string();
                            tx.execute(
                                "INSERT INTO sync_roots (
                                    box_folder_id, name, sync_mode, local_path, local_override_path,
                                    root_marker_uuid, expected_mount_point, expected_device_id, enabled,
                                    last_full_scan_at, created_at, updated_at
                                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, ?7, NULL, ?8, ?8);",
                                params![
                                    box_id,
                                    name,
                                    root.sync_mode.as_str(),
                                    local_path,
                                    local_override,
                                    new_uuid,
                                    if root.enabled { 1 } else { 0 },
                                    now,
                                ],
                            )?;
                            report.roots_created += 1;
                            tx.last_insert_rowid()
                        };

                        let prio_key = format!("root_scan_priority:{target_root_id}");
                        match root.scan_priority {
                            RootScanPriority::Normal => delete_meta_tx(&tx, &prio_key)?,
                            other => set_meta_tx(&tx, &prio_key, other.as_str(), &now)?,
                        }
                        let del_pol_key = format!("backup_delete_policy:{target_root_id}");
                        match root.backup_delete_policy {
                            BackupDeletePolicy::MirrorWithGuard => {
                                delete_meta_tx(&tx, &del_pol_key)?
                            }
                            other => set_meta_tx(&tx, &del_pol_key, &other.as_meta_string(), &now)?,
                        }
                        let effective_oversized = if root.sync_mode == SyncMode::BackupUploadOnly {
                            root.oversized_file_policy
                        } else {
                            OversizedFilePolicy::Skip
                        };
                        let oversized_key = format!("oversized_file_policy:{target_root_id}");
                        match effective_oversized {
                            OversizedFilePolicy::Skip => delete_meta_tx(&tx, &oversized_key)?,
                            other => {
                                set_meta_tx(&tx, &oversized_key, &other.as_meta_string(), &now)?
                            }
                        }
                        let effective_name_policy = if root.sync_mode == SyncMode::BackupUploadOnly
                        {
                            root.incompatible_name_policy
                        } else {
                            IncompatibleNamePolicy::Skip
                        };
                        let name_pol_key = format!("incompatible_name_policy:{target_root_id}");
                        match effective_name_policy {
                            IncompatibleNamePolicy::Skip => delete_meta_tx(&tx, &name_pol_key)?,
                            other => set_meta_tx(&tx, &name_pol_key, other.as_meta_string(), &now)?,
                        }

                        // Synchronize exclusion rules cleanly for this root inside the same transaction,
                        // preserving any safety `box_item_id` exclusions auto-inserted during a
                        // `BackupUploadOnly -> non-backup` mode transition so split/mapped Box
                        // artifacts are never downloaded onto disk.
                        let mut desired_rules: Vec<(ExclusionRuleType, String)> = root
                            .exclusion_rules
                            .iter()
                            .filter_map(|r| {
                                let p = r.pattern.trim();
                                (!p.is_empty()).then(|| (r.rule_type, p.to_string()))
                            })
                            .collect();
                        for safety_id in preserved_safety_box_item_ids {
                            if !desired_rules.iter().any(|(rt, pat)| {
                                *rt == ExclusionRuleType::BoxItemId && pat == &safety_id
                            }) {
                                desired_rules.push((ExclusionRuleType::BoxItemId, safety_id));
                            }
                        }
                        let existing_rules: Vec<(i64, ExclusionRuleType, String)> = {
                            let mut stmt = tx.prepare_cached(
                                "SELECT id, rule_type, pattern
                                 FROM exclusion_rules
                                 WHERE sync_root_id = ?1;",
                            )?;
                            let mut rows = stmt.query([target_root_id])?;
                            let mut out = Vec::new();
                            while let Some(r) = rows.next()? {
                                let rt_s: String = r.get(1)?;
                                out.push((
                                    r.get::<_, i64>(0)?,
                                    ExclusionRuleType::parse(&rt_s)?,
                                    r.get::<_, String>(2)?,
                                ));
                            }
                            out
                        };
                        for (old_id, old_rt, old_pat) in existing_rules {
                            if !desired_rules
                                .iter()
                                .any(|(rt, pat)| *rt == old_rt && pat == &old_pat)
                            {
                                tx.execute("DELETE FROM exclusion_rules WHERE id = ?1;", [old_id])?;
                            }
                        }
                        for (rt, pat) in desired_rules {
                            tx.execute(
                                "INSERT INTO exclusion_rules (sync_root_id, rule_type, pattern, created_at)
                                 VALUES (?1, ?2, ?3, ?4)
                                 ON CONFLICT(sync_root_id, rule_type, pattern) DO NOTHING;",
                                params![target_root_id, rt.as_str(), pat, now],
                            )?;
                        }
                    }
                }

                tx.commit()?;
            }
            if refresh_split_hint {
                self.refresh_split_backups_hint_under_writer_lock(&conn);
            }
            if refresh_mapped_hint {
                self.refresh_mapped_names_hint_under_writer_lock(&conn);
            }
            if self.may_have(TableHint::WrappedBackups) {
                self.refresh_wrapped_backups_hint_under_writer_lock(&conn);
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

fn set_meta_tx(tx: &Transaction<'_>, key: &str, value: &str, now: &str) -> Result<(), DbError> {
    tx.execute(
        "INSERT INTO meta (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at;",
        params![key, value, now],
    )?;
    Ok(())
}

fn delete_meta_tx(tx: &Transaction<'_>, key: &str) -> Result<(), DbError> {
    tx.execute("DELETE FROM meta WHERE key = ?1;", [key])?;
    Ok(())
}

fn apply_runtime_preferences_tx(
    tx: &Transaction<'_>,
    paths: &AppPaths,
    snapshot: &AppConfigSnapshot,
    now: &str,
) -> Result<(), DbError> {
    if snapshot.snapshot_version != APP_CONFIG_SNAPSHOT_VERSION {
        return Err(DbError::InvalidEnum(format!(
            "unsupported AppConfigSnapshot version `{}` (expected `{APP_CONFIG_SNAPSHOT_VERSION}`)",
            snapshot.snapshot_version
        )));
    }
    if snapshot.hydration.max_cache_bytes == 0 {
        return Err(DbError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "max_cache_bytes must be greater than 0",
        )));
    }

    let mut validated_patterns = Vec::with_capacity(snapshot.global_ignore_patterns.len());
    for pat in &snapshot.global_ignore_patterns {
        let trimmed = pat.trim();
        if !trimmed.is_empty() {
            let clean = validate_user_ignore_pattern(trimmed)
                .map_err(|e| DbError::InvalidEnum(format!("ignore pattern `{trimmed}`: {e}")))?;
            validated_patterns.push(clean);
        }
    }

    let clamped_interval = snapshot
        .transfer_settings
        .low_freq_scan_interval_secs
        .max(MIN_LOW_FREQ_SCAN_INTERVAL_SECS);
    let normalized_pacing = snapshot
        .transfer_settings
        .pacing
        .clone()
        .normalized()
        .map_err(|msg| DbError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, msg)))?;
    let pacing_json = serde_json::to_string(&normalized_pacing)
        .map_err(|e| DbError::Io(std::io::Error::other(e.to_string())))?;

    let bool_str = |b: bool| if b { "true" } else { "false" };
    set_meta_tx(
        tx,
        "autostart_enabled",
        bool_str(snapshot.autostart_enabled),
        now,
    )?;
    set_meta_tx(
        tx,
        "desktop_shortcut_enabled",
        bool_str(snapshot.desktop_shortcut_enabled),
        now,
    )?;
    set_meta_tx(
        tx,
        "file_manager_badges_enabled",
        bool_str(snapshot.file_manager_badges_enabled),
        now,
    )?;
    set_meta_tx(tx, "pin_tray_icon", bool_str(snapshot.pin_tray_icon), now)?;
    set_meta_tx(
        tx,
        "notification_mode",
        snapshot.notification_mode.as_str(),
        now,
    )?;
    set_meta_tx(
        tx,
        "default_shared_link_access",
        snapshot.default_shared_link_access.as_box_api_str(),
        now,
    )?;
    set_meta_tx(
        tx,
        "systemd_service_enabled",
        bool_str(snapshot.systemd_service_enabled),
        now,
    )?;
    set_meta_tx(
        tx,
        META_UPDATE_AUTO_CHECK_ENABLED,
        bool_str(snapshot.auto_update_check_enabled),
        now,
    )?;
    match snapshot
        .skipped_update_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            SemVer::parse(s)
                .map(|v| v.normalized_string())
                .unwrap_or_else(|_| s.trim_start_matches(['v', 'V']).to_string())
        }) {
        Some(norm) => set_meta_tx(tx, META_UPDATE_SKIPPED_VERSION, &norm, now)?,
        None => delete_meta_tx(tx, META_UPDATE_SKIPPED_VERSION)?,
    }

    set_meta_tx(
        tx,
        "max_upload_kbps",
        &snapshot.transfer_settings.max_upload_kbps.to_string(),
        now,
    )?;
    set_meta_tx(
        tx,
        "max_download_kbps",
        &snapshot.transfer_settings.max_download_kbps.to_string(),
        now,
    )?;
    set_meta_tx(
        tx,
        "low_freq_scan_interval_secs",
        &clamped_interval.to_string(),
        now,
    )?;
    set_meta_tx(tx, "transfer_pacing_policy_json", &pacing_json, now)?;

    let cache_dir = snapshot
        .hydration
        .custom_cache_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.default_hydration_cache_dir());
    let default_dir = normalize_db_path(&paths.default_hydration_cache_dir());
    let chosen_dir = normalize_db_path(&cache_dir);
    if chosen_dir == default_dir {
        delete_meta_tx(tx, "hydration_cache_dir")?;
    } else {
        set_meta_tx(tx, "hydration_cache_dir", &cache_dir.to_string_lossy(), now)?;
    }
    set_meta_tx(
        tx,
        "hydration_max_cache_bytes",
        &snapshot.hydration.max_cache_bytes.to_string(),
        now,
    )?;
    set_meta_tx(
        tx,
        "hydration_idle_evict_secs",
        &snapshot.hydration.idle_evict_secs.to_string(),
        now,
    )?;
    set_meta_tx(
        tx,
        "hydration_thumbnailer_guard_bytes",
        &snapshot.hydration.thumbnailer_guard_bytes.to_string(),
        now,
    )?;

    for &preset in IgnorePresetId::ALL {
        let enabled = snapshot.enabled_ignore_presets.contains(&preset);
        tx.execute(
            "INSERT INTO global_ignore_presets (preset_id, enabled, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(preset_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at;",
            params![preset.as_str(), if enabled { 1i64 } else { 0i64 }, now],
        )?;
    }

    tx.execute("DELETE FROM global_ignore_rules;", [])?;
    for pat in &validated_patterns {
        tx.execute(
            "INSERT INTO global_ignore_rules (pattern, enabled, created_at)
             VALUES (?1, 1, ?2)
             ON CONFLICT(pattern) DO NOTHING;",
            params![pat, now],
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::NewSyncRoot;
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

    #[test]
    fn test_config_snapshot_validates_zero_max_cache_local_path_unique_and_rolls_back_atomically() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("state"));
        paths.ensure_dirs().unwrap();
        let store = StateStore::open_in_app_paths(&paths).unwrap();

        let existing_base = tmp.path().join("existing_base");
        let existing_override = tmp.path().join("existing_override");
        let new_override = tmp.path().join("new_override");
        let clean_root_dir = tmp.path().join("clean_root");
        std::fs::create_dir_all(&existing_base).unwrap();
        std::fs::create_dir_all(&existing_override).unwrap();
        std::fs::create_dir_all(&new_override).unwrap();
        std::fs::create_dir_all(&clean_root_dir).unwrap();

        store.set_autostart_enabled_meta(false).unwrap();
        store
            .insert_sync_root(&super::super::NewSyncRoot {
                box_folder_id: "box-existing".to_string(),
                name: "Existing".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: existing_base.display().to_string(),
                local_override_path: Some(existing_override.display().to_string()),
                root_marker_uuid: "uuid-existing".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        // 1. `max_cache_bytes: 0` fails `dry_run` AND leaves SQLite untouched on apply.
        let mut zero_cache_snap = store.export_config_snapshot(&paths).unwrap();
        zero_cache_snap.autostart_enabled = true;
        zero_cache_snap.hydration.max_cache_bytes = 0;

        let dry = store
            .validate_and_import_config_snapshot(&paths, &zero_cache_snap, true, true)
            .unwrap();
        assert!(!dry.valid);
        assert!(!dry.applied);
        assert!(dry
            .issues
            .iter()
            .any(|i| i.code == "invalid_max_cache_bytes"));

        let apply_zero = store
            .validate_and_import_config_snapshot(&paths, &zero_cache_snap, false, true)
            .unwrap();
        assert!(!apply_zero.valid);
        assert!(!apply_zero.applied);
        assert!(!store.autostart_enabled().unwrap());

        // Direct `apply_runtime_preferences_from_snapshot` with `max_cache_bytes: 0` also rolls back atomically.
        assert!(store
            .apply_runtime_preferences_from_snapshot(&paths, &zero_cache_snap)
            .is_err());
        assert!(!store.autostart_enabled().unwrap());

        // 2. Hidden `sync_roots.local_path` UNIQUE collision (different `local_override_path`) is
        //    rejected during validation with zero DB mutations.
        let mut dup_local_snap = store.export_config_snapshot(&paths).unwrap();
        dup_local_snap.autostart_enabled = true;
        dup_local_snap.roots.push(RootConfigSnapshot {
            box_folder_id: "box-colliding".to_string(),
            name: "Colliding".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: existing_base.display().to_string(),
            local_override_path: Some(new_override.display().to_string()),
            enabled: true,
            scan_priority: RootScanPriority::Normal,
            backup_delete_policy: BackupDeletePolicy::MirrorWithGuard,
            oversized_file_policy: OversizedFilePolicy::Skip,
            incompatible_name_policy: IncompatibleNamePolicy::Skip,
            exclusion_rules: Vec::new(),
        });
        let dup_rep = store
            .validate_and_import_config_snapshot(&paths, &dup_local_snap, false, true)
            .unwrap();
        assert!(!dup_rep.valid);
        assert!(!dup_rep.applied);
        assert!(dup_rep
            .issues
            .iter()
            .any(|i| i.code == "duplicate_local_path_with_existing_root"));
        assert!(!store.autostart_enabled().unwrap());
        assert!(store
            .get_sync_root_by_box_folder_id("box-colliding")
            .unwrap()
            .is_none());

        // 3. A mid-import failure inside the apply transaction rolls back BOTH preferences and
        //    newly created roots completely (zero partial mutations!).
        let mut atomic_snap = store.export_config_snapshot(&paths).unwrap();
        atomic_snap.autostart_enabled = true;
        atomic_snap.roots.push(RootConfigSnapshot {
            box_folder_id: "box-atomic".to_string(),
            name: "AtomicRoot".to_string(),
            sync_mode: SyncMode::ActiveTwoWay,
            local_path: clean_root_dir.display().to_string(),
            local_override_path: None,
            enabled: true,
            scan_priority: RootScanPriority::High,
            backup_delete_policy: BackupDeletePolicy::MirrorWithGuard,
            oversized_file_policy: OversizedFilePolicy::Skip,
            incompatible_name_policy: IncompatibleNamePolicy::Skip,
            exclusion_rules: vec![RootExclusionRuleSnapshot {
                rule_type: ExclusionRuleType::RelPath,
                pattern: "secret/tmp".to_string(),
            }],
        });
        // Force failure at the very last step (inserting exclusion rules) to prove full rollback.
        {
            let conn = rusqlite::Connection::open(paths.db_path()).unwrap();
            conn.execute_batch(
                "CREATE TRIGGER fail_excl_insert BEFORE INSERT ON exclusion_rules
                 BEGIN SELECT RAISE(ABORT, 'simulated mid-import failure'); END;",
            )
            .unwrap();
        }
        assert!(store
            .validate_and_import_config_snapshot(&paths, &atomic_snap, false, true)
            .is_err());
        assert!(
            !store.autostart_enabled().unwrap(),
            "preference writes must roll back when a later root/rule insert fails"
        );
        assert!(
            store
                .get_sync_root_by_box_folder_id("box-atomic")
                .unwrap()
                .is_none(),
            "newly inserted sync root must roll back when exclusion rule insert fails"
        );

        // 4. Converting an existing BackupUploadOnly root to ActiveTwoWay via snapshot import
        //    must preserve auto-inserted `box_item_id` safety exclusions for split/mapped items.
        {
            let conn = rusqlite::Connection::open(paths.db_path()).unwrap();
            conn.execute_batch("DROP TRIGGER fail_excl_insert;")
                .unwrap();
        }
        let backup_dir = tmp.path().join("BackupToTwoWay");
        std::fs::create_dir_all(&backup_dir).unwrap();
        let backup_root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "box-b2tw".to_string(),
                name: "BackupToTwoWay".to_string(),
                sync_mode: SyncMode::BackupUploadOnly,
                local_path: backup_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-b2tw".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();
        let now_s = format_utc(Utc::now());
        store
            .upsert_tracked_item(&crate::db::TrackedItem {
                box_id: "box-mapped-file-1".to_string(),
                sync_root_id: backup_root.id,
                parent_box_id: Some("box-b2tw".to_string()),
                item_type: crate::db::ItemType::File,
                rel_path: "trailing .txt".to_string(),
                name: "trailing .txt".to_string(),
                size: 12,
                sha1: Some("a".repeat(40)),
                etag: Some("1".to_string()),
                remote_modified_at: Some(now_s.clone()),
                local_mtime_ns: Some(1_000),
                local_dev: None,
                local_ino: None,
                sync_state: crate::db::SyncState::Synced,
                last_synced_at: Some(now_s.clone()),
                updated_at: now_s,
                remote_name: Some("trailing.obs-name-12345678.txt".to_string()),
            })
            .unwrap();
        let mut convert_snap = store.export_config_snapshot(&paths).unwrap();
        let target_cfg = convert_snap
            .roots
            .iter_mut()
            .find(|r| r.box_folder_id == "box-b2tw")
            .unwrap();
        target_cfg.sync_mode = SyncMode::ActiveTwoWay;
        target_cfg.exclusion_rules.clear();
        let conv_rep = store
            .validate_and_import_config_snapshot(&paths, &convert_snap, false, true)
            .unwrap();
        assert!(conv_rep.valid && conv_rep.applied);
        let rules = store.list_exclusion_rules(backup_root.id).unwrap();
        assert!(
            rules.iter().any(|r| {
                r.rule_type == ExclusionRuleType::BoxItemId && r.pattern == "box-mapped-file-1"
            }),
            "auto-inserted box_item_id safety exclusion must survive snapshot exclusion sync: {rules:?}"
        );
    }
}
