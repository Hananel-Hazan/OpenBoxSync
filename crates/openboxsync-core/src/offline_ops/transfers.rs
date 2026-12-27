use crate::db::{StateStore, SyncRoot, TransferDirection};
use crate::ipc::{ActiveTransferSummary, RecentTransferSummary};
use crate::startup::effective_sync_root_path;
use crate::transfers::{
    summarize_persisted_upload_parts, ACTIVITY_CATEGORY_FILE_DOWNLOADED,
    ACTIVITY_CATEGORY_FILE_UPLOADED,
};
use chrono::{DateTime, Utc};
use std::collections::HashMap;

/// Resolves the local containing directory for a sync root item (used for click-to-open-folder
/// in the system tray and UI).
fn resolve_local_parent_dir(
    roots_by_id: &HashMap<i64, &SyncRoot>,
    sync_root_id: Option<i64>,
    rel_path: &str,
) -> Option<String> {
    let root = roots_by_id.get(&sync_root_id?)?;
    let base = effective_sync_root_path(root);
    let full = base.join(rel_path);
    let parent = full.parent().unwrap_or(base);
    Some(parent.display().to_string())
}

/// Collects live active transfer sessions (`transfer_sessions`) and recent completed uploads &
/// downloads (`activity_log`) for tray menus, CLI `status`, and `--ui`.
pub fn collect_active_and_recent_transfers(
    store: &StateStore,
    roots: &[SyncRoot],
    now: DateTime<Utc>,
    recent_limit: usize,
) -> (Vec<ActiveTransferSummary>, Vec<RecentTransferSummary>) {
    let roots_by_id: HashMap<i64, &SyncRoot> = roots.iter().map(|r| (r.id, r)).collect();

    let mut active = Vec::new();
    if let Ok(sessions) = store.list_active_transfer_sessions(now) {
        for s in sessions {
            let total_bytes = s.total_size.max(0) as u64;
            let (completed_parts, total_parts, completed_bytes) = match s.direction {
                TransferDirection::Upload => {
                    let (done_parts, done_bytes) =
                        summarize_persisted_upload_parts(&s.completed_parts_json);
                    let total_parts = if s.part_size > 0 && total_bytes > 0 {
                        total_bytes.div_ceil(s.part_size as u64) as usize
                    } else {
                        0
                    };
                    (done_parts, total_parts, done_bytes.min(total_bytes))
                }
                TransferDirection::Download => {
                    let dl_bytes = s
                        .local_temp_path
                        .as_deref()
                        .and_then(|p| std::fs::symlink_metadata(p).ok())
                        .map(|m| m.len())
                        .unwrap_or(0);
                    let capped = if total_bytes > 0 {
                        dl_bytes.min(total_bytes)
                    } else {
                        dl_bytes
                    };
                    (0, 0, capped)
                }
            };
            let local_dir_path =
                resolve_local_parent_dir(&roots_by_id, Some(s.sync_root_id), &s.rel_path);
            active.push(ActiveTransferSummary {
                sync_root_id: s.sync_root_id,
                direction: s.direction,
                rel_path: s.rel_path,
                local_dir_path,
                total_bytes,
                completed_bytes,
                completed_parts,
                total_parts,
                updated_at: s.updated_at,
            });
        }
    }

    let mut recent = Vec::new();
    if recent_limit > 0 {
        if let Ok(entries) = store.recent_activity_by_categories(
            &[
                ACTIVITY_CATEGORY_FILE_UPLOADED,
                ACTIVITY_CATEGORY_FILE_DOWNLOADED,
            ],
            recent_limit,
        ) {
            for e in entries {
                let direction = if e.category == ACTIVITY_CATEGORY_FILE_UPLOADED {
                    TransferDirection::Upload
                } else {
                    TransferDirection::Download
                };
                let rel_path = e.rel_path.unwrap_or_else(|| e.message.clone());
                let size_bytes = e.details_json.as_deref().and_then(|raw| {
                    serde_json::from_str::<serde_json::Value>(raw)
                        .ok()
                        .and_then(|v| v.get("size").and_then(|n| n.as_u64()))
                });
                let local_dir_path =
                    resolve_local_parent_dir(&roots_by_id, e.sync_root_id, &rel_path);
                recent.push(RecentTransferSummary {
                    direction,
                    rel_path,
                    local_dir_path,
                    size_bytes,
                    completed_at: e.created_at,
                });
            }
        }
    }

    (active, recent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{
        format_utc, ActivityLevel, NewActivityEntry, NewSyncRoot, SyncMode, TransferSession,
    };
    use tempfile::TempDir;

    #[test]
    fn test_collect_active_and_recent_transfers_from_store() {
        let tmp = TempDir::new().unwrap();
        let store = StateStore::open(&tmp.path().join("state.sqlite")).unwrap();
        let sync_dir = tmp.path().join("MyBox");
        std::fs::create_dir_all(sync_dir.join("Sub")).unwrap();
        let root = store
            .insert_sync_root(&NewSyncRoot {
                box_folder_id: "0".to_string(),
                name: "MyBox".to_string(),
                sync_mode: SyncMode::ActiveTwoWay,
                local_path: sync_dir.display().to_string(),
                local_override_path: None,
                root_marker_uuid: "uuid-ipc-1".to_string(),
                expected_mount_point: None,
                expected_device_id: None,
                enabled: true,
            })
            .unwrap();

        let part_file = sync_dir.join("Sub/movie.mp4.boxpart");
        std::fs::write(&part_file, vec![0u8; 4096]).unwrap();
        let now = Utc::now();

        store
            .upsert_transfer_session(&TransferSession {
                session_id: "dl:1:f-movie".to_string(),
                sync_root_id: root.id,
                box_item_id: Some("f-movie".to_string()),
                rel_path: "Sub/movie.mp4".to_string(),
                direction: TransferDirection::Download,
                local_temp_path: Some(part_file.display().to_string()),
                total_size: 16_384,
                part_size: 0,
                completed_parts_json: "[]".to_string(),
                etag: Some("e1".to_string()),
                expires_at: format_utc(now + chrono::Duration::hours(2)),
                created_at: format_utc(now),
                updated_at: format_utc(now),
            })
            .unwrap();

        store
            .log_activity(&NewActivityEntry {
                level: ActivityLevel::Info,
                category: ACTIVITY_CATEGORY_FILE_UPLOADED.to_string(),
                sync_root_id: Some(root.id),
                box_id: Some("f-up".to_string()),
                rel_path: Some("Sub/report.pdf".to_string()),
                message: "Uploaded 'Sub/report.pdf' (1.0 KiB)".to_string(),
                details_json: Some(serde_json::json!({ "size": 1024 }).to_string()),
            })
            .unwrap();

        let (active, recent) = collect_active_and_recent_transfers(&store, &[root], now, 10);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].direction, TransferDirection::Download);
        assert_eq!(active[0].completed_bytes, 4096);
        assert_eq!(active[0].total_bytes, 16_384);
        assert_eq!(
            active[0].local_dir_path.as_deref(),
            Some(sync_dir.join("Sub").to_string_lossy().as_ref())
        );

        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].direction, TransferDirection::Upload);
        assert_eq!(recent[0].rel_path, "Sub/report.pdf");
        assert_eq!(recent[0].size_bytes, Some(1024));
        assert_eq!(
            recent[0].local_dir_path.as_deref(),
            Some(sync_dir.join("Sub").to_string_lossy().as_ref())
        );
    }
}
