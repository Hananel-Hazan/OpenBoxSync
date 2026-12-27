use crate::db::{ActivityEntry, DbError, StateStore, SyncRoot};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const META_DISMISSED_MOVE_REJECTION_IDS: &str = "dismissed_move_rejection_ids";
pub const META_DISMISSED_MOVE_REJECTION_WATERMARK: &str = "dismissed_move_rejection_watermark_id";

/// Structured notice surfaced when Box rejects moving/renaming a collaborated or read-only item
/// (`HTTP 403 Forbidden`) and OpenBoxSync safely keeps it at its original location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveRejectionNotice {
    pub activity_id: i64,
    pub created_at: String,
    pub sync_root_id: i64,
    pub root_name: String,
    pub box_id: String,
    pub item_type: String,
    pub from_rel_path: String,
    pub to_rel_path: String,
    pub box_message: String,
}

fn parse_legacy_move_rejection_message(
    msg: &str,
) -> Option<(&'static str, String, String, String)> {
    let (item_type, rest) =
        if let Some(r) = msg.strip_prefix("Cannot move/rename read-only Box file '") {
            ("file", r)
        } else {
            let r = msg.strip_prefix("Cannot move/rename read-only Box folder '")?;
            ("folder", r)
        };
    let (from_rel, after_arrow) = rest.split_once("' -> '")?;
    let (to_rel, tail) = after_arrow.split_once("' (HTTP 403:")?;
    let box_msg = tail
        .split_once(");")
        .map(|(m, _)| m.trim())
        .unwrap_or_else(|| tail.trim_end_matches(')').trim());
    Some((
        item_type,
        from_rel.to_string(),
        to_rel.to_string(),
        if box_msg.is_empty() {
            "Insufficient permissions".to_string()
        } else {
            box_msg.to_string()
        },
    ))
}

/// Returns `true` if `entry` represents a `403` collaborated/read-only move rejection (either
/// structured `move_rejected_403` JSON or legacy `Cannot move/rename read-only Box ...` log text).
pub fn is_move_rejection_activity_entry(entry: &ActivityEntry) -> bool {
    if entry.category != "read_only_restored" {
        return false;
    }
    if let Some(raw) = entry.details_json.as_deref() {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            if val.get("kind").and_then(|v| v.as_str()) == Some("move_rejected_403") {
                return true;
            }
        }
    }
    parse_legacy_move_rejection_message(&entry.message).is_some()
}

fn parse_move_rejection_entry(
    entry: &ActivityEntry,
    roots_by_id: &HashMap<i64, &SyncRoot>,
) -> Option<MoveRejectionNotice> {
    if let Some(raw) = entry.details_json.as_deref() {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
            if val.get("kind").and_then(|v| v.as_str()) == Some("move_rejected_403") {
                let sync_root_id = val
                    .get("sync_root_id")
                    .and_then(|v| v.as_i64())
                    .or(entry.sync_root_id)?;
                let root_name = roots_by_id
                    .get(&sync_root_id)
                    .map(|r| r.name.clone())
                    .unwrap_or_else(|| format!("Root #{sync_root_id}"));
                let box_id = val
                    .get("box_id")
                    .and_then(|v| v.as_str())
                    .or(entry.box_id.as_deref())
                    .unwrap_or_default()
                    .to_string();
                let item_type = val
                    .get("item_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("file")
                    .to_string();
                let from_rel_path = val
                    .get("from_rel_path")
                    .and_then(|v| v.as_str())
                    .or(entry.rel_path.as_deref())?
                    .to_string();
                let to_rel_path = val.get("to_rel_path").and_then(|v| v.as_str())?.to_string();
                let box_message = val
                    .get("box_message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Insufficient permissions")
                    .to_string();

                return Some(MoveRejectionNotice {
                    activity_id: entry.id,
                    created_at: entry.created_at.clone(),
                    sync_root_id,
                    root_name,
                    box_id,
                    item_type,
                    from_rel_path,
                    to_rel_path,
                    box_message,
                });
            }
        }
    }

    if entry.category == "read_only_restored" {
        let sync_root_id = entry.sync_root_id?;
        let (item_type, from_rel_path, to_rel_path, box_message) =
            parse_legacy_move_rejection_message(&entry.message)?;
        let root_name = roots_by_id
            .get(&sync_root_id)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| format!("Root #{sync_root_id}"));
        return Some(MoveRejectionNotice {
            activity_id: entry.id,
            created_at: entry.created_at.clone(),
            sync_root_id,
            root_name,
            box_id: entry.box_id.clone().unwrap_or_default(),
            item_type: item_type.to_string(),
            from_rel_path,
            to_rel_path,
            box_message,
        });
    }

    None
}

/// Collects recent undismissed `403` collaborated/read-only move rejections from `activity_log`.
pub fn collect_undismissed_move_rejections(
    store: &StateStore,
    roots: &[SyncRoot],
    max_items: usize,
) -> Vec<MoveRejectionNotice> {
    if max_items == 0 {
        return Vec::new();
    }
    let watermark: i64 = store
        .get_meta(META_DISMISSED_MOVE_REJECTION_WATERMARK)
        .ok()
        .flatten()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let dismissed_ids: HashSet<i64> = store
        .get_meta(META_DISMISSED_MOVE_REJECTION_IDS)
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str::<Vec<i64>>(&raw).ok())
        .unwrap_or_default()
        .into_iter()
        .collect();

    let roots_by_id: HashMap<i64, &SyncRoot> = roots.iter().map(|r| (r.id, r)).collect();
    let Ok(entries) = store.recent_activity_by_categories(&["read_only_restored"], 64) else {
        return Vec::new();
    };

    let mut seen_pairs: HashSet<(i64, String, String)> = HashSet::new();
    let mut out = Vec::new();
    for entry in entries {
        if entry.id <= watermark || dismissed_ids.contains(&entry.id) {
            continue;
        }
        if let Some(notice) = parse_move_rejection_entry(&entry, &roots_by_id) {
            let dedup_key = (
                notice.sync_root_id,
                notice.from_rel_path.clone(),
                notice.to_rel_path.clone(),
            );
            if seen_pairs.insert(dedup_key) {
                out.push(notice);
                if out.len() >= max_items {
                    break;
                }
            }
        }
    }
    out
}

/// Finds a specific `MoveRejectionNotice` by its `activity_log` row ID.
pub fn find_move_rejection_by_activity_id(
    store: &StateStore,
    roots: &[SyncRoot],
    activity_id: i64,
) -> Option<MoveRejectionNotice> {
    let roots_by_id: HashMap<i64, &SyncRoot> = roots.iter().map(|r| (r.id, r)).collect();
    let entries = store
        .recent_activity_by_categories(&["read_only_restored"], 200)
        .ok()?;
    let matched = entries.into_iter().find(|e| e.id == activity_id)?;
    parse_move_rejection_entry(&matched, &roots_by_id)
}

/// Dismisses either a single `MoveRejectionNotice` (`Some(id)`) or all current move rejections (`None`).
pub fn dismiss_move_rejection(store: &StateStore, activity_id: Option<i64>) -> Result<(), DbError> {
    match activity_id {
        Some(id) => {
            let mut ids: Vec<i64> = store
                .get_meta(META_DISMISSED_MOVE_REJECTION_IDS)?
                .and_then(|raw| serde_json::from_str::<Vec<i64>>(&raw).ok())
                .unwrap_or_default();
            if !ids.contains(&id) {
                ids.push(id);
                if ids.len() > 200 {
                    let drop_n = ids.len() - 200;
                    ids.drain(0..drop_n);
                }
                if let Ok(json) = serde_json::to_string(&ids) {
                    store.set_meta(META_DISMISSED_MOVE_REJECTION_IDS, &json)?;
                }
            }
        }
        None => {
            let max_id = store.recent_activity(1)?.first().map(|e| e.id).unwrap_or(0);
            store.set_meta(META_DISMISSED_MOVE_REJECTION_WATERMARK, &max_id.to_string())?;
            let _ = store.delete_meta(META_DISMISSED_MOVE_REJECTION_IDS)?;
        }
    }
    Ok(())
}
