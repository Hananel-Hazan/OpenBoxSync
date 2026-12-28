//! Plain-English, novice-friendly explanations and next-step guidance for local disk health
//! warnings. Shared across immediate alert emails, weekly status reports, CLI output, and desktop UI
//! so every user — technical or not — immediately understands what is happening, why they are seeing
//! it, and what to do next.

use super::{DiskHealthReason, DiskHealthState};

/// Structured plain-English explanation for one monitored local disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskHealthGuidance {
    /// Short plain summary of what is happening and whether backups are still running.
    pub what_is_happening: String,
    /// Clear, jargon-free explanation of the problem and why OpenBoxSync is showing this notice.
    pub why_you_see_this: String,
    /// Actionable next steps ordered from calmest/safest immediate step to replacement planning.
    pub next_steps: Vec<String>,
}

/// Turns raw internal role labels (`"Cache"`, `"Records"`, `"Synced: etc"`) into everyday words
/// suitable for sentences shown to regular users.
pub fn format_roles_for_humans(roles: &[String]) -> String {
    if roles.is_empty() {
        return "your local files".to_string();
    }
    let mut synced_folders: Vec<&str> = Vec::new();
    let mut has_cache = false;
    let mut has_records = false;
    let mut other: Vec<&str> = Vec::new();

    for role in roles {
        let trimmed = role.trim();
        if let Some(folder) = trimmed.strip_prefix("Synced: ") {
            if !folder.is_empty() {
                synced_folders.push(folder);
            }
        } else if trimmed.eq_ignore_ascii_case("Cache") {
            has_cache = true;
        } else if trimmed.eq_ignore_ascii_case("Records") {
            has_records = true;
        } else if !trimmed.is_empty() {
            other.push(trimmed);
        }
    }

    let mut parts: Vec<String> = Vec::new();
    if !synced_folders.is_empty() {
        let label = if synced_folders.len() == 1 {
            format!("your backed-up folder '{}'", synced_folders[0])
        } else {
            let quoted: Vec<String> = synced_folders.iter().map(|f| format!("'{f}'")).collect();
            format!("your backed-up folders ({})", quoted.join(", "))
        };
        parts.push(label);
    }
    if has_records && has_cache {
        parts.push("OpenBoxSync's app records and temporary cache".to_string());
    } else if has_records {
        parts.push("OpenBoxSync's app records".to_string());
    } else if has_cache {
        parts.push("OpenBoxSync's temporary cache".to_string());
    }
    for o in other {
        parts.push(o.to_string());
    }

    if parts.is_empty() {
        "your local files".to_string()
    } else if parts.len() == 1 {
        parts.remove(0)
    } else {
        let last = parts.pop().unwrap_or_default();
        format!("{} and {last}", parts.join(", "))
    }
}

/// Translates one structured [`DiskHealthReason`] into plain English for a non-technical user.
fn explain_reason_plain(reason: &DiskHealthReason, is_ssd: Option<bool>) -> String {
    let drive_word = if is_ssd == Some(true) {
        "solid-state drive"
    } else {
        "drive"
    };
    match reason.code.as_str() {
        "smart_failing" => format!(
            "This {drive_word}'s own built-in health check says it is starting to fail. \
             Drives only trigger this alarm when internal wear or damage reaches a serious level."
        ),
        "selftest_failed" => format!(
            "This {drive_word} did not pass its last built-in health self-test. \
             That usually means part of the drive can no longer store or read files reliably."
        ),
        "nvme_critical_warning" => format!(
            "This solid-state drive raised an urgent internal hardware warning ({}). \
             That means the drive detected a serious reliability, spare-space, or read-only problem.",
            reason.message
        ),
        "spare_exhausted" => format!(
            "This {drive_word} has used up its hidden spare storage blocks ({}). \
             Modern drives keep spare blocks to replace worn spots; once those run out, data loss becomes much more likely.",
            reason.message
        ),
        "bad_sectors_growing" => format!(
            "Damaged spots on this {drive_word} ('bad sectors') are increasing ({}). \
             A bad sector is a tiny area that can no longer hold data reliably, and a growing count means the drive is actively getting worse.",
            reason.message
        ),
        "bad_sectors_many" => format!(
            "This {drive_word} has many damaged spots ('bad sectors': {}). \
             A bad sector is a tiny area that can no longer hold data reliably. \
             Even if files still open today, a drive with many damaged spots can stop working without warning.",
            reason.message
        ),
        "bad_sectors_few" => format!(
            "This {drive_word} has a small number of damaged spots ({}). \
             Drives can automatically work around a few bad spots, so this is an early heads-up rather than an emergency unless the number grows.",
            reason.message
        ),
        "media_errors_growing" | "media_errors_high" | "media_errors_present" => format!(
            "This solid-state drive recorded storage read/write errors ({}). \
             That means some data stored on the drive could not be read cleanly from its memory chips.",
            reason.message
        ),
        "read_faults_multiple" | "read_faults_present" => format!(
            "OpenBoxSync hit a drive read error while trying to back up files from this {drive_word} ({}). \
             That is a direct sign that part of the drive is struggling to read stored files.",
            reason.message
        ),
        "fs_errors" => format!(
            "Your computer recorded filesystem errors on this {drive_word} ({}). \
             This can happen after a sudden power cut or when a drive begins to fail.",
            reason.message
        ),
        "spare_low" => format!(
            "This solid-state drive's built-in spare blocks are running low ({}). \
             It is still working, but its safety margin for replacing worn spots is getting smaller.",
            reason.message
        ),
        "ssd_wear_high" => format!(
            "This solid-state drive has reached the end of its manufacturer-rated write life ({}). \
             Solid-state drives wear gradually as files are written over the years. \
             Reaching this mark does not mean it will fail today and it still works normally right now, \
             but the chance of failure rises from here.",
            reason.message
        ),
        "cable_errors_growing" => format!(
            "Data transfer errors between this {drive_word} and the computer increased ({}). \
             This is often caused by a loose or aging drive cable rather than a failing drive.",
            reason.message
        ),
        "lasting_slowness" => format!(
            "Reading files from this {drive_word} has been much slower than its own normal speed for several days ({}). \
             Drives often slow down noticeably when they struggle to re-read aging areas.",
            reason.message
        ),
        "nvme_warning" => format!(
            "This solid-state drive raised a caution notice ({}). \
             It is still running, and OpenBoxSync is watching it in case anything gets worse.",
            reason.message
        ),
        "smart_unavailable" => format!(
            "OpenBoxSync could not read the built-in health sensors for this {drive_word} ({}). \
             That is common with some external USB enclosures and does not mean the drive is broken.",
            reason.message
        ),
        _ => reason.message.clone(),
    }
}

/// Builds a complete novice-friendly explanation for one disk from its evaluated state and reasons.
pub fn explain_disk_health(
    display_name: &str,
    roles: &[String],
    state: DiskHealthState,
    reasons: &[DiskHealthReason],
    is_ssd: Option<bool>,
) -> DiskHealthGuidance {
    let roles_human = format_roles_for_humans(roles);
    let what_is_happening = match state {
        DiskHealthState::Failing => format!(
            "Your drive '{display_name}' (storing {roles_human}) is showing signs of hardware trouble. \
             OpenBoxSync is still running and backing up your files to Box to protect them."
        ),
        DiskHealthState::Watch => format!(
            "Your drive '{display_name}' (storing {roles_human}) is still working normally, \
             but its health checks show early wear or warning signs. OpenBoxSync continues syncing normally."
        ),
        DiskHealthState::Unavailable => format!(
            "OpenBoxSync could not read built-in health sensors for drive '{display_name}' (storing {roles_human}). \
             Syncing continues normally."
        ),
        DiskHealthState::Healthy => format!(
            "Your drive '{display_name}' (storing {roles_human}) looks healthy with no hardware problems detected."
        ),
    };

    let why_parts: Vec<String> = reasons
        .iter()
        .map(|r| explain_reason_plain(r, is_ssd))
        .collect();
    let why_you_see_this = if why_parts.is_empty() {
        match state {
            DiskHealthState::Healthy => {
                "All checked drive health readings are within normal ranges.".to_string()
            }
            DiskHealthState::Unavailable => {
                "Built-in drive health readings are unavailable on this connection.".to_string()
            }
            DiskHealthState::Watch | DiskHealthState::Failing => {
                "OpenBoxSync detected a drive health reading that needs your attention.".to_string()
            }
        }
    } else {
        why_parts.join(" ")
    };

    let has_code = |code: &str| reasons.iter().any(|r| r.code == code);
    let mut next_steps = Vec::new();
    match state {
        DiskHealthState::Failing => {
            next_steps.push(
                "Leave OpenBoxSync running so your newest files finish backing up to Box."
                    .to_string(),
            );
            next_steps.push(
                "Check your important folders on Box to make sure your backup copy is complete."
                    .to_string(),
            );
            if has_code("read_faults_multiple") || has_code("read_faults_present") {
                next_steps.push(
                    "Copy any unreadable files elsewhere while the drive still responds."
                        .to_string(),
                );
            }
            next_steps.push(
                "Plan to replace this drive soon, and avoid saving the only copy of new important work on it."
                    .to_string(),
            );
        }
        DiskHealthState::Watch => {
            if has_code("cable_errors_growing") && reasons.len() == 1 {
                next_steps
                    .push("No rush today — your files are still syncing normally.".to_string());
                next_steps.push(
                    "When convenient, check that the drive's data cable is firmly plugged in, or swap in a fresh cable."
                        .to_string(),
                );
            } else if has_code("fs_errors") && reasons.len() == 1 {
                next_steps.push("Confirm your important folders are backed up on Box.".to_string());
                next_steps.push(
                    "Schedule a disk/filesystem check on this drive when convenient.".to_string(),
                );
            } else if has_code("ssd_wear_high") || has_code("spare_low") {
                next_steps.push(
                    "No emergency today — the drive is still working and syncing normally."
                        .to_string(),
                );
                next_steps.push(
                    "Verify that your important folders on this drive are backed up to Box."
                        .to_string(),
                );
                next_steps.push(
                    "Plan to replace this drive during a convenient maintenance window."
                        .to_string(),
                );
            } else {
                next_steps.push(
                    "No urgent action is needed today — your files are still syncing normally."
                        .to_string(),
                );
                next_steps.push(
                    "Verify your important folders on Box and keep an eye on your weekly status reports."
                        .to_string(),
                );
            }
        }
        DiskHealthState::Unavailable => {
            next_steps.push(
                "Nothing urgent to do; if this is an internal drive, make sure drive health monitoring is enabled."
                    .to_string(),
            );
        }
        DiskHealthState::Healthy => {}
    }

    DiskHealthGuidance {
        what_is_happening,
        why_you_see_this,
        next_steps,
    }
}

/// Compact plain-English single-paragraph details string stored in `alert_incidents.details` so
/// emails, CLI, and UI all carry a meaningful, non-technical explanation even without loading the
/// raw `disk_health_state` row.
pub fn format_disk_alert_details_plain(guidance: &DiskHealthGuidance) -> String {
    let steps = if guidance.next_steps.is_empty() {
        String::new()
    } else {
        format!(" What to do next: {}", guidance.next_steps.join(" "))
    };
    format!(
        "{} Why you are seeing this: {}{steps}",
        guidance.what_is_happening, guidance.why_you_see_this
    )
}
