mod execute;
mod execute_match;
mod execute_transfers;
mod helpers;
mod recommend;
mod scan;
mod types;

#[cfg(test)]
mod tests;

pub use crate::reconciler::CancelSignal;
pub use execute::AdoptionExecutor;
pub use helpers::{
    rename_case_two_step, rename_case_two_step_with_fs, CaseRenameFs, StdCaseRenameFs,
};
pub use recommend::{
    build_adoption_preview, compute_subfolder_disk_summaries, AdoptionPreviewInput,
};
pub use scan::AdoptionScanner;
pub use types::{
    AdoptionAction, AdoptionCaseCollision, AdoptionError, AdoptionExecuteRequest, AdoptionItem,
    AdoptionJobKind, AdoptionJobPhase, AdoptionJobProgress, AdoptionLocalMeta, AdoptionMatchKind,
    AdoptionPlan, AdoptionPolicyPreset, AdoptionPreview, AdoptionRemoteMeta, AdoptionReport,
    AdoptionScanOptions, AdoptionSummary, BulkCopyAnomalyInfo, ExcludedTopFolder,
    RecommendationReason, SubfolderDiskSummary, TimestampRelation, ADOPT_DOWNLOAD_STAGE_PREFIX,
    CASE_RENAME_TEMP_PREFIX, DEFAULT_ADOPTION_MTIME_TOLERANCE_SECS,
    DEFAULT_BULK_COPY_ANOMALY_MIN_SAMPLES, DEFAULT_BULK_COPY_ANOMALY_RATIO_PCT,
};
