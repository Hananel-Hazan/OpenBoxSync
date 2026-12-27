//! Offline policy, audit, and state-inspection operations shared across the daemon, CLI, and GUI.
//!
//! These routines operate directly against SQLite (`StateStore`) and sync roots independently of
//! IPC wire transport:
//! - [`circuit_breaker`]: persistence, live re-evaluation, and stale-report cleanup for the local
//!   mass-deletion circuit breaker.
//! - [`move_rejections`]: parsing, collection, and dismissal of HTTP `403` collaborated/read-only
//!   move-rejection notices from `activity_log`.
//! - [`ignore_engine`]: ignore-rule snapshot building, path/draft evaluation, and offline mutation
//!   application with non-destructive untracking and rescan queueing.
//! - [`transfers`]: active transfer session and recent transfer activity summarization.

pub mod circuit_breaker;
pub mod ignore_engine;
pub mod move_rejections;
pub mod transfers;

pub use self::circuit_breaker::{
    circuit_breaker_meta_key, clear_circuit_breaker_report, clear_circuit_breaker_report_for_root,
    clear_stale_circuit_breaker_report, clear_stale_circuit_breaker_reports,
    evaluate_all_persisted_circuit_breakers, evaluate_persisted_circuit_breaker,
    evaluate_persisted_circuit_breaker_report, load_circuit_breaker_report,
    load_circuit_breaker_report_for_root, load_circuit_breaker_reports,
    save_circuit_breaker_report, CircuitBreakerFolderSummary, CircuitBreakerReport,
    CircuitBreakerValidity, META_CIRCUIT_BREAKER_REPORT_JSON, META_CIRCUIT_BREAKER_REPORT_PREFIX,
};
pub use self::ignore_engine::{
    apply_offline_ignore_mutation, build_ignore_rules_snapshot, evaluate_ignore_path_test,
};
pub use self::move_rejections::{
    collect_undismissed_move_rejections, dismiss_move_rejection,
    find_move_rejection_by_activity_id, is_move_rejection_activity_entry, MoveRejectionNotice,
    META_DISMISSED_MOVE_REJECTION_IDS, META_DISMISSED_MOVE_REJECTION_WATERMARK,
};
pub use self::transfers::collect_active_and_recent_transfers;
