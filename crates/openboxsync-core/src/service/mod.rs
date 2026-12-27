//! `systemd` user/system service unit generation, health-check exit-code classification
//! (`openboxsync status --check`), alert hooks, sanitized read-only `--system` status snapshots
//! (`public-status.json`), and opt-in Prometheus/OpenMetrics textfile export (`public-metrics.prom`).

mod health;
mod metrics;
mod public_status;
mod systemd;

#[cfg(test)]
mod tests;

pub use health::{
    evaluate_daemon_health_check, evaluate_public_status_health_check, run_alert_hook_command,
    HealthCheckVerdict, HEALTH_EXIT_AUTH_REQUIRED, HEALTH_EXIT_CONFLICTS_PENDING,
    HEALTH_EXIT_DAEMON_UNREACHABLE, HEALTH_EXIT_OK, HEALTH_EXIT_RECOVERY_NEEDED,
};
pub use metrics::{
    remove_prometheus_metrics_file, render_prometheus_metrics, resolve_prometheus_metrics_path,
    validate_prometheus_metrics_path, write_prometheus_metrics_atomic,
    PrometheusMetricsSnapshotOptions, PROMETHEUS_METRICS_HEARTBEAT_SECS,
};
pub use public_status::{SystemBackupPublicStatus, SystemBackupRootSummary};
pub use systemd::{
    escape_systemd_exec_arg, heal_systemd_user_service_if_enabled, install_systemd_user_service,
    query_systemd_user_service_status, render_system_backup_service_unit,
    render_system_watchdog_service_unit, render_system_watchdog_timer_unit,
    render_user_service_unit, render_user_watchdog_service_unit, render_user_watchdog_timer_unit,
    uninstall_systemd_user_service, ServiceStatusDto, SystemdServiceSpec,
    DEFAULT_WATCHDOG_INTERVAL_SECS, SYSTEM_SERVICE_UNIT_NAME, SYSTEM_WATCHDOG_SERVICE_UNIT_NAME,
    SYSTEM_WATCHDOG_TIMER_UNIT_NAME, USER_SERVICE_UNIT_NAME, USER_WATCHDOG_SERVICE_UNIT_NAME,
    USER_WATCHDOG_TIMER_UNIT_NAME,
};
