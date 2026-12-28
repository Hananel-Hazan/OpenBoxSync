mod common;
#[path = "daemon_ipc_and_ui_suite/daemon_ipc_and_watcher.rs"]
mod daemon_ipc_and_watcher;
#[cfg(target_os = "linux")]
#[path = "daemon_ipc_and_ui_suite/memory_and_leak_gate.rs"]
mod memory_and_leak_gate;
#[path = "daemon_ipc_and_ui_suite/missed_changes.rs"]
mod missed_changes;
#[path = "daemon_ipc_and_ui_suite/operation_coordinator.rs"]
mod operation_coordinator;
#[path = "daemon_ipc_and_ui_suite/operational_resilience.rs"]
mod operational_resilience;
#[cfg(target_os = "linux")]
#[path = "daemon_ipc_and_ui_suite/sudden_stop.rs"]
mod sudden_stop;
#[path = "daemon_ipc_and_ui_suite/ui_and_recovery_workflows.rs"]
mod ui_and_recovery_workflows;
