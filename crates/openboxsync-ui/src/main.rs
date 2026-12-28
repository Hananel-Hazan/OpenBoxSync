#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

mod app;
mod events;
mod fonts;
mod ipc_bridge;
mod state;
mod theme;
mod views;

use crate::app::OpenBoxSyncUiApp;
use crate::fonts::configure_base_unicode_fonts;
use crate::ipc_bridge::{
    send_ui_activation_signal, IpcBridge, UiActivationSignal, UI_INSTANCE_LOCK_FILENAME,
};
use crate::state::{ActiveTab, AdoptionModalState, UiAppState};
use crate::theme::apply_preferences;
use anyhow::Result;
use clap::Parser;
use openboxsync_core::box_api::{DEFAULT_BOX_API_BASE_URL, DEFAULT_BOX_UPLOAD_BASE_URL};
use openboxsync_core::db::SyncMode;
use openboxsync_core::paths::{
    ensure_not_running_as_root, sanitize_host_command_env, AppPaths, RealUserHome,
};
use openboxsync_core::UNOFFICIAL_NOTICE;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

pub(crate) const DAEMON_START_GRACE_SECS: u64 = 45;
pub(crate) const UI_RELAUNCHED_FROM_ENV_VAR: &str = "OPENBOXSYNC_UI_RELAUNCHED_FROM";

pub(crate) type PendingUiUpgradeRelaunch = Arc<StdMutex<Option<(PathBuf, Option<&'static str>)>>>;

pub(crate) fn tab_to_cli_flag(tab: ActiveTab) -> Option<&'static str> {
    match tab {
        ActiveTab::Overview | ActiveTab::Settings => None,
        ActiveTab::Folders => Some("--folders"),
        ActiveTab::Recovery => Some("--recovery"),
        ActiveTab::Conflicts => Some("--conflicts"),
        ActiveTab::Setup => Some("--setup"),
    }
}

fn spawn_upgraded_ui_appimage(
    appimage_path: &std::path::Path,
    state_root: &std::path::Path,
    tab_flag: Option<&str>,
    api_base_url: &str,
    upload_base_url: &str,
) {
    let mut cmd = Command::new(appimage_path);
    if let Ok(rh) = RealUserHome::resolve() {
        sanitize_host_command_env(&mut cmd, &rh, Some(state_root));
    }
    cmd.arg("--home").arg(state_root).arg("--ui");
    if let Some(flag) = tab_flag {
        cmd.arg(flag);
    }
    cmd.arg("--api-base-url")
        .arg(api_base_url)
        .arg("--upload-base-url")
        .arg(upload_base_url)
        .env(UI_RELAUNCHED_FROM_ENV_VAR, openboxsync_core::APP_VERSION)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for token_var in ["XDG_ACTIVATION_TOKEN", "DESKTOP_STARTUP_ID"] {
        if let Some(val) = std::env::var_os(token_var).filter(|v| !v.is_empty()) {
            cmd.env(token_var, val);
        }
    }
    let _ = cmd.spawn();
}

#[derive(Parser, Debug)]
#[command(
    name = "openboxsync-ui",
    version = openboxsync_core::APP_VERSION,
    about = "On-demand GUI helper for OpenBoxSync (Unofficial — not affiliated with Box, Inc.)",
    after_help = UNOFFICIAL_NOTICE
)]
struct UiArgs {
    #[arg(long, env = "OPENBOXSYNC_HOME")]
    home: Option<PathBuf>,
    #[arg(long)]
    setup: bool,
    #[arg(long)]
    folders: bool,
    #[arg(long)]
    adopt: bool,
    #[arg(long)]
    cloud_here: bool,
    #[arg(long)]
    conflicts: bool,
    #[arg(long)]
    recovery: bool,
    #[arg(long, hide = true, allow_hyphen_values = true)]
    target_path: Option<String>,
    #[arg(hide = true)]
    ui_targets: Vec<String>,
    #[arg(long, default_value = DEFAULT_BOX_API_BASE_URL)]
    api_base_url: String,
    #[arg(long, hide = true, default_value = DEFAULT_BOX_UPLOAD_BASE_URL)]
    upload_base_url: String,
    #[arg(long, hide = true)]
    daemon_starting: bool,
    #[arg(long, hide = true)]
    auto_close_ms: Option<u64>,
    #[arg(long, hide = true)]
    smoke_check: bool,
}

#[cfg(windows)]
fn attach_parent_console_for_cli_flags() {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
    };
    let wants_console = std::env::args_os().skip(1).any(|arg| {
        matches!(
            arg.to_str(),
            Some("--smoke-check" | "--help" | "-h" | "--version" | "-V")
        )
    });
    if !wants_console {
        return;
    }
    // SAFETY: querying stdout handle and attaching to an existing parent console (when not already
    // redirected to a pipe/file) is safe and never allocates a new console window.
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn main() -> Result<()> {
    #[cfg(windows)]
    attach_parent_console_for_cli_flags();
    let args = UiArgs::parse();
    ensure_not_running_as_root()?;
    let paths = AppPaths::resolve(args.home.clone())?;
    let explicit_special_tab = args.recovery || args.conflicts || args.adopt || args.setup;
    let initial_tab = if args.recovery {
        ActiveTab::Recovery
    } else if args.conflicts {
        ActiveTab::Conflicts
    } else if args.folders || args.adopt || args.cloud_here {
        ActiveTab::Folders
    } else if args.setup {
        ActiveTab::Setup
    } else {
        ActiveTab::Overview
    };
    let open_adopt_on_start = args.adopt;
    let open_cloud_here_on_start = args.cloud_here;
    let decoded_cli_target = args
        .target_path
        .as_deref()
        .or_else(|| args.ui_targets.first().map(|s| s.as_str()))
        .filter(|s| !s.trim().is_empty())
        .map(|raw| {
            let p = openboxsync_core::desktop_args::decode_cli_path_or_file_uri(raw, None)
                .map_err(|e| anyhow::anyhow!(e))?;
            if p.is_absolute() {
                Ok::<PathBuf, anyhow::Error>(p)
            } else {
                Ok(std::env::current_dir()?.join(p))
            }
        })
        .transpose()?
        .map(|p| p.display().to_string());
    let daemon_starting = args.daemon_starting;

    if args.smoke_check {
        println!(
            "openboxsync-ui smoke-check ok (state_root={}, initial_tab={initial_tab:?})",
            paths.root().display()
        );
        return Ok(());
    }

    let lock_path = paths.root().join(UI_INSTANCE_LOCK_FILENAME);
    let _ui_instance_lock =
        match openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(&lock_path) {
            Ok(Some(lock)) => Some(lock),
            Ok(None) => {
                let tab_name = match initial_tab {
                    ActiveTab::Overview => "overview",
                    ActiveTab::Folders => "folders",
                    ActiveTab::Settings => "settings",
                    ActiveTab::Recovery => "recovery",
                    ActiveTab::Conflicts => "conflicts",
                    ActiveTab::Setup => "setup",
                };
                let sig = UiActivationSignal {
                    tab: Some(tab_name.to_string()),
                    open_adopt: open_adopt_on_start,
                    open_cloud_here: open_cloud_here_on_start,
                    target_path: decoded_cli_target,
                    ..Default::default()
                };
                let _ = send_ui_activation_signal(paths.root(), &sig);
                return Ok(());
            }
            Err(_) => None,
        };

    let state_root_for_relaunch = paths.root().to_path_buf();
    let api_url_for_relaunch = args.api_base_url.clone();
    let upload_url_for_relaunch = args.upload_base_url.clone();
    let relaunch_on_exit: PendingUiUpgradeRelaunch = Arc::new(StdMutex::new(None));
    let relaunch_slot_for_app = Arc::clone(&relaunch_on_exit);

    let bridge = IpcBridge::new_with_urls(
        paths.clone(),
        args.api_base_url.clone(),
        args.upload_base_url.clone(),
    )?;
    if daemon_starting {
        bridge.refresh_status();
    } else {
        bridge.refresh_all();
    }

    let auto_close_at = args
        .auto_close_ms
        .map(|ms| Instant::now() + Duration::from_millis(ms));

    let window_title = format!("OpenBoxSync v{}", openboxsync_core::APP_VERSION);
    #[allow(unused_mut)]
    let mut native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1060.0, 710.0])
            .with_min_inner_size([760.0, 520.0])
            .with_title(window_title.clone())
            .with_app_id("openboxsync")
            .with_icon(std::sync::Arc::new(build_window_icon())),
        ..Default::default()
    };
    #[cfg(windows)]
    {
        use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
        use eframe::wgpu;
        native_options.wgpu_options = WgpuConfiguration {
            wgpu_setup: WgpuSetup::CreateNew(WgpuSetupCreateNew {
                instance_descriptor: wgpu::InstanceDescriptor {
                    backends: wgpu::Backends::DX12 | wgpu::Backends::VULKAN,
                    ..Default::default()
                },
                native_adapter_selector: Some(Arc::new(|adapters, surface| {
                    let compatible =
                        |a: &&wgpu::Adapter| surface.is_none_or(|s| a.is_surface_supported(s));
                    let rank = |t: wgpu::DeviceType| match t {
                        wgpu::DeviceType::IntegratedGpu => 0,
                        wgpu::DeviceType::DiscreteGpu => 1,
                        wgpu::DeviceType::VirtualGpu => 2,
                        wgpu::DeviceType::Cpu => 3,
                        wgpu::DeviceType::Other => 4,
                    };
                    adapters
                        .iter()
                        .filter(compatible)
                        .min_by_key(|a| rank(a.get_info().device_type))
                        .cloned()
                        .ok_or_else(|| {
                            "no compatible DirectX 12 or Vulkan adapter found".to_string()
                        })
                })),
                ..Default::default()
            }),
            ..Default::default()
        };
    }

    eframe::run_native(
        &window_title,
        native_options,
        Box::new(move |cc| {
            let font_defs = configure_base_unicode_fonts(&cc.egui_ctx);
            bridge.bind_egui_ctx(&cc.egui_ctx);
            let mut state = UiAppState::new(paths, initial_tab);
            if daemon_starting {
                state.mark_daemon_starting(Duration::from_secs(DAEMON_START_GRACE_SECS));
            }
            apply_preferences(&cc.egui_ctx, &state.prefs);
            state.prefs_applied = true;
            if open_adopt_on_start {
                let default_dir = decoded_cli_target
                    .clone()
                    .unwrap_or_else(|| state.effective_default_sync_root());
                state.adoption_modal = Some(AdoptionModalState::open(
                    default_dir,
                    "0".to_string(),
                    "Box".to_string(),
                    SyncMode::ActiveTwoWay,
                ));
            } else {
                if let Some(ref target) = decoded_cli_target {
                    state.pending_focus_target_path = Some(target.clone());
                }
                if open_cloud_here_on_start {
                    state.pending_cloud_here_path = Some(decoded_cli_target.unwrap_or_default());
                }
            }
            Ok(Box::new(OpenBoxSyncUiApp {
                state,
                bridge,
                font_defs,
                last_poll: Instant::now(),
                auto_close_at,
                close_requested: false,
                pending_window_focus: false,
                auto_redirect_to_setup: !explicit_special_tab,
                relaunch_on_exit: relaunch_slot_for_app,
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))?;

    // Release the single-instance lock BEFORE spawning any upgraded replacement UI window.
    drop(_ui_instance_lock);
    let pending_relaunch = relaunch_on_exit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some((appimage_path, tab_flag)) = pending_relaunch {
        spawn_upgraded_ui_appimage(
            &appimage_path,
            &state_root_for_relaunch,
            tab_flag,
            &api_url_for_relaunch,
            &upload_url_for_relaunch,
        );
    }

    Ok(())
}

/// Renders a crisp 4x4-supersampled 64x64 RGBA 3D open-box window/taskbar icon matching `assets/openboxsync.svg`.
fn build_window_icon() -> egui::IconData {
    const SIZE: usize = 64;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let inv_size = 1.0 / (SIZE as f32);

    for y in 0..SIZE {
        for x in 0..SIZE {
            let mut r_acc: u32 = 0;
            let mut g_acc: u32 = 0;
            let mut b_acc: u32 = 0;
            let mut hits: u32 = 0;

            for sy in 0..4 {
                for sx in 0..4 {
                    let u = ((x as f32) + ((sx as f32) + 0.5) * 0.25) * inv_size;
                    let v = ((y as f32) + ((sy as f32) + 0.5) * 0.25) * inv_size;
                    if let Some([r, g, b]) = sample_window_open_box_icon(u, v) {
                        r_acc += r as u32;
                        g_acc += g as u32;
                        b_acc += b as u32;
                        hits += 1;
                    }
                }
            }

            if let (Some(r), Some(g), Some(b)) = (
                r_acc.checked_div(hits),
                g_acc.checked_div(hits),
                b_acc.checked_div(hits),
            ) {
                let idx = (y * SIZE + x) * 4;
                rgba[idx] = r as u8;
                rgba[idx + 1] = g as u8;
                rgba[idx + 2] = b as u8;
                rgba[idx + 3] = ((hits * 255 + 8) / 16) as u8;
            }
        }
    }

    egui::IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    }
}

fn sample_window_open_box_icon(u: f32, v: f32) -> Option<[u8; 3]> {
    const T: (f32, f32) = (0.46, 0.24);
    const L: (f32, f32) = (0.17, 0.39);
    const R: (f32, f32) = (0.75, 0.39);
    const F: (f32, f32) = (0.46, 0.54);
    const BL: (f32, f32) = (0.17, 0.73);
    const BC: (f32, f32) = (0.46, 0.88);
    const BR: (f32, f32) = (0.75, 0.73);

    const BACK_LEFT_FLAP: [(f32, f32); 4] = [T, L, (0.07, 0.25), (0.36, 0.10)];
    const BACK_RIGHT_FLAP: [(f32, f32); 4] = [T, (0.56, 0.10), (0.85, 0.25), R];
    const FRONT_LEFT_FLAP: [(f32, f32); 4] = [L, F, (0.36, 0.67), (0.07, 0.52)];
    const FRONT_RIGHT_FLAP: [(f32, f32); 4] = [F, R, (0.85, 0.52), (0.56, 0.67)];
    const CAVITY: [(f32, f32); 4] = [T, R, F, L];
    const LEFT_WALL: [(f32, f32); 4] = [L, F, BC, BL];
    const RIGHT_WALL: [(f32, f32); 4] = [F, R, BR, BC];
    const WIRE_HALF_WIDTH: f32 = 0.024;
    const WHITE: [u8; 3] = [255, 255, 255];

    let point_in_quad = |x: f32, y: f32, poly: &[(f32, f32); 4]| -> bool {
        let mut inside = false;
        let mut j = poly.len() - 1;
        for i in 0..poly.len() {
            let (xi, yi) = poly[i];
            let (xj, yj) = poly[j];
            if ((yi > y) != (yj > y)) && (x < (xj - xi) * (y - yi) / (yj - yi) + xi) {
                inside = !inside;
            }
            j = i;
        }
        inside
    };
    let dist_seg = |px: f32, py: f32, a: (f32, f32), b: (f32, f32)| -> f32 {
        let vx = b.0 - a.0;
        let vy = b.1 - a.1;
        let wx = px - a.0;
        let wy = py - a.1;
        let c1 = vx * wx + vy * wy;
        if c1 <= 0.0 {
            return ((px - a.0).powi(2) + (py - a.1).powi(2)).sqrt();
        }
        let c2 = vx * vx + vy * vy;
        if c2 <= c1 {
            return ((px - b.0).powi(2) + (py - b.1).powi(2)).sqrt();
        }
        let t = c1 / c2;
        ((px - (a.0 + t * vx)).powi(2) + (py - (a.1 + t * vy)).powi(2)).sqrt()
    };

    let mut color: Option<[u8; 3]> = None;
    if point_in_quad(u, v, &BACK_LEFT_FLAP) || point_in_quad(u, v, &BACK_RIGHT_FLAP) {
        color = Some([224, 169, 109]);
    }
    if point_in_quad(u, v, &CAVITY) {
        color = Some([59, 33, 12]);
    }
    for &(a, b) in &[
        ((0.07, 0.25), (0.36, 0.10)),
        ((0.36, 0.10), T),
        (T, (0.56, 0.10)),
        ((0.56, 0.10), (0.85, 0.25)),
        (L, (0.07, 0.25)),
        (R, (0.85, 0.25)),
        (T, L),
        (T, R),
    ] {
        if dist_seg(u, v, a, b) <= WIRE_HALF_WIDTH {
            color = Some(WHITE);
        }
    }
    if point_in_quad(u, v, &LEFT_WALL) {
        color = Some([181, 114, 52]);
    }
    if point_in_quad(u, v, &RIGHT_WALL) {
        color = Some([138, 81, 31]);
    }
    for &(a, b) in &[(L, BL), (BL, BC), (BC, BR), (BR, R), (F, BC)] {
        if dist_seg(u, v, a, b) <= WIRE_HALF_WIDTH {
            color = Some(WHITE);
        }
    }
    if point_in_quad(u, v, &FRONT_LEFT_FLAP) || point_in_quad(u, v, &FRONT_RIGHT_FLAP) {
        color = Some([201, 138, 75]);
    }
    for &(a, b) in &[
        (L, F),
        (F, (0.36, 0.67)),
        ((0.36, 0.67), (0.07, 0.52)),
        ((0.07, 0.52), L),
        (F, R),
        (R, (0.85, 0.52)),
        ((0.85, 0.52), (0.56, 0.67)),
        ((0.56, 0.67), F),
    ] {
        if dist_seg(u, v, a, b) <= WIRE_HALF_WIDTH {
            color = Some(WHITE);
        }
    }

    let bx = u - 0.76;
    let by = v - 0.76;
    let badge_dist = (bx * bx + by * by).sqrt();
    if badge_dist <= 0.225 {
        color = Some([15, 23, 42]);
    }
    if badge_dist <= 0.190 {
        color = Some([34, 197, 94]);
        if dist_seg(u, v, (0.685, 0.765), (0.740, 0.820)) <= 0.026
            || dist_seg(u, v, (0.740, 0.820), (0.845, 0.705)) <= 0.026
        {
            color = Some(WHITE);
        }
    }

    color
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{compute_next_repaint_delay, compute_periodic_poll_decision};

    #[test]
    fn test_periodic_poll_suspends_when_unfocused_or_minimized_and_idle() {
        // Unfocused idle window: zero polling and zero self-repaint wakeups (0% CPU)
        let (poll, _, repaint) = compute_periodic_poll_decision(false, false, false, false);
        assert!(!poll);
        assert!(!repaint);

        // Minimized idle window (even if compositor reports focused=true): zero polling
        let (poll_min, _, repaint_min) = compute_periodic_poll_decision(false, false, true, true);
        assert!(!poll_min);
        assert!(!repaint_min);

        // Focused visible idle window: polls every 3s without 500ms busy repaint loop
        let (poll_vis, interval_vis, repaint_vis) =
            compute_periodic_poll_decision(false, false, true, false);
        assert!(poll_vis);
        assert_eq!(interval_vis, Duration::from_secs(3));
        assert!(!repaint_vis);

        // Active transfer / queued action: polls every 1s with live 500ms repaint even unfocused
        let (poll_busy, interval_busy, repaint_busy) =
            compute_periodic_poll_decision(true, false, false, true);
        assert!(poll_busy);
        assert_eq!(interval_busy, Duration::from_secs(1));
        assert!(repaint_busy);

        // Disconnected daemon: keeps probing every 3s so UI reconnects automatically once started
        let (poll_disc, interval_disc, repaint_disc) =
            compute_periodic_poll_decision(false, true, false, false);
        assert!(poll_disc);
        assert_eq!(interval_disc, Duration::from_secs(3));
        assert!(!repaint_disc);
    }

    #[test]
    fn test_next_repaint_delay_wakes_idle_focused_and_disconnected_without_unfocused_cpu_spin() {
        // Unfocused/minimized idle window: None (0.0% CPU, zero timers)
        assert_eq!(
            compute_next_repaint_delay(
                false,
                Duration::from_secs(3),
                false,
                Duration::from_millis(200)
            ),
            None
        );

        // Focused idle or disconnected window: wakes at remaining 3s poll interval even with 0 mouse events
        assert_eq!(
            compute_next_repaint_delay(
                true,
                Duration::from_secs(3),
                false,
                Duration::from_millis(800)
            ),
            Some(Duration::from_millis(2200))
        );
        assert_eq!(
            compute_next_repaint_delay(true, Duration::from_secs(3), false, Duration::from_secs(5)),
            Some(Duration::from_millis(50))
        );

        // Busy transfer / active action: 500ms live progress repaint
        assert_eq!(
            compute_next_repaint_delay(
                true,
                Duration::from_secs(1),
                true,
                Duration::from_millis(100)
            ),
            Some(Duration::from_millis(500))
        );
    }

    #[test]
    fn test_single_instance_ui_lock_blocks_second_holder_and_serializes_activation_signal() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lock_path = tmp.path().join(UI_INSTANCE_LOCK_FILENAME);
        let first = openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(&lock_path)
            .unwrap();
        assert!(first.is_some(), "first UI instance must acquire lock");

        let second =
            openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(&lock_path)
                .unwrap();
        assert!(
            second.is_none(),
            "duplicate UI launch must detect active lock and hand off instead of opening a second window"
        );

        let sig = UiActivationSignal {
            tab: Some("folders".to_string()),
            open_adopt: false,
            open_cloud_here: true,
            target_path: Some(tmp.path().join("Box/Docs").display().to_string()),
            ..Default::default()
        };
        let encoded = serde_json::to_vec(&sig).unwrap();
        let decoded: UiActivationSignal = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, sig);

        drop(first);
        let third = openboxsync_core::platform::AdvisoryFileLock::try_acquire_exclusive(&lock_path)
            .unwrap();
        assert!(
            third.is_some(),
            "closing first UI window must release single-instance lock immediately"
        );
    }

    #[test]
    fn test_format_queued_operations_summary_shows_inline_names_and_full_tooltip() {
        use openboxsync_core::ipc::DaemonOperationSummary;
        let ops = vec![
            DaemonOperationSummary {
                id: 1,
                op_kind: "remote_events".to_string(),
                priority: 2,
                label: "Sync remote Box updates".to_string(),
                status: "preempted".to_string(),
                detail: None,
                completed: None,
                total: None,
                attempts: 0,
                last_error: None,
            },
            DaemonOperationSummary {
                id: 2,
                op_kind: "sync_now".to_string(),
                priority: 1,
                label: "Sync now".to_string(),
                status: "queued".to_string(),
                detail: None,
                completed: None,
                total: None,
                attempts: 0,
                last_error: None,
            },
            DaemonOperationSummary {
                id: 3,
                op_kind: "low_freq_scan".to_string(),
                priority: 3,
                label: "Scheduled folder scan".to_string(),
                status: "queued".to_string(),
                detail: None,
                completed: None,
                total: None,
                attempts: 0,
                last_error: None,
            },
        ];

        let (pill2, standalone2, tip2) =
            OpenBoxSyncUiApp::format_queued_operations_summary(&ops[..2], 2);
        assert_eq!(pill2, "+2 queued: Sync remote Box updates, Sync now");
        assert_eq!(standalone2, "Queued (2): Sync remote Box updates, Sync now");
        assert!(tip2.contains("1. Sync remote Box updates [resuming next]"));
        assert!(tip2.contains("2. Sync now"));

        let (pill4, _, tip4) = OpenBoxSyncUiApp::format_queued_operations_summary(&ops, 4);
        assert_eq!(
            pill4,
            "+4 queued: Sync remote Box updates, Sync now (+2 more)"
        );
        assert!(tip4.contains("3. Scheduled folder scan"));
        assert!(tip4.contains("…and 1 more"));
    }
}
