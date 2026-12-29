use crate::fonts::bidi_display;
use crate::ipc_bridge::IpcBridge;
use crate::state::{format_bytes, ActiveTab, AdoptionModalState, UiAppState};
use crate::theme::{
    callout_frame, card_frame, format_friendly_timestamp, friendly_status_summary, primary_button,
    section_title, status_pill, throttled_activity_indicator, Tone,
};
use openboxsync_core::db::{SyncMode, TransferDirection};
use openboxsync_core::ipc::{
    ActiveTransferSummary, DaemonPhase, DaemonStatus, MoveRejectionNotice, RecentTransferSummary,
    UpdateStatusDto,
};
use openboxsync_core::paths::open_url_on_host;

pub fn render(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();

    egui::ScrollArea::vertical()
        .id_salt("overview_tab_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let Some(status) = state.daemon_status.clone() else {
                render_offline_card(ui, state, bridge);
                return;
            };

            let show_last_error = status.last_error.is_some() && status.active_transfers.is_empty();
            let has_waiting_folders = !status.waiting_folders.is_empty();
            let (headline, subtitle, tone) = overview_hero_summary(&status);

            // 1. Hero status card
            card_frame(palette, density).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.vertical(|ui| {
                        let pill_label = match tone {
                            Tone::Success => "✔ Up to date",
                            Tone::Info => "↻ Syncing",
                            Tone::Warning => "⏸ Attention",
                            Tone::Danger => "⚠ Action Needed",
                            _ => "Status",
                        };
                        status_pill(ui, palette, tone, pill_label);
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(headline)
                                .size(density.heading_size())
                                .strong(),
                        );
                        ui.label(egui::RichText::new(subtitle).color(palette.text_muted));
                        if show_last_error {
                            if let (DaemonPhase::Idle, Some(err)) =
                                (status.phase, &status.last_error)
                            {
                                ui.label(
                                    egui::RichText::new(bidi_display(err).as_ref())
                                        .color(palette.text_muted)
                                        .small(),
                                );
                            }
                        }
                        if let Some(ref last_sync) = status.last_sync_at {
                            ui.add_space(2.0);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Last synced: {}",
                                    format_friendly_timestamp(last_sync)
                                ))
                                .color(palette.text_muted)
                                .small(),
                            );
                        }
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        match status.phase {
                            DaemonPhase::NeedsFirstRunSetup => {
                                if status.auth_configured
                                    && ui
                                        .add_enabled(
                                            !state.setup.finishing,
                                            primary_button(palette, "Activate Syncing Now"),
                                        )
                                        .clicked()
                                {
                                    state.setup.finishing = true;
                                    let default_root = state.effective_default_sync_root();
                                    bridge.complete_setup_and_sync(
                                        default_root,
                                        status.autostart_enabled,
                                        status.desktop_shortcut_enabled,
                                    );
                                }
                                if ui.button("Open Setup Wizard").clicked() {
                                    state.active_tab = ActiveTab::Setup;
                                }
                            }
                            DaemonPhase::AuthRequired => {
                                if ui
                                    .add(primary_button(palette, "Sign In to Box"))
                                    .clicked()
                                {
                                    state.setup.step = 1;
                                    state.active_tab = ActiveTab::Setup;
                                }
                            }
                            DaemonPhase::WaitingForDrive => {
                                if ui
                                    .add(primary_button(palette, "Re-check Drives"))
                                    .on_hover_text(
                                        "Check drives immediately (OpenBoxSync also resumes automatically once mounted).",
                                    )
                                    .clicked()
                                {
                                    bridge.apply_recovery(
                                        openboxsync_core::ipc::RecoveryAction::Revalidate,
                                    );
                                }
                                if ui.button("Drive Details").clicked() {
                                    state.active_tab = ActiveTab::Recovery;
                                }
                            }
                            DaemonPhase::PausedNeedsRecovery | DaemonPhase::Error => {
                                if ui
                                    .add(primary_button(palette, "Review Safety Issue"))
                                    .clicked()
                                {
                                    state.active_tab = ActiveTab::Recovery;
                                }
                            }
                            _ => {
                                if has_waiting_folders
                                    && ui
                                        .add(primary_button(palette, "Review Waiting Folders"))
                                        .clicked()
                                {
                                    state.active_tab = ActiveTab::Recovery;
                                }
                                if status.pending_conflicts > 0
                                    && ui
                                        .add(primary_button(
                                            palette,
                                            format!(
                                                "Review {} Conflict{}",
                                                status.pending_conflicts,
                                                if status.pending_conflicts == 1 { "" } else { "s" }
                                            ),
                                        ))
                                        .clicked()
                                {
                                    state.active_tab = ActiveTab::Conflicts;
                                }
                                let pause_lbl = if status.paused {
                                    "Resume Syncing"
                                } else {
                                    "Pause Syncing"
                                };
                                if ui.button(pause_lbl).clicked() {
                                    bridge.set_paused(!status.paused);
                                }
                                let sync_lbl = if state.sync_now_in_flight {
                                    "Syncing..."
                                } else {
                                    "Sync Now"
                                };
                                if ui
                                    .add_enabled(
                                        !status.paused
                                            && status.recovery_issues.is_empty()
                                            && !state.sync_now_in_flight,
                                        primary_button(palette, sync_lbl),
                                    )
                                    .on_hover_text(
                                        "Check Box for updates and sync pending local changes now.",
                                    )
                                    .clicked()
                                {
                                    state.sync_now_in_flight = true;
                                    bridge.sync_now(None);
                                }
                            }
                        }
                    });
                });
            });

            // Prominent disk health warning banner when any monitored local disk has an unacknowledged warning
            crate::views::disks::render_overview_disk_warning_banner(ui, state, bridge, &status);

            // Active adaptive pacing callout (when throttled by schedule or auto-paused on metered/battery)
            if let Some(ref ts) = status.transfer_settings {
                if let Some(ref reason) = ts.pacing_active_reason {
                    ui.add_space(density.section_gap());
                    let callout_tone = if ts.pacing_auto_paused {
                        Tone::Warning
                    } else {
                        Tone::Info
                    };
                    callout_frame(palette, density, callout_tone).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal_wrapped(|ui| {
                            ui.vertical(|ui| {
                                let title = if ts.pacing_auto_paused {
                                    "⏸ Syncing Auto-Paused by Speed & Power Rule"
                                } else {
                                    "⏱ Speed & Power Pacing Active"
                                };
                                ui.label(egui::RichText::new(title).strong());
                                ui.label(reason);
                                if !ts.pacing_auto_paused {
                                    let fmt_rate = |kbps: u64| {
                                        if kbps == 0 {
                                            "Unlimited".to_string()
                                        } else {
                                            format!("{kbps} KiB/s")
                                        }
                                    };
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "Current limit: Upload {} • Download {}",
                                            fmt_rate(ts.effective_upload_kbps),
                                            fmt_rate(ts.effective_download_kbps)
                                        ))
                                        .color(palette.text_muted)
                                        .small(),
                                    );
                                }
                            });
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.button("Speed & Power Settings").clicked() {
                                        state.active_tab = ActiveTab::Settings;
                                    }
                                },
                            );
                        });
                    });
                }
            }

            // Prominent bulk-deletion safety callout when one or more roots are safety-paused
            let active_cbs: Vec<&openboxsync_core::ipc::CircuitBreakerReport> =
                if !status.circuit_breakers.is_empty() {
                    status.circuit_breakers.iter().collect()
                } else {
                    status.circuit_breaker.iter().collect()
                };
            if let Some(cb) = active_cbs.first() {
                ui.add_space(density.section_gap());
                callout_frame(palette, density, Tone::Danger).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.vertical(|ui| {
                            let extra_roots = if active_cbs.len() > 1 {
                                format!(" (+{} other paused folder(s))", active_cbs.len() - 1)
                            } else {
                                String::new()
                            };
                            ui.label(
                                egui::RichText::new(format!(
                                    "⚠ Safety Pause — {} Local Files Missing ({}){extra_roots}",
                                    cb.detected_file_deletes,
                                    format_bytes(cb.total_bytes as i64)
                                ))
                                .color(palette.danger)
                                .strong(),
                            );
                            let sibling_note = if !status.paused {
                                " Other synced folders are still running normally."
                            } else {
                                ""
                            };
                            ui.label(
                                format!(
                                    "OpenBoxSync paused '{}' before deleting >{} files so nothing has been removed from Box yet.{sibling_note}",
                                    cb.root_name, cb.limit
                                ),
                            );
                            if let Some(top) = cb.folder_summaries.first() {
                                let more = cb.folder_summaries.len().saturating_sub(1);
                                let suffix = if more > 0 {
                                    format!(" (+{more} more folder group{})", if more == 1 { "" } else { "s" })
                                } else {
                                    String::new()
                                };
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Affected: {} ({} files, {}){suffix}",
                                        bidi_display(&top.folder_path),
                                        top.file_count,
                                        format_bytes(top.total_bytes as i64)
                                    ))
                                    .color(palette.text_muted)
                                    .small(),
                                );
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(primary_button(palette, "Review Missing Files & Choose Action"))
                                .clicked()
                            {
                                state.active_tab = ActiveTab::Recovery;
                                bridge.refresh_activity();
                            }
                        });
                    });
                });
            }

            // Optional update-available prompt card (never auto-downloads without user confirmation)
            if let Some(ref upd) = status.update_status {
                if upd.update_available {
                    ui.add_space(density.section_gap());
                    render_update_available_callout(ui, state, bridge, upd);
                }
            }

            // Shared / read-only move rejection callout with 1-click Keep Copy & Dismiss actions
            if !status.move_rejections.is_empty() {
                ui.add_space(density.section_gap());
                render_move_rejections_callout(ui, state, bridge, &status.move_rejections);
            }

            // Optional warnings callout
            if !status.warnings.is_empty() {
                ui.add_space(density.section_gap());
                callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new(format!(
                            "⚠ Notices ({})",
                            status.warnings.len()
                        ))
                        .color(palette.warning)
                        .strong(),
                    );
                    ui.add_space(2.0);
                    for warn in &status.warnings {
                        ui.label(format!("• {}", bidi_display(warn)));
                    }
                });
            }

            // 1b. Live Daemon Operation Queue Card (local sync, remote updates, FUSE uploads, user actions)
            if status.active_operation.is_some() || status.queued_operations_total > 0 {
                ui.add_space(density.section_gap());
                card_frame(palette, density).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        section_title(ui, density, "Operation Queue");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if status.queued_operations_total > 0 {
                                status_pill(
                                    ui,
                                    palette,
                                    Tone::Neutral,
                                    format!("{} queued", status.queued_operations_total),
                                );
                            }
                            if status.active_operation.is_some() {
                                status_pill(ui, palette, Tone::Info, "↻ Running");
                            } else if status.paused {
                                status_pill(ui, palette, Tone::Warning, "⏸ Waiting for Resume");
                            }
                        });
                    });
                    ui.add_space(density.row_gap());

                    if let Some(ref op) = status.active_operation {
                        ui.horizontal_wrapped(|ui| {
                            throttled_activity_indicator(ui, palette);
                            ui.strong(bidi_display(&op.label));
                            if let Some(ref detail) = op.detail {
                                if !detail.is_empty() && detail != &op.label {
                                    ui.label(
                                        egui::RichText::new(format!("— {}", bidi_display(detail)))
                                            .color(palette.text_muted),
                                    );
                                }
                            }
                        });
                        if let (Some(done), Some(total)) = (op.completed, op.total) {
                            if total > 0 {
                                ui.add_space(4.0);
                                let frac = (done as f32 / total as f32).clamp(0.0, 1.0);
                                ui.add(
                                    egui::ProgressBar::new(frac)
                                        .desired_height(8.0)
                                        .text(format!("{done} / {total}")),
                                );
                            }
                        }
                    }

                    if !status.queued_operations.is_empty() {
                        if status.active_operation.is_some() {
                            ui.add_space(4.0);
                            ui.separator();
                            ui.add_space(4.0);
                        }
                        for q in status.queued_operations.iter().take(5) {
                            ui.horizontal_wrapped(|ui| {
                                let badge = if q.status == "preempted" {
                                    "⏸ Resuming next"
                                } else {
                                    "• Queued"
                                };
                                status_pill(ui, palette, Tone::Neutral, badge);
                                ui.label(bidi_display(&q.label));
                                if let Some(ref err) = q.last_error {
                                    ui.label(
                                        egui::RichText::new(format!("(retrying: {err})"))
                                            .color(palette.warning)
                                            .small(),
                                    );
                                }
                            });
                        }
                        if status.queued_operations_total > 5 {
                            ui.label(
                                egui::RichText::new(format!(
                                    "+ {} more queued operation(s) persisted safely across restarts",
                                    status.queued_operations_total - 5
                                ))
                                .color(palette.text_muted)
                                .small(),
                            );
                        }
                    }
                });
            }

            // 2. Live Transfers Card (shown whenever files are uploading or downloading)
            let in_flight_count = status.queue.fast_in_flight + status.queue.heavy_in_flight;
            if !status.active_transfers.is_empty() || in_flight_count > 0 {
                ui.add_space(density.section_gap());
                card_frame(palette, density).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        section_title(ui, density, "Active Transfers");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let label = if !status.active_transfers.is_empty() {
                                format!(
                                    "{} file{} in progress",
                                    status.active_transfers.len(),
                                    if status.active_transfers.len() == 1 {
                                        ""
                                    } else {
                                        "s"
                                    }
                                )
                            } else {
                                format!("{in_flight_count} active")
                            };
                            status_pill(ui, palette, Tone::Info, label);
                        });
                    });
                    ui.add_space(density.row_gap());

                    if status.active_transfers.is_empty() {
                        ui.horizontal(|ui| {
                            throttled_activity_indicator(ui, palette);
                            ui.label(
                                egui::RichText::new("Transferring small files with Box...")
                                    .color(palette.text_muted),
                            );
                        });
                    } else {
                        for (idx, tr) in status.active_transfers.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(density.row_gap());
                                ui.separator();
                                ui.add_space(density.row_gap());
                            }
                            render_active_transfer_row(ui, state, tr);
                        }
                    }
                    if let Some(tel) = status.api_telemetry.as_ref() {
                        if let Some(pacing) =
                            openboxsync_core::box_api::format_box_upload_pacing_summary(
                                tel.upload_pacing_interval_ms,
                                tel.upload_pacing_multi_host,
                            )
                        {
                            ui.add_space(density.row_gap());
                            ui.label(
                                egui::RichText::new(format!("Upload pacing: {pacing}"))
                                    .color(palette.text_muted)
                                    .small(),
                            );
                            if let Some(note) =
                                openboxsync_core::box_api::format_box_small_file_cap_note(
                                    tel.upload_pacing_interval_ms,
                                    tel.upload_pacing_multi_host,
                                    None,
                                    status.queue.heavy_in_flight,
                                )
                            {
                                ui.label(
                                    egui::RichText::new(note)
                                        .color(palette.text_muted)
                                        .small(),
                                );
                            }
                        }
                    }
                });
            }

            // 3. Summary Metric Cards (3 columns)
            ui.add_space(density.section_gap());
            let top_roots = state.top_level_sync_roots_cached(&status.roots);
            let top_root_count = top_roots.len();
            let carved_online_subfolders = status.roots.len().saturating_sub(top_root_count);
            let standalone_online_roots = top_roots
                .iter()
                .filter(|r| r.sync_mode == SyncMode::OnlineOnly)
                .count();
            let local_mount_points = top_root_count.saturating_sub(standalone_online_roots);
            let total_items: i64 = status.roots.iter().map(|r| r.tracked_items).sum();
            let cache_bytes = state
                .hydration_status
                .as_ref()
                .map(|h| h.clean_cache_bytes)
                .unwrap_or(0);
            let can_empty_cache = state
                .hydration_status
                .as_ref()
                .is_some_and(|h| h.clean_cache_bytes > 0 || h.clean_block_count > 0);

            ui.columns(3, |cols| {
                // Card A: Mount Points
                card_frame(palette, density).show(&mut cols[0], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new("Mount Points")
                            .color(palette.text_muted)
                            .small()
                            .strong(),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(top_root_count.to_string())
                            .size(density.heading_size() + 2.0)
                            .strong(),
                    );
                    let detail = if top_root_count == 0 {
                        "No mount points added yet".to_string()
                    } else if carved_online_subfolders > 0 {
                        format!(
                            "{local_mount_points} local • {carved_online_subfolders} Online-Only subfolder{}",
                            if carved_online_subfolders == 1 { "" } else { "s" }
                        )
                    } else {
                        format!("{local_mount_points} local • {standalone_online_roots} Online-Only")
                    };
                    ui.label(
                        egui::RichText::new(detail)
                            .color(palette.text_muted)
                            .small(),
                    );
                    ui.add_space(6.0);
                    if ui.small_button("Open My Folders ->").clicked() {
                        state.active_tab = ActiveTab::Folders;
                    }
                });

                // Card B: Synced Files
                card_frame(palette, density).show(&mut cols[1], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new("Tracked Items")
                            .color(palette.text_muted)
                            .small()
                            .strong(),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(format_with_commas(total_items.max(0) as u64))
                            .size(density.heading_size() + 2.0)
                            .strong(),
                    );
                    ui.label(
                        egui::RichText::new("Files & folders kept in sync")
                            .color(palette.text_muted)
                            .small(),
                    );
                    ui.add_space(6.0);
                    if ui.small_button("Browse Folder Tree ->").clicked() {
                        if let Some(first) = top_roots.first() {
                            state.open_mount_tree(
                                first.id,
                                &first.box_folder_id,
                                crate::state::MountTreeFilter::All,
                            );
                        } else {
                            state.open_add_mount_modal();
                        }
                    }
                });

                // Card C: Temporary Cache
                card_frame(palette, density).show(&mut cols[2], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new("Temporary Cache")
                            .color(palette.text_muted)
                            .small()
                            .strong(),
                    );
                    ui.add_space(2.0);
                    let cache_color = if cache_bytes == 0 {
                        palette.success
                    } else {
                        palette.text_primary
                    };
                    ui.label(
                        egui::RichText::new(format_bytes(cache_bytes as i64))
                            .size(density.heading_size() + 2.0)
                            .color(cache_color)
                            .strong(),
                    );
                    let sub = if cache_bytes == 0 {
                        "Clean (0 B used at rest)".to_string()
                    } else {
                        "Used by open Online-Only files".to_string()
                    };
                    ui.label(egui::RichText::new(sub).color(palette.text_muted).small());
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if can_empty_cache {
                            if ui.small_button("Empty Now").clicked() {
                                bridge.empty_hydration_cache();
                            }
                        } else if ui.small_button("Cache Settings ->").clicked() {
                            state.active_tab = ActiveTab::Settings;
                        }
                    });
                });
            });

            // 3b. Local Disk Health Card (monitored local disks for synced folders, cache & records)
            crate::views::disks::render_disk_health_card(ui, state, bridge, &status);

            // Quick getting-started strip if no folders are configured yet
            if status.roots.is_empty() && status.auth_configured {
                ui.add_space(density.section_gap());
                callout_frame(palette, density, Tone::Info).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new("Ready to add your first Box folder")
                                    .color(palette.accent_text)
                                    .strong(),
                            );
                            ui.label(
                                "Browse your Box folders to choose what to sync, or link an existing local folder without re-downloading identical files.",
                            );
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Link Existing Folder...").clicked() {
                                let default_dir = state.effective_default_sync_root();
                                state.adoption_modal = Some(AdoptionModalState::open(
                                    default_dir,
                                    "0".to_string(),
                                    "Box".to_string(),
                                    SyncMode::ActiveTwoWay,
                                ));
                            }
                            if ui
                                .add(primary_button(palette, "+ Add Mount Point"))
                                .clicked()
                            {
                                state.open_add_mount_modal();
                            }
                        });
                    });
                });
            }

            // 4. Recent Uploads & Downloads Card
            ui.add_space(density.section_gap());
            card_frame(palette, density).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    section_title(ui, density, "Recent Uploads & Downloads");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("Full Activity Log ->").clicked() {
                            bridge.refresh_activity();
                            state.active_tab = ActiveTab::Recovery;
                        }
                    });
                });
                ui.add_space(density.row_gap());

                if status.recent_transfers.is_empty() {
                    ui.label(
                        egui::RichText::new(
                            "No completed uploads or downloads recorded yet. Files synced with Box will show up here.",
                        )
                        .color(palette.text_muted),
                    );
                } else {
                    for (idx, rec) in status.recent_transfers.iter().take(10).enumerate() {
                        if idx > 0 {
                            ui.separator();
                        }
                        render_recent_transfer_row(ui, state, rec);
                    }
                }
            });
        });
}

fn render_offline_card(ui: &mut egui::Ui, state: &UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
    callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(ui, density, "Background sync is not running");
        ui.add_space(4.0);
        ui.label(if cfg!(windows) {
            "OpenBoxSync couldn't connect to its background sync service yet. Click Start Background Sync in the sidebar or launch openboxsync.exe to start syncing in the background."
        } else {
            "OpenBoxSync couldn't connect to its background sync service yet. Launch OpenBoxSync from your Application Menu (or run the AppImage normally) to start syncing in the background."
        });
        ui.add_space(8.0);
        if ui.button("Try Reconnecting").clicked() {
            bridge.refresh_all();
        }
    });
}

fn render_active_transfer_row(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    tr: &ActiveTransferSummary,
) {
    let palette = state.palette();
    let (dir_label, tone) = match tr.direction {
        TransferDirection::Upload => ("⬆ Uploading", Tone::Info),
        TransferDirection::Download => ("⬇ Downloading", Tone::Success),
    };
    let (leaf, parent_rel) = split_leaf_and_parent(&tr.rel_path);
    let frac = if tr.total_bytes > 0 {
        (tr.completed_bytes as f64 / tr.total_bytes as f64).clamp(0.0, 1.0) as f32
    } else if tr.total_parts > 0 {
        (tr.completed_parts as f32 / tr.total_parts as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let pct = (frac * 100.0).round() as u32;

    ui.horizontal(|ui| {
        status_pill(ui, palette, tone, dir_label);
        ui.label(egui::RichText::new(bidi_display(leaf).as_ref()).strong());
        if let Some(dir_rel) = parent_rel {
            ui.label(
                egui::RichText::new(format!("in {}", bidi_display(dir_rel)))
                    .color(palette.text_muted)
                    .small(),
            );
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let Some(ref local_dir) = tr.local_dir_path {
                if ui
                    .small_button("Open Folder")
                    .on_hover_text(local_dir)
                    .clicked()
                {
                    if let Err(err) = open_url_on_host(local_dir, Some(state.paths.root())) {
                        state.banner = Some((true, format!("Could not open folder: {err}")));
                    }
                }
            }
        });
    });

    ui.add_space(4.0);
    let progress_text = if tr.total_parts > 0 {
        format!(
            "{} / {} ({pct}%)  •  Part {} of {}",
            format_bytes(tr.completed_bytes as i64),
            format_bytes(tr.total_bytes as i64),
            tr.completed_parts,
            tr.total_parts
        )
    } else if tr.total_bytes > 0 {
        format!(
            "{} / {} ({pct}%)",
            format_bytes(tr.completed_bytes as i64),
            format_bytes(tr.total_bytes as i64)
        )
    } else {
        "In progress...".to_string()
    };

    ui.add(
        egui::ProgressBar::new(frac)
            .text(progress_text)
            .desired_width(ui.available_width())
            .animate(false),
    );
}

fn render_recent_transfer_row(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    rec: &RecentTransferSummary,
) {
    let palette = state.palette();
    let (arrow, tone) = match rec.direction {
        TransferDirection::Upload => ("⬆ Uploaded", Tone::Info),
        TransferDirection::Download => ("⬇ Downloaded", Tone::Success),
    };
    let (leaf, parent_rel) = split_leaf_and_parent(&rec.rel_path);

    ui.horizontal(|ui| {
        status_pill(ui, palette, tone, arrow);
        ui.vertical(|ui| {
            ui.add(
                egui::Label::new(egui::RichText::new(bidi_display(leaf).as_ref()).strong())
                    .truncate(),
            );
            let mut meta_parts = Vec::new();
            if let Some(dir_rel) = parent_rel {
                meta_parts.push(bidi_display(dir_rel).into_owned());
            }
            if let Some(sz) = rec.size_bytes {
                meta_parts.push(format_bytes(sz as i64));
            }
            meta_parts.push(format_friendly_timestamp(&rec.completed_at));
            ui.label(
                egui::RichText::new(meta_parts.join(" • "))
                    .color(palette.text_muted)
                    .small(),
            );
        });

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if let Some(ref local_dir) = rec.local_dir_path {
                if ui
                    .small_button("Open Folder")
                    .on_hover_text(local_dir)
                    .clicked()
                {
                    if let Err(err) = open_url_on_host(local_dir, Some(state.paths.root())) {
                        state.banner = Some((true, format!("Could not open folder: {err}")));
                    }
                }
            }
        });
    });
}

pub fn render_update_available_callout(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    upd: &UpdateStatusDto,
) {
    let Some(ref rel) = upd.available_release else {
        return;
    };
    let palette = state.palette();
    let density = state.density();

    callout_frame(palette, density, Tone::Info).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.vertical(|ui| {
                status_pill(
                    ui,
                    palette,
                    Tone::Info,
                    format!("⬆ Update Available: v{}", rel.version),
                );
                ui.add_space(3.0);
                ui.label(
                    egui::RichText::new(format!(
                        "OpenBoxSync v{} is ready (currently running v{}, {}).",
                        rel.version,
                        upd.current_version,
                        format_bytes(rel.appimage_size as i64)
                    ))
                    .strong(),
                );
                if !rel.body_highlights.trim().is_empty() {
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(bidi_display(&rel.body_highlights).as_ref())
                            .color(palette.text_muted)
                            .small(),
                    );
                }
                if !upd.can_self_update_in_place {
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(if cfg!(windows) {
                            "Download the latest Windows release from Release Notes to update."
                        } else {
                            "In-place upgrade is available when running from a writable `.AppImage` file (or via `openboxsync update --appimage-path <FILE>`)."
                        })
                        .color(palette.text_muted)
                        .small(),
                    );
                }
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button("Skip This Version")
                    .on_hover_text("Hide notifications for this release until a newer version is published.")
                    .clicked()
                {
                    bridge.set_update_preferences(None, Some(Some(rel.version.clone())));
                }
                if !rel.html_url.trim().is_empty()
                    && ui
                        .button("Release Notes")
                        .on_hover_text(&rel.html_url)
                        .clicked()
                {
                    if let Err(err) = open_url_on_host(&rel.html_url, Some(state.paths.root())) {
                        state.banner =
                            Some((true, format!("Could not open release notes: {err}")));
                    }
                }
                let upgrade_lbl = if state.self_update_in_flight {
                    "Upgrading & Verifying..."
                } else {
                    "Upgrade & Restart"
                };
                if ui
                    .add_enabled(
                        upd.can_self_update_in_place && !state.self_update_in_flight,
                        primary_button(palette, upgrade_lbl),
                    )
                    .on_hover_text(if cfg!(windows) {
                        "Downloads the latest release, verifies its SHA-256 checksum, and restarts OpenBoxSync."
                    } else {
                        "Downloads the matching AppImage, verifies its SHA-256 checksum and ELF/AppImage header, swaps it atomically, and restarts OpenBoxSync."
                    })
                    .clicked()
                {
                    state.self_update_in_flight = true;
                    bridge.apply_self_update();
                }
            });
        });
    });
}

pub fn render_move_rejections_callout(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    notices: &[MoveRejectionNotice],
) {
    if notices.is_empty() {
        return;
    }
    let palette = state.palette();
    let density = state.density();

    callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format!(
                    "⚠ Box Kept {} Shared Item{} at Original Location",
                    notices.len(),
                    if notices.len() == 1 { "" } else { "s" }
                ))
                .color(palette.warning)
                .strong(),
            );
            if notices.len() > 1 {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("Dismiss All").clicked() {
                        bridge.dismiss_move_rejection(None);
                    }
                });
            }
        });
        ui.add_space(2.0);
        ui.label(
            "Box restricts moving collaborated or read-only items unless you have owner/co-owner permission on both folders. OpenBoxSync kept the shared item safely in place so collaborators do not lose access.",
        );

        for notice in notices.iter().take(6) {
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "{}  →  {}",
                            bidi_display(&notice.from_rel_path),
                            bidi_display(&notice.to_rel_path)
                        ))
                        .strong(),
                    );
                    let kind_label = if notice.item_type == "folder" {
                        "Shared folder"
                    } else {
                        "Shared file"
                    };
                    ui.label(
                        egui::RichText::new(format!(
                            "{kind_label} in '{}' • {}",
                            bidi_display(&notice.root_name),
                            format_friendly_timestamp(&notice.created_at)
                        ))
                        .color(palette.text_muted)
                        .small(),
                    );
                    if state.show_technical() && !notice.box_message.trim().is_empty() {
                        ui.label(
                            egui::RichText::new(format!("Box HTTP 403: {}", notice.box_message))
                                .color(palette.text_muted)
                                .small(),
                        );
                    }
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Dismiss").clicked() {
                        bridge.dismiss_move_rejection(Some(notice.activity_id));
                    }
                    if notice.item_type == "file" {
                        let copying = state
                            .move_copy_in_flight_ids
                            .contains(&notice.activity_id);
                        let copy_lbl = if copying {
                            "Creating Copy..."
                        } else {
                            "Keep a Separate Copy in Target Folder"
                        };
                        if ui
                            .add_enabled(!copying, primary_button(palette, copy_lbl))
                            .on_hover_text(
                                "Leaves the shared original untouched for collaborators and saves an independent personal copy in the destination folder.",
                            )
                            .clicked()
                        {
                            state.move_copy_in_flight_ids.insert(notice.activity_id);
                            bridge.copy_rejected_move_target(notice.activity_id);
                        }
                    }
                });
            });
        }
        if notices.len() > 6 {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(format!(
                    "+ {} more shared-item move notice(s) in Activity History",
                    notices.len() - 6
                ))
                .color(palette.text_muted)
                .small(),
            );
        }
    });
}

fn split_leaf_and_parent(rel_path: &str) -> (&str, Option<&str>) {
    let trimmed = rel_path.trim_matches('/');
    match trimmed.rsplit_once('/') {
        Some((parent, leaf)) if !parent.is_empty() && !leaf.is_empty() => (leaf, Some(parent)),
        _ => (trimmed, None),
    }
}

pub fn format_with_commas(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, ch) in s.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

pub(crate) fn overview_hero_summary(status: &DaemonStatus) -> (&'static str, &'static str, Tone) {
    let show_last_error = status.last_error.is_some() && status.active_transfers.is_empty();
    if !status.waiting_folders.is_empty()
        && status.phase == DaemonPhase::Idle
        && status.active_transfers.is_empty()
    {
        (
            "Some folders are waiting",
            "One or more folders need a connected drive or attention. Your other folders continue syncing normally.",
            Tone::Warning,
        )
    } else if status.phase == DaemonPhase::Idle
        && status.active_transfers.is_empty()
        && !show_last_error
    {
        if let Some(ref dh) = status.disk_health {
            let unacked_failing = dh.disks.iter().any(|d| {
                d.state == openboxsync_core::disk_health::DiskHealthState::Failing && !d.snoozed
            });
            let unacked_watch = dh.disks.iter().any(|d| {
                d.state == openboxsync_core::disk_health::DiskHealthState::Watch && !d.snoozed
            });
            if unacked_failing {
                return (
                    "Local disk is failing",
                    "Your files are up to date, but a local disk holding synced data or records shows failing health.",
                    Tone::Danger,
                );
            }
            if unacked_watch {
                return (
                    "Local disk health warning",
                    "Your files are up to date, but a local disk shows early warning signs.",
                    Tone::Warning,
                );
            }
            if dh.failing_count > 0 || dh.watch_count > 0 {
                return (
                    "Up to date (acknowledged disk warning)",
                    "Syncing is caught up, and an acknowledged disk warning remains open below.",
                    Tone::Warning,
                );
            }
        }
        friendly_status_summary(status.phase, status.active_transfers.len(), show_last_error)
    } else {
        friendly_status_summary(status.phase, status.active_transfers.len(), show_last_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{
        friendly_action_error, is_daemon_socket_down_error, is_daemon_still_working_error,
        is_daemon_timeout_error,
    };
    use openboxsync_core::ipc::IpcError;
    use openboxsync_core::startup::RecoveryIssue;
    use std::path::PathBuf;

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            pid: 1234,
            version: Some(openboxsync_core::APP_VERSION.to_string()),
            uptime_secs: 30,
            state_root: "/tmp/state".to_string(),
            phase: DaemonPhase::Idle,
            paused: false,
            headless_mode: false,
            system_mode: false,
            autostart_enabled: false,
            desktop_shortcut_enabled: false,
            badges_enabled: false,
            notification_mode: openboxsync_core::ipc::NotificationMode::default(),
            default_shared_link_access: openboxsync_core::sharing::SharedLinkAccess::default(),
            allowed_shared_link_access_levels: Vec::new(),
            auth_configured: true,
            auth_health: openboxsync_core::startup::AuthHealth::Healthy,
            watched_roots_count: 0,
            roots: Vec::new(),
            queue: openboxsync_core::ipc::QueueMetricsDto::default(),
            active_transfers: Vec::new(),
            recent_transfers: Vec::new(),
            active_operation: None,
            queued_operations: Vec::new(),
            queued_operations_total: 0,
            pending_conflicts: 0,
            rejected_uploads_count: 0,
            warnings: Vec::new(),
            recovery_issues: Vec::new(),
            circuit_breaker: None,
            waiting_folders: Vec::new(),
            circuit_breakers: Vec::new(),
            move_rejections: Vec::new(),
            update_status: None,
            transfer_settings: None,
            api_telemetry: None,
            alert_email: None,
            disk_health: None,
            max_upload_size_bytes: None,
            last_sync_at: None,
            last_error: None,
        }
    }

    #[test]
    fn test_overview_hero_warns_on_waiting_folders_and_gates_last_error_on_active_transfers() {
        let mut st = sample_status();
        let (title, _, tone) = overview_hero_summary(&st);
        assert_eq!(tone, Tone::Success);
        assert_eq!(title, "Everything is up to date");

        // Waiting folders during Idle show a Warning hero instead of falsely claiming up-to-date.
        st.waiting_folders.push(RecoveryIssue::SyncRootMissing {
            root_id: 7,
            path: PathBuf::from("/mnt/usb/Work"),
        });
        let (title, _, tone) = overview_hero_summary(&st);
        assert_eq!(tone, Tone::Warning);
        assert_eq!(title, "Some folders are waiting");

        // Active transfers override stale `last_error` so syncing shows Info rather than retrying.
        st.waiting_folders.clear();
        st.last_error = Some("previous transient network blip".to_string());
        let (_, _, idle_err_tone) = overview_hero_summary(&st);
        assert_eq!(idle_err_tone, Tone::Warning);

        st.active_transfers.push(ActiveTransferSummary {
            sync_root_id: 1,
            rel_path: "big.bin".to_string(),
            local_dir_path: Some("/tmp/box".to_string()),
            direction: TransferDirection::Upload,
            total_bytes: 100,
            completed_bytes: 50,
            completed_parts: 1,
            total_parts: 2,
            updated_at: "2026-04-06T12:00:00Z".to_string(),
        });
        let (sync_title, _, sync_tone) = overview_hero_summary(&st);
        assert_eq!(sync_tone, Tone::Info);
        assert_eq!(sync_title, "Syncing your files...");
    }

    #[test]
    fn test_ipc_timeout_vs_still_working_classification_and_friendly_messages() {
        let timeout_msg = IpcError::Timeout.to_string();
        let working_msg = IpcError::StillWorking.to_string();

        assert!(is_daemon_timeout_error(&timeout_msg));
        assert!(!is_daemon_still_working_error(&timeout_msg));
        assert!(!is_daemon_socket_down_error(&timeout_msg));

        assert!(is_daemon_still_working_error(&working_msg));
        assert!(!is_daemon_timeout_error(&working_msg));
        assert!(!is_daemon_socket_down_error(&working_msg));

        let friendly_working = friendly_action_error(None, &working_msg, false);
        assert!(is_daemon_still_working_error(&friendly_working));
        assert!(friendly_working.contains("background"));

        let friendly_timeout = friendly_action_error(None, &timeout_msg, false);
        assert!(friendly_timeout.contains("try again"));
    }

    #[test]
    fn test_overview_hero_surfaces_disk_health_warnings_and_acknowledgement() {
        use openboxsync_core::disk_health::{
            DiskBusKind, DiskHealthEntryDto, DiskHealthState, DiskHealthSummaryDto,
        };

        let make_disk = |state: DiskHealthState, acked: bool| DiskHealthEntryDto {
            disk_id: "disk-0123456789abcdef".to_string(),
            display_name: "TOSHIBA HDWD130".to_string(),
            bus_kind: DiskBusKind::Ata,
            is_ssd: Some(false),
            roles: vec!["Synced: data0".to_string()],
            state,
            state_label: state.display_label().to_string(),
            smart_available: true,
            bad_sectors: Some(690),
            bad_sectors_delta: Some(0),
            reallocated_sectors: Some(450),
            pending_sectors: Some(240),
            offline_uncorrectable: Some(0),
            media_errors: None,
            udma_crc_errors: Some(1),
            wear_used_pct: None,
            avail_spare_pct: None,
            spare_thresh_pct: None,
            fs_errors: 0,
            read_fault_files: 0,
            temperature_c: Some(43),
            power_on_hours: Some(55804),
            slowness_active: false,
            slowness_detail: None,
            reasons: Vec::new(),
            summary: "690 bad or waiting sectors".to_string(),
            incident_key: "disk_health:disk-0123456789abcdef".to_string(),
            acknowledged: acked,
            snoozed: acked,
            last_checked_at: "2026-12-26T00:00:00Z".to_string(),
        };

        let mut st = sample_status();
        st.disk_health = Some(DiskHealthSummaryDto {
            disks: vec![make_disk(DiskHealthState::Failing, false)],
            monitored_count: 1,
            worst_state: Some(DiskHealthState::Failing),
            failing_count: 1,
            watch_count: 0,
            unavailable_count: 0,
            healthy_count: 0,
            unacknowledged_trouble_count: 1,
            last_checked_at: Some("2026-12-26T00:00:00Z".to_string()),
        });
        let (title, _, tone) = overview_hero_summary(&st);
        assert_eq!(tone, Tone::Danger);
        assert_eq!(title, "Local disk is failing");

        // Acknowledging clears Danger back to Warning, never green "Everything is up to date".
        st.disk_health = Some(DiskHealthSummaryDto {
            disks: vec![make_disk(DiskHealthState::Failing, true)],
            monitored_count: 1,
            worst_state: Some(DiskHealthState::Failing),
            failing_count: 1,
            watch_count: 0,
            unavailable_count: 0,
            healthy_count: 0,
            unacknowledged_trouble_count: 0,
            last_checked_at: Some("2026-12-26T00:00:00Z".to_string()),
        });
        let (title, _, tone) = overview_hero_summary(&st);
        assert_eq!(tone, Tone::Warning);
        assert!(title.contains("acknowledged"));

        // Healthy disk restores green Success hero.
        st.disk_health = Some(DiskHealthSummaryDto {
            disks: vec![make_disk(DiskHealthState::Healthy, false)],
            monitored_count: 1,
            worst_state: Some(DiskHealthState::Healthy),
            failing_count: 0,
            watch_count: 0,
            unavailable_count: 0,
            healthy_count: 1,
            unacknowledged_trouble_count: 0,
            last_checked_at: Some("2026-12-26T00:00:00Z".to_string()),
        });
        let (title, _, tone) = overview_hero_summary(&st);
        assert_eq!(tone, Tone::Success);
        assert_eq!(title, "Everything is up to date");
    }
}
