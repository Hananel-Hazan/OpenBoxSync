//! Searchable & filterable Activity & Errors dashboard view.
//!
//! Backed by bounded SQLite `activity_log`, `rejected_uploads`, and open `alert_incidents`
//! via `IpcRequest::QueryActivityHistory`, with 1-click targeted **Retry Failed Items**
//! (`IpcRequest::RetryFailedItems`) that never triggers a full-root recrawl.

use crate::fonts::bidi_cached;
use crate::ipc_bridge::IpcBridge;
use crate::state::{format_bytes, UiAppState};
use crate::theme::{
    callout_frame, card_frame, format_friendly_timestamp, muted_text, primary_button,
    section_title, status_pill, throttled_activity_indicator, Tone,
};
use openboxsync_core::db::{ActivityHistoryFilter, ActivityHistorySource, ActivityLevel};
use openboxsync_core::ipc::CircuitBreakerReport;

pub fn render_activity_history_card(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
    let show_tech = state.show_technical();
    let daemon_connected = state.daemon_status.is_some();

    // Auto-load once when the user opens Activity & Errors.
    if !state.activity_dashboard_ui.loaded_once && !state.activity_dashboard_ui.loading {
        state.activity_dashboard_ui.loading = true;
        let filter = state.activity_dashboard_ui.filter;
        let search_trimmed = state.activity_dashboard_ui.search.trim().to_string();
        state.activity_dashboard_ui.last_queried_filter = filter;
        state.activity_dashboard_ui.last_queried_search = search_trimmed.clone();
        bridge.query_activity_history(
            filter,
            (!search_trimmed.is_empty()).then_some(search_trimmed),
            250,
        );
    }

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        let retryable_count = state
            .activity_dashboard_ui
            .snapshot
            .as_ref()
            .map_or(0, |s| s.retryable_failed_count);

        ui.horizontal_wrapped(|ui| {
            section_title(ui, density, "Activity & Errors");
            if state.activity_dashboard_ui.loading || state.activity_dashboard_ui.retrying {
                throttled_activity_indicator(ui, palette);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("↻ Refresh").clicked() {
                    state.activity_dashboard_ui.loading = true;
                    let filter = state.activity_dashboard_ui.filter;
                    let q = state.activity_dashboard_ui.search.trim().to_string();
                    state.activity_dashboard_ui.last_queried_filter = filter;
                    state.activity_dashboard_ui.last_queried_search = q.clone();
                    bridge.query_activity_history(filter, (!q.is_empty()).then_some(q), 250);
                    bridge.refresh_activity();
                }

                if retryable_count > 0 {
                    let retry_lbl = format!("↻ Retry Failed Items ({retryable_count})");
                    if ui
                        .add_enabled(
                            daemon_connected && !state.activity_dashboard_ui.retrying,
                            primary_button(palette, &retry_lbl),
                        )
                        .on_hover_text(
                            "Retries only the failed or rejected items without scanning entire folders.",
                        )
                        .clicked()
                    {
                        state.activity_dashboard_ui.retrying = true;
                        state.activity_dashboard_ui.feedback = None;
                        bridge.retry_failed_items(None, Vec::new());
                    }
                }
            });
        });

        if let Some((ok, ref msg)) = state.activity_dashboard_ui.feedback.clone() {
            ui.add_space(4.0);
            let tone = if ok { Tone::Success } else { Tone::Danger };
            callout_frame(palette, density, tone).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(msg);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("✕").clicked() {
                            state.activity_dashboard_ui.feedback = None;
                        }
                    });
                });
            });
        }

        ui.add_space(density.row_gap());

        // Filter pills with counts + search box
        let (c_all, c_up, c_down, c_err, c_skip) = state
            .activity_dashboard_ui
            .snapshot
            .as_ref()
            .map(|s| {
                (
                    s.counts_all,
                    s.counts_uploads,
                    s.counts_downloads,
                    s.counts_errors,
                    s.counts_skipped,
                )
            })
            .unwrap_or((0, 0, 0, 0, 0));

        let mut query_needed = false;
        ui.horizontal_wrapped(|ui| {
            let filters = [
                (ActivityHistoryFilter::All, format!("All ({c_all})")),
                (ActivityHistoryFilter::Uploads, format!("Uploads ({c_up})")),
                (
                    ActivityHistoryFilter::Downloads,
                    format!("Downloads ({c_down})"),
                ),
                (ActivityHistoryFilter::Errors, format!("Errors ({c_err})")),
                (
                    ActivityHistoryFilter::Skipped,
                    format!("Skipped ({c_skip})"),
                ),
            ];
            for (f, label) in filters {
                if ui
                    .selectable_value(&mut state.activity_dashboard_ui.filter, f, label)
                    .changed()
                {
                    query_needed = true;
                }
            }

            let search_resp = ui.add(
                egui::TextEdit::singleline(&mut state.activity_dashboard_ui.search)
                    .hint_text("🔍 Search activity, files, errors...")
                    .desired_width(220.0),
            );
            if search_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                query_needed = true;
            }
            if ui.small_button("Search").clicked() {
                query_needed = true;
            }
            if !state.activity_dashboard_ui.search.is_empty() && ui.small_button("Clear").clicked()
            {
                state.activity_dashboard_ui.search.clear();
                query_needed = true;
            }
        });

        let cur_search_trimmed = state.activity_dashboard_ui.search.trim().to_string();
        if query_needed
            || state.activity_dashboard_ui.filter
                != state.activity_dashboard_ui.last_queried_filter
            || (cur_search_trimmed.is_empty()
                && !state.activity_dashboard_ui.last_queried_search.is_empty())
        {
            state.activity_dashboard_ui.loading = true;
            state.activity_dashboard_ui.last_queried_filter = state.activity_dashboard_ui.filter;
            state.activity_dashboard_ui.last_queried_search = cur_search_trimmed.clone();
            bridge.query_activity_history(
                state.activity_dashboard_ui.filter,
                (!cur_search_trimmed.is_empty()).then_some(cur_search_trimmed),
                250,
            );
        }

        ui.add_space(density.row_gap());
        ui.separator();
        ui.add_space(4.0);

        let items = state
            .activity_dashboard_ui
            .snapshot
            .as_ref()
            .map(|s| s.items.clone())
            .unwrap_or_default();

        if items.is_empty() {
            let empty_msg = if state.activity_dashboard_ui.loading {
                "Loading activity history..."
            } else if !state.activity_dashboard_ui.search.trim().is_empty()
                || state.activity_dashboard_ui.filter != ActivityHistoryFilter::All
            {
                "No activity entries match your current filter or search."
            } else {
                "No activity recorded yet."
            };
            muted_text(ui, palette, empty_msg);
            return;
        }

        let max_h = (ui.available_height() - 20.0).clamp(200.0, 380.0);
        let row_h = (ui.text_style_height(&egui::TextStyle::Body) + 10.0).max(26.0);
        let mut toggled_detail_id: Option<i64> = None;
        let mut retry_single: Option<(i64, String)> = None;
        let selected_detail_id = state.selected_activity_detail_id;

        egui::ScrollArea::vertical()
            .id_salt("activity_dashboard_inner_scroll")
            .max_height(max_h)
            .auto_shrink([false, false])
            .show_rows(ui, row_h, items.len(), |ui, row_range| {
                for item in &items[row_range] {
                    let (badge_lbl, tone) = match item.source {
                        ActivityHistorySource::RejectedUpload => ("Failed Upload", Tone::Danger),
                        ActivityHistorySource::AlertIncident => match item.level {
                            ActivityLevel::Error => ("Alert", Tone::Danger),
                            _ => ("Alert Warn", Tone::Warning),
                        },
                        ActivityHistorySource::ActivityLog => match item.level {
                            ActivityLevel::Debug => ("Debug", Tone::Neutral),
                            ActivityLevel::Info => {
                                (friendly_category(&item.category, show_tech), Tone::Info)
                            }
                            ActivityLevel::Warn => ("Warning", Tone::Warning),
                            ActivityLevel::Error => ("Error", Tone::Danger),
                        },
                    };

                    // Preserve circuit-breaker / technical details lookup via existing `state.activity`.
                    let activity_row_id = item
                        .source_id
                        .strip_prefix("activity:")
                        .and_then(|n| n.parse::<i64>().ok());
                    let has_details = activity_row_id.is_some_and(|aid| {
                        state.activity.iter().any(|e| {
                            e.id == aid
                                && e.details_json.is_some()
                                && (e.category == "circuit_breaker" || show_tech)
                        })
                    });

                    ui.horizontal(|ui| {
                        status_pill(ui, palette, tone, badge_lbl);
                        if let Some(ref rname) = item.root_name {
                            ui.label(
                                egui::RichText::new(format!("[{}]", bidi_cached(rname).as_ref()))
                                    .color(palette.text_muted)
                                    .small(),
                            );
                        }
                        if item.retryable && daemon_connected {
                            if let (Some(rid), Some(ref rp)) = (item.sync_root_id, &item.rel_path) {
                                if ui
                                    .add_enabled(
                                        !state.activity_dashboard_ui.retrying,
                                        egui::Button::new("Retry").small(),
                                    )
                                    .clicked()
                                {
                                    retry_single = Some((rid, rp.clone()));
                                }
                            }
                        }
                        if has_details {
                            if let Some(aid) = activity_row_id {
                                let is_sel = selected_detail_id == Some(aid);
                                if ui
                                    .small_button(if is_sel { "Hide" } else { "Details" })
                                    .clicked()
                                {
                                    toggled_detail_id = Some(aid);
                                }
                            }
                        }

                        let display_text = match item.rel_path.as_deref() {
                            Some(rp) if !item.message.contains(rp) => {
                                format!("{rp}: {}", item.message)
                            }
                            _ => item.message.clone(),
                        };
                        let msg_cached = bidi_cached(&display_text);
                        ui.add(egui::Label::new(msg_cached.as_ref()).truncate())
                            .on_hover_text(msg_cached.as_ref());

                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                let time_display = if show_tech {
                                    item.timestamp.clone()
                                } else {
                                    format_friendly_timestamp(&item.timestamp)
                                };
                                ui.label(
                                    egui::RichText::new(time_display)
                                        .color(palette.text_muted)
                                        .small(),
                                )
                                .on_hover_text(&item.timestamp);
                            },
                        );
                    });
                }
            });

        if let Some((rid, rel_path)) = retry_single {
            state.activity_dashboard_ui.retrying = true;
            state.activity_dashboard_ui.feedback = None;
            bridge.retry_failed_items(Some(rid), vec![rel_path]);
        }

        if let Some(tid) = toggled_detail_id {
            state.selected_activity_detail_id =
                if state.selected_activity_detail_id == Some(tid) {
                    None
                } else {
                    Some(tid)
                };
        }

        if let Some(detail_entry) = state
            .selected_activity_detail_id
            .and_then(|id| state.activity.iter().find(|e| e.id == id))
            .cloned()
        {
            if let Some(ref details) = detail_entry.details_json {
                ui.add_space(6.0);
                callout_frame(palette, density, Tone::Neutral).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.strong(bidi_cached(&detail_entry.message).as_ref());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.small_button("Close Details").clicked() {
                                state.selected_activity_detail_id = None;
                            }
                        });
                    });
                    if let Ok(cb) = serde_json::from_str::<CircuitBreakerReport>(details) {
                        for grp in cb.folder_summaries.iter().take(15) {
                            ui.label(
                                egui::RichText::new(format!(
                                    "• {} — {} files ({})",
                                    bidi_cached(&grp.folder_path),
                                    grp.file_count,
                                    format_bytes(grp.total_bytes as i64)
                                ))
                                .small(),
                            );
                        }
                        if !cb.sample_paths.is_empty() {
                            ui.add_space(4.0);
                            for p in cb.sample_paths.iter().take(15) {
                                ui.label(
                                    egui::RichText::new(format!("  - {}", bidi_cached(p)))
                                        .color(palette.text_muted)
                                        .small(),
                                );
                            }
                        }
                    } else if let Ok(paths) = serde_json::from_str::<Vec<String>>(details) {
                        for p in paths.iter().take(30) {
                            ui.label(
                                egui::RichText::new(format!("• {}", bidi_cached(p)))
                                    .color(palette.text_muted)
                                    .small(),
                            );
                        }
                    } else if show_tech {
                        ui.monospace(details);
                    }
                });
            }
        }
    });
}

fn friendly_category(category: &str, show_tech: bool) -> &str {
    if show_tech {
        return category;
    }
    match category {
        "file_uploaded" | "upload" => "⬆ Uploaded",
        "file_downloaded" | "download" | "restore_local" => "⬇ Downloaded",
        "upload_skipped_local" | "scan_skipped_unreadable" => "⊘ Skipped",
        "sync" => "Sync",
        "folder_adopted" | "adoption" => "Folder Link",
        "recovery" | "startup" | "startup_recovery" => "Safety",
        "auth" => "Account",
        "fuse" | "hydration" | "make_online_only" => "Online-Only",
        "config_snapshot_imported" => "Profile",
        "retry_failed_items_queued" => "Retry",
        _ => "Info",
    }
}
