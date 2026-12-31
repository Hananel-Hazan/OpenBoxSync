use crate::ipc_bridge::IpcBridge;
use crate::state::{AlertTransportUiTab, UiAppState};
use crate::theme::{
    callout_frame, card_frame, header_row_with_actions, muted_text, primary_button, section_title,
    status_pill, throttled_activity_indicator, Tone,
};
use openboxsync_core::alerts::{
    format_duration_brief, HttpEmailProvider, ReportWeekday, SmtpProviderPreset, SmtpSecurityMode,
};

/// Renders the **Settings → Error Email Alerts** card (Box-independent SMTP / HTTPS Email API /
/// local sendmail configuration, 6-digit verification challenge, test alert, and active incident
/// snooze controls).
pub fn render_settings_alert_email_card(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
) {
    ensure_alert_email_loaded(state, bridge, true);
    let palette = state.palette();
    let density = state.density();

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.vertical(|ui| {
                section_title(ui, density, "Error Email Alerts & Daily Reminders");
                muted_text(
                    ui,
                    palette,
                    "Get emailed when sync hits a lasting problem (like expired sign-in, missing drives, or overdue backups), with one daily reminder until fixed. Uses your own mail provider so alerts still work even if Box is down.",
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                render_alert_status_pill(ui, state);
            });
        });

        ui.add_space(density.row_gap());
        render_alert_config_form(ui, state, bridge, "settings");
        render_active_incidents_panel(ui, state, bridge);
    });
}

/// Renders an optional, clearly skippable **Error Email Alerts (Recommended)** card inside the
/// desktop Setup Wizard so desktop users can configure alerts right away or skip them cleanly.
pub fn render_setup_alert_email_optional_card(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
) {
    ensure_alert_email_loaded(state, bridge, false);
    let palette = state.palette();
    let density = state.density();

    card_frame(palette, density).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.vertical(|ui| {
                section_title(ui, density, "Error Email Alerts (Optional — Recommended)");
                muted_text(
                    ui,
                    palette,
                    "Optional on desktop: get an email if syncing ever stops or needs attention. You can skip this now and set it up anytime in Settings.",
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                render_alert_status_pill(ui, state);
                let toggle_label = if state.alert_email_ui.expanded_in_setup {
                    "Hide Email Setup"
                } else if state
                    .alert_email_ui
                    .status
                    .as_ref()
                    .is_some_and(|s| s.verified)
                {
                    "Edit Alert Email"
                } else {
                    "Set Up Alert Email (Optional)"
                };
                if ui.button(toggle_label).clicked() {
                    state.alert_email_ui.expanded_in_setup =
                        !state.alert_email_ui.expanded_in_setup;
                }
            });
        });

        if state.alert_email_ui.expanded_in_setup {
            ui.add_space(density.row_gap());
            ui.separator();
            ui.add_space(density.row_gap());
            render_alert_config_form(ui, state, bridge, "setup");
        }
    });
}

fn ensure_alert_email_loaded(state: &mut UiAppState, bridge: &IpcBridge, load_incidents: bool) {
    if !state.alert_email_ui.loaded_once && !state.alert_email_ui.loading {
        state.alert_email_ui.loading = true;
        bridge.refresh_alert_email_status();
        if load_incidents {
            bridge.list_alert_incidents(false, 50);
        }
    }
}

fn render_alert_status_pill(ui: &mut egui::Ui, state: &UiAppState) {
    let palette = state.palette();
    match state.alert_email_ui.status.as_ref() {
        Some(st) if st.enabled && st.verified => {
            status_pill(ui, palette, Tone::Success, "✔ Verified & Active");
        }
        Some(st) if st.configured && !st.enabled => {
            status_pill(ui, palette, Tone::Neutral, "Paused");
        }
        Some(st) if st.configured => {
            status_pill(ui, palette, Tone::Warning, "⚠ Verification Needed");
        }
        _ => {
            status_pill(ui, palette, Tone::Neutral, "Not Configured");
        }
    }
}

fn render_alert_config_form(
    ui: &mut egui::Ui,
    state: &mut UiAppState,
    bridge: &IpcBridge,
    id_prefix: &str,
) {
    let palette = state.palette();
    let density = state.density();
    let busy = state.alert_email_ui.busy;

    if let Some((ok, ref msg)) = state.alert_email_ui.feedback {
        let tone = if ok { Tone::Success } else { Tone::Danger };
        callout_frame(palette, density, tone).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(msg);
        });
        ui.add_space(density.row_gap());
    }

    if let Some(ref st) = state.alert_email_ui.status {
        if st.headless_verification_required && !(st.enabled && st.verified) {
            callout_frame(palette, density, Tone::Warning).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label("Headless/server mode requires a verified alert email so unattended errors never go unnoticed.");
            });
            ui.add_space(density.row_gap());
        }
    }

    ui.checkbox(
        &mut state.alert_email_ui.enabled,
        "Enable error alert emails and daily reminders",
    );
    ui.add_space(4.0);

    // Transport selector
    ui.horizontal_wrapped(|ui| {
        ui.strong("Mail Delivery Method:");
        for (tab, label) in [
            (AlertTransportUiTab::Smtp, "SMTP (Gmail / Outlook / Custom)"),
            (AlertTransportUiTab::HttpApi, "HTTPS Email API (Port 443)"),
            (
                AlertTransportUiTab::Sendmail,
                "Local Mailer (sendmail / msmtp)",
            ),
        ] {
            let selected = state.alert_email_ui.transport_tab == tab;
            if ui.selectable_label(selected, label).clicked() {
                state.alert_email_ui.transport_tab = tab;
            }
        }
    });
    ui.add_space(density.row_gap());

    egui::Grid::new(format!("{id_prefix}_alert_email_common_grid"))
        .num_columns(2)
        .spacing([14.0, density.row_gap()])
        .show(ui, |ui| {
            ui.strong("Recipient Email(s)");
            ui.add(
                egui::TextEdit::singleline(&mut state.alert_email_ui.recipients_input)
                    .hint_text("you@example.com (comma-separated for multiple admins)")
                    .desired_width(360.0),
            );
            ui.end_row();

            ui.strong("Sender (From) Email");
            ui.add(
                egui::TextEdit::singleline(&mut state.alert_email_ui.from_address_input)
                    .hint_text("alerts@example.com (defaults to SMTP username or recipient)")
                    .desired_width(360.0),
            );
            ui.end_row();
        });

    ui.add_space(density.row_gap());

    match state.alert_email_ui.transport_tab {
        AlertTransportUiTab::Smtp => {
            ui.horizontal_wrapped(|ui| {
                ui.strong("Quick Preset:");
                for preset in SmtpProviderPreset::ALL {
                    let sel = state.alert_email_ui.smtp_preset == preset;
                    if ui.selectable_label(sel, preset.label()).clicked() {
                        state.alert_email_ui.apply_smtp_preset(preset);
                    }
                }
            });
            ui.add_space(4.0);
            muted_text(ui, palette, state.alert_email_ui.smtp_preset.setup_hint());
            ui.add_space(density.row_gap());

            let has_saved_secret = state.alert_email_ui.status.as_ref().is_some_and(|s| {
                s.has_stored_secret && s.transport_kind.as_deref() == Some("smtp")
            });

            egui::Grid::new(format!("{id_prefix}_alert_smtp_grid"))
                .num_columns(2)
                .spacing([14.0, density.row_gap()])
                .show(ui, |ui| {
                    ui.strong("SMTP Server & Port");
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut state.alert_email_ui.smtp_host)
                                .hint_text("smtp.gmail.com")
                                .desired_width(240.0),
                        );
                        ui.label(":");
                        ui.add(
                            egui::TextEdit::singleline(&mut state.alert_email_ui.smtp_port)
                                .hint_text("465")
                                .desired_width(64.0),
                        );
                    });
                    ui.end_row();

                    ui.strong("Security");
                    ui.horizontal_wrapped(|ui| {
                        for mode in [
                            SmtpSecurityMode::ImplicitTls,
                            SmtpSecurityMode::StartTls,
                            SmtpSecurityMode::Plain,
                        ] {
                            let sel = state.alert_email_ui.smtp_security == mode;
                            if ui.selectable_label(sel, mode.label()).clicked() {
                                state.alert_email_ui.smtp_security = mode;
                            }
                        }
                    });
                    ui.end_row();

                    ui.strong("SMTP Username");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.alert_email_ui.smtp_username)
                            .hint_text("Leave blank for unauthenticated local relay")
                            .desired_width(320.0),
                    );
                    ui.end_row();

                    ui.strong("Password / App Password");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.alert_email_ui.smtp_password)
                            .password(true)
                            .hint_text(if has_saved_secret {
                                "Saved securely (leave blank to keep existing)"
                            } else {
                                "16-char App Password or SMTP password"
                            })
                            .desired_width(320.0),
                    );
                    ui.end_row();
                });
        }
        AlertTransportUiTab::HttpApi => {
            muted_text(
                ui,
                palette,
                "Recommended on servers, cloud VMs, HPC clusters, and campus networks where outbound SMTP is blocked or filtered. Uses standard HTTPS port 443 (Resend offers a free tier with zero domain setup using onboarding@resend.dev to your signup email; Brevo offers 300/day free).",
            );
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.strong("Provider:");
                for prov in HttpEmailProvider::ALL {
                    let sel = state.alert_email_ui.http_provider == prov;
                    if ui.selectable_label(sel, prov.label()).clicked() {
                        state.alert_email_ui.http_provider = prov;
                    }
                }
            });
            ui.add_space(density.row_gap());

            let has_saved_key = state.alert_email_ui.status.as_ref().is_some_and(|s| {
                s.has_stored_secret && s.transport_kind.as_deref() == Some("http_api")
            });
            let url_hint = state
                .alert_email_ui
                .http_provider
                .default_endpoint_url()
                .unwrap_or("https://api.example.com/v1/messages");

            egui::Grid::new(format!("{id_prefix}_alert_http_grid"))
                .num_columns(2)
                .spacing([14.0, density.row_gap()])
                .show(ui, |ui| {
                    ui.strong("API Endpoint URL");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.alert_email_ui.http_endpoint_url)
                            .hint_text(url_hint)
                            .desired_width(360.0),
                    );
                    ui.end_row();

                    ui.strong("API Key / Token");
                    ui.add(
                        egui::TextEdit::singleline(&mut state.alert_email_ui.http_api_key)
                            .password(true)
                            .hint_text(if has_saved_key {
                                "Saved securely (leave blank to keep existing)"
                            } else {
                                "Paste provider API key"
                            })
                            .desired_width(360.0),
                    );
                    ui.end_row();

                    if state.alert_email_ui.http_provider == HttpEmailProvider::GenericWebhook {
                        ui.strong("Custom Header (Optional)");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut state.alert_email_ui.http_auth_header_name,
                                )
                                .hint_text("X-Webhook-Secret")
                                .desired_width(150.0),
                            );
                            ui.add(
                                egui::TextEdit::singleline(
                                    &mut state.alert_email_ui.http_auth_header_value,
                                )
                                .password(true)
                                .hint_text("Header secret value")
                                .desired_width(200.0),
                            );
                        });
                        ui.end_row();
                    }
                });
        }
        AlertTransportUiTab::Sendmail => {
            muted_text(
                ui,
                palette,
                "Uses the Linux host's local `sendmail` or `msmtp` binary directly (zero passwords stored in OpenBoxSync). Note: hardened `--system` backup services (`ProtectSystem=strict`) block Postfix's mail spool — use HTTPS Email API or SMTP Local Relay (`127.0.0.1:25`) on `--system` servers.",
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.strong("Mailer Binary (Optional):");
                ui.add(
                    egui::TextEdit::singleline(&mut state.alert_email_ui.sendmail_binary_path)
                        .hint_text("Leave blank to auto-detect /usr/sbin/sendmail or msmtp")
                        .desired_width(340.0),
                );
            });
        }
    }

    ui.add_space(density.row_gap());

    // Cadence & resolved emails
    ui.horizontal_wrapped(|ui| {
        ui.strong("Repeat Reminder Every:");
        ui.add(
            egui::TextEdit::singleline(&mut state.alert_email_ui.reminder_hours_input)
                .desired_width(48.0),
        );
        ui.label("hours (default 24)");
        ui.add_space(10.0);
        ui.strong("Preferred Local Hour (0-23, optional):");
        ui.add(
            egui::TextEdit::singleline(&mut state.alert_email_ui.digest_hour_input)
                .hint_text("e.g. 8")
                .desired_width(56.0),
        );
    });
    ui.checkbox(
        &mut state.alert_email_ui.send_resolved_emails,
        "Send a short \"Resolved / All Clear\" email once problems are fixed",
    );

    ui.add_space(density.row_gap());
    ui.separator();
    ui.add_space(density.row_gap());

    ui.strong("Weekly Backup Status Report");
    muted_text(
        ui,
        palette,
        "Sends a weekly summary table for this machine (backed-up size, weekly growth, file counts, progress, and last activity). Defaults to Monday at 07:00 local time.",
    );
    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(
            &mut state.alert_email_ui.weekly_report_enabled,
            "Send weekly backup status report",
        );
        if state.alert_email_ui.weekly_report_enabled {
            ui.add_space(6.0);
            ui.label("Every:");
            egui::ComboBox::from_id_salt(format!("alert_weekly_day_{id_prefix}"))
                .selected_text(state.alert_email_ui.weekly_report_weekday.label())
                .width(108.0)
                .show_ui(ui, |ui| {
                    for &day in ReportWeekday::ALL {
                        ui.selectable_value(
                            &mut state.alert_email_ui.weekly_report_weekday,
                            day,
                            day.label(),
                        );
                    }
                });
            ui.label("at");
            ui.add(
                egui::TextEdit::singleline(&mut state.alert_email_ui.weekly_report_time_input)
                    .hint_text("07:00")
                    .desired_width(64.0),
            );
            ui.label("(local time)");
        }
    });

    let is_configured = state
        .alert_email_ui
        .status
        .as_ref()
        .is_some_and(|s| s.configured);
    let is_verified_for_report = state
        .alert_email_ui
        .status
        .as_ref()
        .is_some_and(|s| s.verified);
    if is_configured {
        if let Some(ref st) = state.alert_email_ui.status {
            let mut meta_parts = Vec::new();
            if let Some(ref next_at) = st.next_weekly_report_at {
                meta_parts.push(format!(
                    "Next scheduled: {}",
                    crate::theme::format_friendly_timestamp(next_at)
                ));
            }
            if let Some(ref last_at) = st.last_weekly_report_sent_at {
                meta_parts.push(format!(
                    "Last sent: {}",
                    crate::theme::format_friendly_timestamp(last_at)
                ));
            }
            if !meta_parts.is_empty() {
                muted_text(ui, palette, meta_parts.join("  •  "));
            }
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new("Save Weekly Schedule"))
                .on_hover_text(
                    "Updates only the weekly report day/time without requiring email re-verification.",
                )
                .clicked()
            {
                match state.alert_email_ui.build_weekly_report_schedule() {
                    Ok(sched) => {
                        state.alert_email_ui.busy = true;
                        state.alert_email_ui.feedback = None;
                        bridge.update_weekly_report_schedule(sched);
                    }
                    Err(err) => {
                        state.alert_email_ui.feedback = Some((false, err));
                    }
                }
            }
            if ui
                .add_enabled(
                    !busy && is_verified_for_report,
                    egui::Button::new("Send Status Report Now"),
                )
                .on_hover_text(
                    "Emails a fresh backup status report immediately without changing your weekly schedule.",
                )
                .clicked()
            {
                state.alert_email_ui.busy = true;
                state.alert_email_ui.feedback = None;
                bridge.send_backup_report_now();
            }
        });
    }

    ui.add_space(density.row_gap());

    // Action buttons
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(!busy, primary_button(palette, "Save & Send 6-Digit Code"))
            .clicked()
        {
            match state.alert_email_ui.build_configure_request() {
                Ok(req) => {
                    state.alert_email_ui.busy = true;
                    state.alert_email_ui.feedback = None;
                    bridge.configure_alert_email(req, true);
                }
                Err(err) => {
                    state.alert_email_ui.feedback = Some((false, err));
                }
            }
        }
        if ui
            .add_enabled(!busy, egui::Button::new("Save Without Sending"))
            .clicked()
        {
            match state.alert_email_ui.build_configure_request() {
                Ok(req) => {
                    state.alert_email_ui.busy = true;
                    state.alert_email_ui.feedback = None;
                    bridge.configure_alert_email(req, false);
                }
                Err(err) => {
                    state.alert_email_ui.feedback = Some((false, err));
                }
            }
        }
        let is_verified = state
            .alert_email_ui
            .status
            .as_ref()
            .is_some_and(|s| s.verified);
        if ui
            .add_enabled(!busy && is_verified, egui::Button::new("Send Test Email"))
            .clicked()
        {
            state.alert_email_ui.busy = true;
            state.alert_email_ui.feedback = None;
            bridge.send_test_alert_email();
        }
        if busy {
            throttled_activity_indicator(ui, palette);
            muted_text(ui, palette, "Working...");
        }
    });

    // Verification code entry strip (shown whenever configured and not yet fully verified)
    let needs_verify = state
        .alert_email_ui
        .status
        .as_ref()
        .is_some_and(|s| s.configured && !s.verified);
    if needs_verify {
        ui.add_space(density.row_gap());
        callout_frame(palette, density, Tone::Info).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.strong("Confirm Your Email Inbox");
            if let Some(ref st) = state.alert_email_ui.status {
                if !st.unverified_recipients.is_empty() {
                    muted_text(
                        ui,
                        palette,
                        format!(
                            "Waiting for 6-digit code confirmation for: {}",
                            st.unverified_recipients.join(", ")
                        ),
                    );
                }
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.alert_email_ui.verify_code_input)
                        .hint_text("6-digit code")
                        .desired_width(120.0),
                );
                if ui
                    .add_enabled(
                        !busy && !state.alert_email_ui.verify_code_input.trim().is_empty(),
                        primary_button(palette, "Verify Code"),
                    )
                    .clicked()
                {
                    let code = state.alert_email_ui.verify_code_input.trim().to_string();
                    state.alert_email_ui.busy = true;
                    state.alert_email_ui.feedback = None;
                    bridge.verify_alert_email_code(None, code);
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Resend Code"))
                    .clicked()
                {
                    state.alert_email_ui.busy = true;
                    state.alert_email_ui.feedback = None;
                    bridge.send_alert_verification_code(None);
                }
            });
        });
    }
}

fn render_active_incidents_panel(ui: &mut egui::Ui, state: &mut UiAppState, bridge: &IpcBridge) {
    let palette = state.palette();
    let density = state.density();
    let open_count = state
        .alert_email_ui
        .status
        .as_ref()
        .map(|s| s.open_incidents_count)
        .unwrap_or(state.alert_email_ui.incidents.len());

    if open_count == 0 && state.alert_email_ui.incidents.is_empty() {
        return;
    }

    ui.add_space(density.row_gap());
    ui.separator();
    ui.add_space(density.row_gap());

    ui.horizontal_wrapped(|ui| {
        ui.strong(format!("Active Error Incidents ({open_count})"));
        if ui.small_button("↻ Refresh").clicked() {
            bridge.list_alert_incidents(false, 50);
            bridge.refresh_alert_email_status();
        }
    });
    ui.add_space(4.0);

    let incidents = state.alert_email_ui.incidents.clone();
    if incidents.is_empty() {
        muted_text(ui, palette, "Click Refresh to inspect open incidents.");
        return;
    }

    for inc in incidents.iter().take(10) {
        let tone = if inc.snoozed {
            Tone::Neutral
        } else if inc.severity == openboxsync_core::alerts::AlertIncidentSeverity::Critical {
            Tone::Danger
        } else {
            Tone::Warning
        };
        callout_frame(palette, density, tone).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            header_row_with_actions(
                ui,
                265.0,
                |ui| {
                    ui.strong(&inc.title);
                    let is_acknowledged = inc.snoozed_until.as_deref()
                        == Some(openboxsync_core::alerts::ALERT_SNOOZE_UNTIL_CHANGED);
                    if is_acknowledged {
                        status_pill(ui, palette, Tone::Neutral, "Acknowledged");
                    } else if inc.snoozed {
                        status_pill(ui, palette, Tone::Neutral, "Snoozed");
                    }
                },
                |ui| {
                    let is_acknowledged = inc.snoozed_until.as_deref()
                        == Some(openboxsync_core::alerts::ALERT_SNOOZE_UNTIL_CHANGED);
                    if ui
                        .small_button("Snooze 7d")
                        .on_hover_text("Pause reminder emails for this issue for 7 days")
                        .clicked()
                    {
                        bridge.ack_alert_incident(inc.incident_key.clone(), 7 * 86_400);
                    }
                    if ui
                        .small_button("Snooze 24h")
                        .on_hover_text("Pause reminder emails for this issue for 24 hours")
                        .clicked()
                    {
                        bridge.ack_alert_incident(inc.incident_key.clone(), 86_400);
                    }
                    if ui
                        .add_enabled(!is_acknowledged, egui::Button::new("Acknowledge").small())
                        .on_hover_text(
                            "Acknowledge this issue until its details change (stops reminder emails while still listing it in weekly reports until resolved)",
                        )
                        .clicked()
                    {
                        bridge.acknowledge_alert_incident_until_changed(inc.incident_key.clone());
                    }
                },
            );
            ui.label(&inc.summary);
            if let Some(ref err) = inc.last_delivery_error {
                muted_text(ui, palette, format!("Last email error: {err}"));
            }
            if state.show_technical() {
                muted_text(
                    ui,
                    palette,
                    format!(
                        "Key: {} • Seen {}x • Reminder cadence: {}",
                        inc.incident_key,
                        inc.occurrence_count,
                        state
                            .alert_email_ui
                            .status
                            .as_ref()
                            .map(|s| format_duration_brief(s.reminder_interval_secs as i64))
                            .unwrap_or_else(|| "24h".to_string())
                    ),
                );
            }
        });
        ui.add_space(4.0);
    }
}
