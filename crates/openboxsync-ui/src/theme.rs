use openboxsync_core::db::SyncMode;
use openboxsync_core::ipc::DaemonPhase;
use openboxsync_core::paths::{write_file_atomic_0600, AppPaths};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const UI_PREFS_FILENAME: &str = "ui_prefs.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiTheme {
    #[default]
    Dark,
    Light,
}

impl UiTheme {
    pub fn toggled(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiDensity {
    Compact,
    #[default]
    Normal,
    Comfortable,
}

impl UiDensity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Compact => "Compact",
            Self::Normal => "Normal",
            Self::Comfortable => "Large / Comfortable",
        }
    }

    pub fn body_size(self) -> f32 {
        match self {
            Self::Compact => 13.0,
            Self::Normal => 14.5,
            Self::Comfortable => 16.5,
        }
    }

    pub fn heading_size(self) -> f32 {
        match self {
            Self::Compact => 18.5,
            Self::Normal => 21.5,
            Self::Comfortable => 24.5,
        }
    }

    pub fn section_title_size(self) -> f32 {
        match self {
            Self::Compact => 14.5,
            Self::Normal => 16.0,
            Self::Comfortable => 18.0,
        }
    }

    pub fn small_size(self) -> f32 {
        match self {
            Self::Compact => 11.5,
            Self::Normal => 12.5,
            Self::Comfortable => 14.0,
        }
    }

    pub fn card_margin(self) -> egui::Margin {
        match self {
            Self::Compact => egui::Margin::symmetric(11, 9),
            Self::Normal => egui::Margin::symmetric(15, 12),
            Self::Comfortable => egui::Margin::symmetric(18, 15),
        }
    }

    pub fn section_gap(self) -> f32 {
        match self {
            Self::Compact => 8.0,
            Self::Normal => 12.0,
            Self::Comfortable => 16.0,
        }
    }

    pub fn row_gap(self) -> f32 {
        match self {
            Self::Compact => 5.0,
            Self::Normal => 7.0,
            Self::Comfortable => 10.0,
        }
    }

    pub fn sidebar_width(self) -> f32 {
        match self {
            Self::Compact => 195.0,
            Self::Normal => 215.0,
            Self::Comfortable => 238.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UiPreferences {
    #[serde(default)]
    pub theme: UiTheme,
    #[serde(default)]
    pub density: UiDensity,
    #[serde(default)]
    pub show_technical_details: bool,
}

impl UiPreferences {
    pub fn file_path(paths: &AppPaths) -> PathBuf {
        paths.root().join(UI_PREFS_FILENAME)
    }

    /// Loads persisted UI preferences from `<state_root>/ui_prefs.json`, falling back cleanly
    /// to defaults if missing or malformed.
    pub fn load_from_paths(paths: &AppPaths) -> Self {
        let path = Self::file_path(paths);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    /// Persists UI preferences atomically (`0600`) inside `<state_root>/ui_prefs.json`.
    pub fn save_to_paths(&self, paths: &AppPaths) -> std::io::Result<()> {
        let path = Self::file_path(paths);
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        write_file_atomic_0600(&path, &bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Info,
    Success,
    Warning,
    Danger,
}

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub canvas_bg: egui::Color32,
    pub sidebar_bg: egui::Color32,
    pub header_bg: egui::Color32,
    pub card_bg: egui::Color32,
    pub card_subtle_bg: egui::Color32,
    pub card_border: egui::Color32,
    pub control_border: egui::Color32,
    pub text_primary: egui::Color32,
    pub text_muted: egui::Color32,
    pub accent: egui::Color32,
    pub accent_hover: egui::Color32,
    pub accent_soft: egui::Color32,
    pub accent_text: egui::Color32,
    pub primary_button_bg: egui::Color32,
    pub success: egui::Color32,
    pub success_soft: egui::Color32,
    pub warning: egui::Color32,
    pub warning_soft: egui::Color32,
    pub danger: egui::Color32,
    pub danger_soft: egui::Color32,
    pub danger_button_bg: egui::Color32,
    pub purple: egui::Color32,
    pub input_bg: egui::Color32,
    pub button_bg: egui::Color32,
    pub button_hover: egui::Color32,
    pub button_active: egui::Color32,
    pub nav_hover_bg: egui::Color32,
}

impl ThemePalette {
    pub fn for_theme(theme: UiTheme) -> Self {
        match theme {
            UiTheme::Dark => Self {
                canvas_bg: egui::Color32::from_rgb(17, 21, 28),
                sidebar_bg: egui::Color32::from_rgb(22, 27, 36),
                header_bg: egui::Color32::from_rgb(20, 24, 32),
                card_bg: egui::Color32::from_rgb(28, 34, 46),
                card_subtle_bg: egui::Color32::from_rgb(24, 29, 40),
                card_border: egui::Color32::from_rgb(44, 53, 69),
                control_border: egui::Color32::from_rgb(88, 104, 130),
                text_primary: egui::Color32::from_rgb(237, 242, 247),
                text_muted: egui::Color32::from_rgb(148, 163, 184),
                accent: egui::Color32::from_rgb(59, 130, 246),
                accent_hover: egui::Color32::from_rgb(29, 78, 216),
                accent_soft: egui::Color32::from_rgb(30, 52, 86),
                accent_text: egui::Color32::from_rgb(147, 197, 253),
                primary_button_bg: egui::Color32::from_rgb(37, 99, 235),
                success: egui::Color32::from_rgb(52, 211, 153),
                success_soft: egui::Color32::from_rgb(19, 46, 38),
                warning: egui::Color32::from_rgb(251, 191, 36),
                warning_soft: egui::Color32::from_rgb(51, 39, 19),
                danger: egui::Color32::from_rgb(248, 113, 113),
                danger_soft: egui::Color32::from_rgb(56, 25, 30),
                danger_button_bg: egui::Color32::from_rgb(185, 28, 28),
                purple: egui::Color32::from_rgb(192, 132, 252),
                input_bg: egui::Color32::from_rgb(18, 22, 30),
                button_bg: egui::Color32::from_rgb(38, 46, 61),
                button_hover: egui::Color32::from_rgb(49, 59, 78),
                button_active: egui::Color32::from_rgb(59, 71, 94),
                nav_hover_bg: egui::Color32::from_rgb(33, 40, 54),
            },
            UiTheme::Light => Self {
                canvas_bg: egui::Color32::from_rgb(244, 246, 250),
                sidebar_bg: egui::Color32::from_rgb(235, 239, 245),
                header_bg: egui::Color32::from_rgb(250, 251, 253),
                card_bg: egui::Color32::from_rgb(255, 255, 255),
                card_subtle_bg: egui::Color32::from_rgb(248, 250, 252),
                card_border: egui::Color32::from_rgb(218, 225, 235),
                control_border: egui::Color32::from_rgb(156, 170, 191),
                text_primary: egui::Color32::from_rgb(23, 31, 44),
                text_muted: egui::Color32::from_rgb(91, 103, 122),
                accent: egui::Color32::from_rgb(37, 99, 235),
                accent_hover: egui::Color32::from_rgb(29, 78, 216),
                accent_soft: egui::Color32::from_rgb(219, 234, 254),
                accent_text: egui::Color32::from_rgb(29, 78, 216),
                primary_button_bg: egui::Color32::from_rgb(37, 99, 235),
                success: egui::Color32::from_rgb(21, 128, 61),
                success_soft: egui::Color32::from_rgb(220, 252, 231),
                warning: egui::Color32::from_rgb(180, 83, 9),
                warning_soft: egui::Color32::from_rgb(254, 243, 199),
                danger: egui::Color32::from_rgb(185, 28, 28),
                danger_soft: egui::Color32::from_rgb(254, 226, 226),
                danger_button_bg: egui::Color32::from_rgb(185, 28, 28),
                purple: egui::Color32::from_rgb(124, 58, 237),
                input_bg: egui::Color32::from_rgb(255, 255, 255),
                button_bg: egui::Color32::from_rgb(236, 241, 248),
                button_hover: egui::Color32::from_rgb(223, 231, 242),
                button_active: egui::Color32::from_rgb(207, 218, 234),
                nav_hover_bg: egui::Color32::from_rgb(225, 231, 240),
            },
        }
    }

    pub fn tone_colors(self, tone: Tone) -> (egui::Color32, egui::Color32) {
        match tone {
            Tone::Neutral => (self.text_muted, self.card_subtle_bg),
            Tone::Info => (self.accent_text, self.accent_soft),
            Tone::Success => (self.success, self.success_soft),
            Tone::Warning => (self.warning, self.warning_soft),
            Tone::Danger => (self.danger, self.danger_soft),
        }
    }
}

/// Applies the user's chosen Light/Dark palette and Compact/Normal/Large typography & spacing
/// cleanly onto the `egui::Context`.
pub fn apply_preferences(ctx: &egui::Context, prefs: &UiPreferences) {
    let p = ThemePalette::for_theme(prefs.theme);
    let mut style = (*ctx.style()).clone();

    let mut visuals = match prefs.theme {
        UiTheme::Dark => egui::Visuals::dark(),
        UiTheme::Light => egui::Visuals::light(),
    };
    visuals.panel_fill = p.canvas_bg;
    visuals.window_fill = p.card_bg;
    visuals.window_stroke = egui::Stroke::new(1.0_f32, p.card_border);
    visuals.window_corner_radius = egui::CornerRadius::same(12);
    visuals.menu_corner_radius = egui::CornerRadius::same(10);
    visuals.faint_bg_color = p.card_subtle_bg;
    visuals.extreme_bg_color = p.input_bg;
    visuals.code_bg_color = p.card_subtle_bg;
    visuals.override_text_color = Some(p.text_primary);
    visuals.hyperlink_color = p.accent_text;
    visuals.warn_fg_color = p.warning;
    visuals.error_fg_color = p.danger;

    // Keep interactive widget corner radius <= 4 px so 14x14 checkboxes stay unmistakable
    // rounded squares rather than circular dots, and outline them with `control_border`.
    let btn_radius = egui::CornerRadius::same(4);
    visuals.widgets.noninteractive.bg_fill = p.card_bg;
    visuals.widgets.noninteractive.weak_bg_fill = p.card_subtle_bg;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, p.card_border);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = btn_radius;

    visuals.widgets.inactive.bg_fill = p.button_bg;
    visuals.widgets.inactive.weak_bg_fill = p.button_bg;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, p.control_border);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.inactive.corner_radius = btn_radius;

    visuals.widgets.hovered.bg_fill = p.button_hover;
    visuals.widgets.hovered.weak_bg_fill = p.button_hover;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, p.accent);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.2_f32, p.text_primary);
    visuals.widgets.hovered.corner_radius = btn_radius;

    visuals.widgets.active.bg_fill = p.button_active;
    visuals.widgets.active.weak_bg_fill = p.button_active;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.2_f32, p.accent);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.5_f32, p.text_primary);
    visuals.widgets.active.corner_radius = btn_radius;

    visuals.widgets.open.bg_fill = p.button_hover;
    visuals.widgets.open.weak_bg_fill = p.button_hover;
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0_f32, p.accent);
    visuals.widgets.open.fg_stroke = egui::Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.open.corner_radius = btn_radius;

    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = egui::Stroke::new(1.2_f32, p.accent);

    style.visuals = visuals;

    // Typography scaled cleanly to selected density
    let body = prefs.density.body_size();
    let heading = prefs.density.heading_size();
    let small = prefs.density.small_size();
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(body));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(body));
    style.text_styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::proportional(heading),
    );
    style
        .text_styles
        .insert(egui::TextStyle::Small, egui::FontId::proportional(small));
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        egui::FontId::monospace((body - 1.0).max(11.5)),
    );

    // Comfortable breathing room & clickable targets
    match prefs.density {
        UiDensity::Compact => {
            style.spacing.item_spacing = egui::vec2(7.0, 5.0);
            style.spacing.button_padding = egui::vec2(9.0, 4.0);
            style.spacing.interact_size.y = 24.0;
            style.spacing.window_margin = egui::Margin::same(12);
        }
        UiDensity::Normal => {
            style.spacing.item_spacing = egui::vec2(9.0, 7.0);
            style.spacing.button_padding = egui::vec2(12.0, 6.0);
            style.spacing.interact_size.y = 28.0;
            style.spacing.window_margin = egui::Margin::same(16);
        }
        UiDensity::Comfortable => {
            style.spacing.item_spacing = egui::vec2(12.0, 10.0);
            style.spacing.button_padding = egui::vec2(15.0, 8.0);
            style.spacing.interact_size.y = 34.0;
            style.spacing.window_margin = egui::Margin::same(20);
        }
    }

    let egui_theme = match prefs.theme {
        UiTheme::Dark => egui::Theme::Dark,
        UiTheme::Light => egui::Theme::Light,
    };
    ctx.set_theme(egui_theme);
    ctx.set_style_of(egui_theme, style);
}

/// Soft rounded content card container.
pub fn card_frame(palette: ThemePalette, density: UiDensity) -> egui::Frame {
    egui::Frame::NONE
        .fill(palette.card_bg)
        .stroke(egui::Stroke::new(1.0_f32, palette.card_border))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(density.card_margin())
}

/// Subtle tinted banner / callout box.
pub fn callout_frame(palette: ThemePalette, density: UiDensity, tone: Tone) -> egui::Frame {
    let (fg, bg) = palette.tone_colors(tone);
    let border = if tone == Tone::Neutral {
        palette.card_border
    } else {
        fg.linear_multiply(0.55)
    };
    let margin = match density {
        UiDensity::Compact => egui::Margin::symmetric(10, 8),
        UiDensity::Normal => egui::Margin::symmetric(14, 10),
        UiDensity::Comfortable => egui::Margin::symmetric(16, 12),
    };
    egui::Frame::NONE
        .fill(bg)
        .stroke(egui::Stroke::new(1.0_f32, border))
        .corner_radius(egui::CornerRadius::same(9))
        .inner_margin(margin)
}

/// Renders a compact, single-line rounded semantic status pill badge.
///
/// Allocates atomically using its measured single-line width (truncated with `…` only if wider
/// than the full container line) so `ui.horizontal_wrapped(...)` wraps the whole pill onto the
/// next line cleanly instead of squishing its text into a 1-character-wide vertical column.
pub fn status_pill(
    ui: &mut egui::Ui,
    palette: ThemePalette,
    tone: Tone,
    text: impl Into<String>,
) -> egui::Response {
    let (fg, bg) = palette.tone_colors(tone);
    let label_text = text.into();
    let pad = egui::vec2(9.0, 3.0);
    let container_width = ui.max_rect().width().max(ui.available_width());
    let max_inner_width = if container_width.is_finite() {
        (container_width - pad.x * 2.0).max(24.0)
    } else {
        f32::INFINITY
    };
    let widget_text: egui::WidgetText = egui::RichText::new(&label_text)
        .color(fg)
        .small()
        .strong()
        .into();
    let galley = widget_text.into_galley(
        ui,
        Some(egui::TextWrapMode::Truncate),
        max_inner_width,
        egui::TextStyle::Small,
    );
    let desired_size = egui::vec2(
        (galley.size().x + pad.x * 2.0).ceil(),
        (galley.size().y + pad.y * 2.0).ceil(),
    );
    let (rect, response) = ui.allocate_exact_size(desired_size, egui::Sense::hover());
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Label, ui.is_enabled(), label_text.clone())
    });
    if ui.is_rect_visible(rect) {
        ui.painter().rect(
            rect,
            egui::CornerRadius::same(12),
            bg,
            egui::Stroke::new(1.0_f32, fg.linear_multiply(0.45)),
            egui::StrokeKind::Inside,
        );
        let text_pos = egui::pos2(rect.left() + pad.x, rect.center().y - galley.size().y * 0.5);
        ui.painter().galley(text_pos, galley, fg);
    }
    response
}

/// Renders a card or callout header row with wrapping left-hand content (titles, pills, counts)
/// and right-aligned action buttons that never overlap left-hand items at narrow window widths.
///
/// When the available width comfortably fits both columns, right-side actions are allocated first
/// from the right edge and the remaining left-hand width wraps cleanly inside its own bounded box.
/// On very narrow widths, actions stack cleanly onto a second row below the left-hand content.
pub fn header_row_with_actions_ctx<C>(
    ui: &mut egui::Ui,
    estimated_actions_width: f32,
    ctx: &mut C,
    add_left: impl FnOnce(&mut egui::Ui, &mut C),
    add_right: impl FnOnce(&mut egui::Ui, &mut C),
) {
    const MIN_LEFT_COLUMN_WIDTH: f32 = 240.0;
    let total_w = ui.available_width();
    if total_w >= estimated_actions_width + MIN_LEFT_COLUMN_WIDTH {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
            add_right(ui, ctx);
            let left_w = ui.available_width().max(120.0);
            ui.allocate_ui_with_layout(
                egui::vec2(left_w, 0.0),
                egui::Layout::left_to_right(egui::Align::Center).with_main_wrap(true),
                |ui| add_left(ui, ctx),
            );
        });
    } else {
        ui.horizontal_wrapped(|ui| add_left(ui, ctx));
        ui.horizontal_wrapped(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                add_right(ui, ctx)
            });
        });
    }
}

/// Convenience wrapper around [`header_row_with_actions_ctx`] when left and right closures do not
/// need shared mutable context.
pub fn header_row_with_actions(
    ui: &mut egui::Ui,
    estimated_actions_width: f32,
    add_left: impl FnOnce(&mut egui::Ui),
    add_right: impl FnOnce(&mut egui::Ui),
) {
    let mut unit = ();
    header_row_with_actions_ctx(
        ui,
        estimated_actions_width,
        &mut unit,
        |ui, ()| add_left(ui),
        |ui, ()| add_right(ui),
    );
}

/// Primary accented call-to-action button.
pub fn primary_button(palette: ThemePalette, text: impl Into<String>) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(text.into())
            .color(egui::Color32::WHITE)
            .strong(),
    )
    .fill(palette.primary_button_bg)
    .stroke(egui::Stroke::new(1.0_f32, palette.accent_hover))
    .corner_radius(egui::CornerRadius::same(6))
}

/// Platform-appropriate tooltip when Online-Only virtual folders are unavailable on this host.
pub fn online_only_unavailable_hint() -> &'static str {
    if cfg!(windows) {
        "Online-Only requires Windows 10 (1709+) Cloud Files support on an NTFS drive."
    } else {
        "Online-Only requires Linux fuse3 (/dev/fuse and fusermount3)."
    }
}

/// Platform-appropriate readiness pill when Online-Only virtual folders are unavailable.
pub fn online_only_missing_pill() -> &'static str {
    if cfg!(windows) {
        "⚠ Online-Only Needs Cloud Files"
    } else {
        "⚠ Online-Only Needs fuse3"
    }
}

/// Platform-appropriate storage mode summary shown in Technical System Details.
pub fn storage_mode_label(is_portable: bool) -> &'static str {
    if cfg!(windows) {
        if is_portable {
            "Portable (next to openboxsync.exe)"
        } else {
            "Standard (%LOCALAPPDATA%\\OpenBoxSync)"
        }
    } else if is_portable {
        "Portable (.AppImage.home)"
    } else {
        "Standard (~/.local/share/openboxsync)"
    }
}

/// Renders a bold section heading inside a card.
pub fn section_title(ui: &mut egui::Ui, density: UiDensity, title: &str) {
    ui.label(
        egui::RichText::new(title)
            .size(density.section_title_size())
            .strong(),
    );
}

/// Renders muted helper text beneath a section title or control.
pub fn muted_text(ui: &mut egui::Ui, palette: ThemePalette, text: impl Into<String>) {
    ui.label(egui::RichText::new(text.into()).color(palette.text_muted));
}

/// Draws a crisp anti-aliased vector status dot (avoids font glyph fallback issues).
pub fn status_dot(ui: &mut egui::Ui, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter().circle_filled(rect.center(), 4.5, color);
    }
}

/// Full-width modern sidebar navigation button with active highlight and optional badge pill.
pub fn sidebar_nav_item(
    ui: &mut egui::Ui,
    palette: ThemePalette,
    density: UiDensity,
    icon: &str,
    label: &str,
    active: bool,
    badge: Option<(usize, Tone)>,
) -> egui::Response {
    let height = match density {
        UiDensity::Compact => 32.0,
        UiDensity::Normal => 38.0,
        UiDensity::Comfortable => 44.0,
    };
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());

    if ui.is_rect_visible(rect) {
        let bg = if active {
            palette.accent_soft
        } else if response.hovered() {
            palette.nav_hover_bg
        } else {
            egui::Color32::TRANSPARENT
        };
        let stroke = if active {
            egui::Stroke::new(1.0_f32, palette.accent.linear_multiply(0.55))
        } else {
            egui::Stroke::NONE
        };
        ui.painter().rect(
            rect,
            egui::CornerRadius::same(8),
            bg,
            stroke,
            egui::StrokeKind::Inside,
        );

        // Subtle left accent indicator bar when active
        if active {
            let bar = egui::Rect::from_min_max(
                egui::pos2(rect.left() + 3.0, rect.top() + 7.0),
                egui::pos2(rect.left() + 6.0, rect.bottom() - 7.0),
            );
            ui.painter()
                .rect_filled(bar, egui::CornerRadius::same(2), palette.accent);
        }

        let text_color = if active {
            palette.accent_text
        } else {
            palette.text_primary
        };
        let font = egui::FontId::proportional(density.body_size());
        let icon_pos = egui::pos2(rect.left() + 14.0, rect.center().y);
        ui.painter().text(
            icon_pos,
            egui::Align2::LEFT_CENTER,
            icon,
            font.clone(),
            text_color,
        );
        let label_pos = egui::pos2(rect.left() + 38.0, rect.center().y);
        ui.painter().text(
            label_pos,
            egui::Align2::LEFT_CENTER,
            label,
            font,
            text_color,
        );

        if let Some((badge_count, badge_tone)) = badge.filter(|(c, _)| *c > 0) {
            let (bfg, bbg) = palette.tone_colors(badge_tone);
            let badge_str = if badge_count > 99 {
                "99+".to_string()
            } else {
                badge_count.to_string()
            };
            let badge_font = egui::FontId::proportional(density.small_size());
            let galley = ui.painter().layout_no_wrap(badge_str, badge_font, bfg);
            let pad_x = 7.0;
            let pill_w = (galley.size().x + pad_x * 2.0).max(22.0);
            let pill_h = (galley.size().y + 4.0).max(18.0);
            let pill_rect = egui::Rect::from_center_size(
                egui::pos2(rect.right() - 10.0 - pill_w * 0.5, rect.center().y),
                egui::vec2(pill_w, pill_h),
            );
            ui.painter().rect(
                pill_rect,
                egui::CornerRadius::same(10),
                bbg,
                egui::Stroke::new(1.0_f32, bfg.linear_multiply(0.5)),
                egui::StrokeKind::Inside,
            );
            ui.painter().galley(
                egui::pos2(
                    pill_rect.center().x - galley.size().x * 0.5,
                    pill_rect.center().y - galley.size().y * 0.5,
                ),
                galley,
                bfg,
            );
        }
    }

    response
}

/// Repaint interval for [`throttled_activity_indicator`] (`333 ms` = 3 Hz, keeping active UI CPU
/// `< 2%` instead of `egui::Ui::spinner()`'s continuous 60+ FPS `request_repaint()` burn).
pub const ACTIVITY_INDICATOR_REPAINT_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(333);

/// Low-CPU stepped activity indicator replacing `ui.spinner()`.
///
/// Steps cleanly at 3 Hz (8 discrete positions) and schedules `request_repaint_after(333ms)` ONLY
/// while the window is focused and not minimized — never calling immediate 60-FPS `request_repaint()`.
pub fn throttled_activity_indicator(ui: &mut egui::Ui, palette: ThemePalette) -> egui::Response {
    let size = egui::Vec2::splat(15.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        let (time, should_animate) = ui.input(|i| {
            (
                i.time,
                i.focused && !i.viewport().minimized.unwrap_or(false),
            )
        });
        if should_animate {
            ui.ctx()
                .request_repaint_after(ACTIVITY_INDICATOR_REPAINT_INTERVAL);
        }
        let step = ((time * 3.0).floor() as i64).rem_euclid(8) as f32;
        let start_angle = step * std::f32::consts::FRAC_PI_4;
        let center = rect.center();
        let radius = rect.width().min(rect.height()) * 0.42;
        let painter = ui.painter();
        painter.circle_stroke(
            center,
            radius,
            egui::Stroke::new(1.8_f32, palette.card_border),
        );
        const ARC_SEGMENTS: usize = 7;
        let arc_span = std::f32::consts::PI * 0.65;
        let points: Vec<egui::Pos2> = (0..=ARC_SEGMENTS)
            .map(|k| {
                let frac = k as f32 / ARC_SEGMENTS as f32;
                let angle = start_angle + frac * arc_span;
                egui::pos2(
                    center.x + radius * angle.cos(),
                    center.y + radius * angle.sin(),
                )
            })
            .collect();
        painter.add(egui::Shape::line(
            points,
            egui::Stroke::new(2.0_f32, palette.accent),
        ));
    }
    response
}

/// Human-friendly name for each sync mode.
pub fn friendly_sync_mode_label(mode: SyncMode) -> &'static str {
    match mode {
        SyncMode::ActiveTwoWay => "Always Synced",
        SyncMode::LowFreqClone => "Daily Archive",
        SyncMode::OnlineOnly => "Online-Only (0 B)",
        SyncMode::BackupUploadOnly => "One-Way Backup",
    }
}

/// Short plain-English explanation of what a sync mode does.
pub fn friendly_sync_mode_tooltip(mode: SyncMode) -> &'static str {
    match mode {
        SyncMode::ActiveTwoWay => {
            "Keeps full copies on this computer and syncs changes automatically in real time."
        }
        SyncMode::LowFreqClone => {
            "Keeps full copies on this computer and downloads Box updates live, checking local edits once a day (great for large archives or external drives)."
        }
        SyncMode::OnlineOnly => {
            "Shows all your Box files without using disk space until you open them, then clears temporary files automatically when you're done."
        }
        SyncMode::BackupUploadOnly => {
            "Strictly one-way local -> Box backup: uploads local files to Box while never writing, renaming, downloading, or deleting local files."
        }
    }
}

/// Plain-English summary for the Overview hero banner and status indicator. `is_retrying` means
/// that the last sync did not finish and is tried again.
pub fn friendly_status_summary(
    phase: DaemonPhase,
    active_transfer_count: usize,
    is_retrying: bool,
) -> (&'static str, &'static str, Tone) {
    if phase == DaemonPhase::Syncing || active_transfer_count > 0 {
        (
            "Syncing your files...",
            "Uploading or downloading changes with Box in the background.",
            Tone::Info,
        )
    } else {
        match phase {
            DaemonPhase::Starting => (
                "Starting OpenBoxSync...",
                "Checking your folders and connecting to Box.",
                Tone::Info,
            ),
            DaemonPhase::Idle if is_retrying => (
                "Not everything is synced yet",
                "The last sync did not finish. OpenBoxSync tries again by itself; your files are safe on this computer.",
                Tone::Warning,
            ),
            DaemonPhase::Idle => (
                "Everything is up to date",
                "Your folders are synced with Box and protected.",
                Tone::Success,
            ),
            DaemonPhase::Syncing => (
                "Syncing your files...",
                "Uploading or downloading changes with Box in the background.",
                Tone::Info,
            ),
            DaemonPhase::Paused => (
                "Syncing is paused",
                "Your files are safe on disk. Resume anytime to continue syncing.",
                Tone::Warning,
            ),
            DaemonPhase::WaitingForDrive => (
                "Waiting for drive to connect",
                "Syncing is paused until your external or encrypted drive is mounted, and will resume automatically.",
                Tone::Info,
            ),
            DaemonPhase::NeedsFirstRunSetup => (
                "Finish setting up OpenBoxSync",
                "Connect your Box account and choose where to keep your folders.",
                Tone::Warning,
            ),
            DaemonPhase::PausedNeedsRecovery => (
                "Safety check needs your attention",
                "Syncing paused automatically to protect your files. Open Safety & Log to review.",
                Tone::Danger,
            ),
            DaemonPhase::AuthRequired => (
                "Please sign in to Box again",
                "Your Box connection expired or needs to be refreshed.",
                Tone::Danger,
            ),
            DaemonPhase::Error => (
                "Syncing paused for safety",
                "Something interrupted syncing. Open Safety & Log to inspect and resume.",
                Tone::Danger,
            ),
        }
    }
}

/// Short single-line status label for the sidebar footer dot.
pub fn friendly_short_status(
    phase: DaemonPhase,
    active_transfer_count: usize,
    is_retrying: bool,
) -> (&'static str, Tone) {
    if phase == DaemonPhase::Syncing || active_transfer_count > 0 {
        ("Syncing...", Tone::Info)
    } else {
        match phase {
            DaemonPhase::Starting => ("Starting...", Tone::Info),
            DaemonPhase::Idle if is_retrying => ("Trying again", Tone::Warning),
            DaemonPhase::Idle => ("Up to date", Tone::Success),
            DaemonPhase::Syncing => ("Syncing...", Tone::Info),
            DaemonPhase::Paused => ("Paused", Tone::Warning),
            DaemonPhase::WaitingForDrive => ("Waiting for drive", Tone::Info),
            DaemonPhase::NeedsFirstRunSetup => ("Setup needed", Tone::Warning),
            DaemonPhase::PausedNeedsRecovery => ("Action needed", Tone::Danger),
            DaemonPhase::AuthRequired => ("Sign-in required", Tone::Danger),
            DaemonPhase::Error => ("Paused (Safety)", Tone::Danger),
        }
    }
}

/// Formats an RFC-3339 timestamp into a readable friendly string (e.g. "Just now", "5m ago", "2h ago", or "2026-12-01 19:40").
pub fn format_friendly_timestamp(ts: &str) -> String {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(ts) {
        let now = chrono::Utc::now();
        let secs = now
            .signed_duration_since(dt.with_timezone(&chrono::Utc))
            .num_seconds();
        if secs < 0 {
            return dt.format("%Y-%m-%d %H:%M").to_string();
        }
        if secs < 45 {
            return "Just now".to_string();
        }
        if secs < 3600 {
            return format!("{}m ago", secs / 60);
        }
        if secs < 86_400 {
            return format!("{}h ago", secs / 3600);
        }
        if secs < 7 * 86_400 {
            return format!("{}d ago", secs / 86_400);
        }
        return dt.format("%Y-%m-%d %H:%M").to_string();
    }
    ts.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_ui_preferences_defaults_and_atomic_persistence_inside_state_root() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("OpenBoxSync.AppImage.home"));

        // Missing file loads clean defaults
        let defaults = UiPreferences::load_from_paths(&paths);
        assert_eq!(defaults.theme, UiTheme::Dark);
        assert_eq!(defaults.density, UiDensity::Normal);
        assert!(!defaults.show_technical_details);

        // Save custom preferences and reload
        let custom = UiPreferences {
            theme: UiTheme::Light,
            density: UiDensity::Comfortable,
            show_technical_details: true,
        };
        custom.save_to_paths(&paths).unwrap();
        let pref_file = UiPreferences::file_path(&paths);
        assert!(pref_file.starts_with(paths.root()));
        assert!(pref_file.is_file());

        let reloaded = UiPreferences::load_from_paths(&paths);
        assert_eq!(reloaded, custom);

        // Corrupted JSON falls back gracefully to defaults without panicking
        std::fs::write(&pref_file, b"{not valid json").unwrap();
        let recovered = UiPreferences::load_from_paths(&paths);
        assert_eq!(recovered, UiPreferences::default());
    }

    #[test]
    fn test_theme_palettes_density_metrics_and_friendly_labels() {
        let dark = ThemePalette::for_theme(UiTheme::Dark);
        let light = ThemePalette::for_theme(UiTheme::Light);
        assert_ne!(dark.canvas_bg, light.canvas_bg);
        assert_ne!(dark.card_bg, light.card_bg);
        assert_eq!(UiTheme::Dark.toggled(), UiTheme::Light);
        assert_eq!(UiTheme::Light.toggled(), UiTheme::Dark);

        assert!(UiDensity::Compact.body_size() < UiDensity::Normal.body_size());
        assert!(UiDensity::Normal.body_size() < UiDensity::Comfortable.body_size());

        assert_eq!(
            friendly_sync_mode_label(SyncMode::ActiveTwoWay),
            "Always Synced"
        );
        assert_eq!(
            friendly_sync_mode_label(SyncMode::LowFreqClone),
            "Daily Archive"
        );
        assert_eq!(
            friendly_sync_mode_label(SyncMode::OnlineOnly),
            "Online-Only (0 B)"
        );

        let (title, _, tone) = friendly_status_summary(DaemonPhase::Idle, 0, false);
        assert_eq!(title, "Everything is up to date");
        assert_eq!(tone, Tone::Success);

        let (title_sync, _, tone_sync) = friendly_status_summary(DaemonPhase::Idle, 1, false);
        assert_eq!(title_sync, "Syncing your files...");
        assert_eq!(tone_sync, Tone::Info);

        // A sync that did not finish is neither "up to date" nor a safety pause.
        let (title, _, tone) = friendly_status_summary(DaemonPhase::Idle, 0, true);
        assert_eq!(title, "Not everything is synced yet");
        assert_eq!(tone, Tone::Warning);
        assert_eq!(
            friendly_short_status(DaemonPhase::Idle, 0, true),
            ("Trying again", Tone::Warning)
        );
    }

    #[test]
    fn test_apply_preferences_locks_egui_theme_against_os_theme_override() {
        let ctx = egui::Context::default();
        // Simulate an OS reporting Light mode (e.g. default Windows 10/11 or GNOME Light) while
        // OpenBoxSync preferences select Dark mode.
        let mut raw = egui::RawInput {
            system_theme: Some(egui::Theme::Light),
            ..Default::default()
        };
        let dark_prefs = UiPreferences {
            theme: UiTheme::Dark,
            ..Default::default()
        };
        apply_preferences(&ctx, &dark_prefs);
        let _ = ctx.run(raw.clone(), |_| {});
        assert_eq!(
            ctx.theme(),
            egui::Theme::Dark,
            "Dark UI preference must stay Dark even when OS reports Light theme"
        );
        let dark_fg = ctx
            .style()
            .visuals
            .override_text_color
            .expect("override_text_color must be set for Dark theme");
        assert!(
            dark_fg.r() > 200 && dark_fg.g() > 200 && dark_fg.b() > 200,
            "Dark theme primary text must remain bright on dark backgrounds, got {dark_fg:?}"
        );

        // Switching to Light theme must lock egui::Theme::Light even if OS reports Dark.
        raw.system_theme = Some(egui::Theme::Dark);
        let light_prefs = UiPreferences {
            theme: UiTheme::Light,
            ..Default::default()
        };
        apply_preferences(&ctx, &light_prefs);
        let _ = ctx.run(raw, |_| {});
        assert_eq!(ctx.theme(), egui::Theme::Light);
        let light_fg = ctx
            .style()
            .visuals
            .override_text_color
            .expect("override_text_color must be set for Light theme");
        assert!(
            light_fg.r() < 60 && light_fg.g() < 60 && light_fg.b() < 60,
            "Light theme primary text must remain dark on light backgrounds, got {light_fg:?}"
        );
    }

    #[test]
    fn test_dark_and_light_palettes_meet_wcag_aa_contrast_and_square_checkbox_geometry() {
        fn channel_lin(c: u8) -> f64 {
            let s = c as f64 / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        fn luminance(c: egui::Color32) -> f64 {
            0.2126 * channel_lin(c.r()) + 0.7152 * channel_lin(c.g()) + 0.0722 * channel_lin(c.b())
        }
        fn contrast_ratio(a: egui::Color32, b: egui::Color32) -> f64 {
            let (l1, l2) = {
                let la = luminance(a);
                let lb = luminance(b);
                if la >= lb {
                    (la, lb)
                } else {
                    (lb, la)
                }
            };
            (l1 + 0.05) / (l2 + 0.05)
        }

        for theme in [UiTheme::Dark, UiTheme::Light] {
            let p = ThemePalette::for_theme(theme);
            let pairs = [
                ("text_primary on canvas_bg", p.text_primary, p.canvas_bg),
                ("text_primary on sidebar_bg", p.text_primary, p.sidebar_bg),
                ("text_primary on header_bg", p.text_primary, p.header_bg),
                ("text_primary on card_bg", p.text_primary, p.card_bg),
                ("text_primary on input_bg", p.text_primary, p.input_bg),
                ("text_primary on button_bg", p.text_primary, p.button_bg),
                ("text_primary on accent_soft", p.text_primary, p.accent_soft),
                ("text_muted on card_bg", p.text_muted, p.card_bg),
                ("text_muted on canvas_bg", p.text_muted, p.canvas_bg),
                ("accent_text on accent_soft", p.accent_text, p.accent_soft),
                ("success on success_soft", p.success, p.success_soft),
                ("warning on warning_soft", p.warning, p.warning_soft),
                ("danger on danger_soft", p.danger, p.danger_soft),
                (
                    "WHITE on primary_button_bg",
                    egui::Color32::WHITE,
                    p.primary_button_bg,
                ),
                (
                    "WHITE on danger_button_bg",
                    egui::Color32::WHITE,
                    p.danger_button_bg,
                ),
            ];
            for (name, fg, bg) in pairs {
                let ratio = contrast_ratio(fg, bg);
                assert!(
                    ratio >= 4.5,
                    "{theme:?} {name} contrast ratio {ratio:.2} is below WCAG AA 4.5:1 (fg={fg:?}, bg={bg:?})"
                );
            }
            assert!(
                contrast_ratio(p.control_border, p.card_bg)
                    > contrast_ratio(p.card_border, p.card_bg),
                "{theme:?} control_border must be more distinct against card_bg than card_border"
            );

            let ctx = egui::Context::default();
            apply_preferences(
                &ctx,
                &UiPreferences {
                    theme,
                    ..Default::default()
                },
            );
            let radius = ctx.style().visuals.widgets.inactive.corner_radius;
            assert!(
                radius.nw <= 5 && radius.ne <= 5 && radius.sw <= 5 && radius.se <= 5,
                "{theme:?} widget corner_radius ({radius:?}) must stay <= 5 px so checkboxes stay square"
            );
        }
    }

    #[test]
    fn test_zero_60fps_ui_spinners_and_throttled_activity_interval_guard() {
        assert!(
            ACTIVITY_INDICATOR_REPAINT_INTERVAL >= std::time::Duration::from_millis(250),
            "activity indicator must stay <= 4 Hz to prevent 60 FPS GUI CPU drain"
        );

        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut stack = vec![src_dir];
        let mut offenders = Vec::new();
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap().flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&p).unwrap();
                    let code_part = text.split("#[cfg(test)]").next().unwrap_or(&text);
                    for (idx, line) in code_part.lines().enumerate() {
                        let trimmed = line.trim();
                        if trimmed.starts_with("//") {
                            continue;
                        }
                        if trimmed.contains(".spinner()") {
                            offenders.push(format!("{}:{}", p.display(), idx + 1));
                        }
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "found unthrottled 60-FPS `.spinner()` widget(s) in UI render code: {offenders:?}"
        );
    }

    #[test]
    fn test_status_pill_in_horizontal_wrapped_stays_single_line_after_long_text() {
        let ctx = egui::Context::default();
        let prefs = UiPreferences::default();
        apply_preferences(&ctx, &prefs);
        let palette = ThemePalette::for_theme(prefs.theme);

        // Reproduce the exact geometry where a long wrapped file path leaves only ~20-30 px
        // remaining on the right side of the line before a long status pill is drawn.
        let long_path = "Sync local changes in 'Box' — Uploading Personal Files/Research/2026/Department Admin/topics/T09_onboarding_materials/files/2026-12-10_Project_Summary_Sample_Document.pdf (3121/4158)";
        let pill_text = "+2 queued: Sync remote Box updates, Sync local changes in 'Box'";

        for width in [280.0_f32, 520.0, 760.0, 814.0, 1024.0] {
            let mut pill_rect = egui::Rect::NOTHING;
            let mut container_rect = egui::Rect::NOTHING;
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(width, 900.0),
                )),
                ..Default::default()
            };

            // Run 2 frames so egui layout converges completely.
            for _ in 0..2 {
                let _ = ctx.run(raw.clone(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let outer =
                            callout_frame(palette, prefs.density, Tone::Info).show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        egui::RichText::new(long_path).color(palette.text_primary),
                                    );
                                    pill_rect =
                                        status_pill(ui, palette, Tone::Neutral, pill_text).rect;
                                });
                            });
                        container_rect = outer.response.rect;
                    });
                });
            }

            assert!(
                pill_rect.height() <= 34.0,
                "status_pill collapsed vertically at width={width}: pill_rect={pill_rect:?} (container={container_rect:?})"
            );
            assert!(
                pill_rect.right() <= container_rect.right() + 2.0,
                "status_pill overflowed container at width={width}: pill_rect={pill_rect:?}, container={container_rect:?}"
            );
            let max_container_h = if width < 400.0 { 220.0 } else { 140.0 };
            assert!(
                container_rect.height() <= max_container_h,
                "callout banner stretched excessively at width={width}: container={container_rect:?}"
            );
        }
    }

    #[test]
    fn test_header_row_with_actions_never_overlaps_long_titles_and_pills_at_any_width() {
        let ctx = egui::Context::default();
        let prefs = UiPreferences::default();
        apply_preferences(&ctx, &prefs);
        let palette = ThemePalette::for_theme(prefs.theme);
        let long_folder =
            "📁 2026-12-10 Annual Research Conference Slides and Dataset Presentations";

        for width in [360.0_f32, 520.0, 760.0, 814.0, 1024.0] {
            let mut left_rect = egui::Rect::NOTHING;
            let mut right_rect = egui::Rect::NOTHING;
            let mut container_rect = egui::Rect::NOTHING;
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::pos2(0.0, 0.0),
                    egui::vec2(width, 900.0),
                )),
                ..Default::default()
            };

            for _ in 0..2 {
                let _ = ctx.run(raw.clone(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let outer = card_frame(palette, prefs.density).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            header_row_with_actions(
                                ui,
                                185.0,
                                |ui| {
                                    let r1 = ui.strong(long_folder).rect;
                                    let r2 =
                                        status_pill(ui, palette, Tone::Info, "☁ Online-Only (0 B)")
                                            .rect;
                                    left_rect = r1.union(r2);
                                },
                                |ui| {
                                    let b1 = ui.button("More...").rect;
                                    let b2 = ui.button("Open Folder").rect;
                                    right_rect = b1.union(b2);
                                },
                            );
                        });
                        container_rect = outer.response.rect;
                    });
                });
            }

            assert!(
                !left_rect.intersects(right_rect),
                "header_row_with_actions overlapped at width={width}: left={left_rect:?}, right={right_rect:?}"
            );
            assert!(
                right_rect.right() <= container_rect.right() + 2.0,
                "right actions overflowed card at width={width}: right={right_rect:?}, card={container_rect:?}"
            );
            assert!(
                container_rect.height() <= 140.0,
                "card header stretched excessively at width={width}: card={container_rect:?}"
            );
        }
    }
}
