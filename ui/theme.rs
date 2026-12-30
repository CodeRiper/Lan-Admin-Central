use eframe::egui::{self, Color32, RichText, Stroke};

pub const BACKGROUND: Color32 = Color32::from_rgb(10, 18, 32);
pub const PANEL: Color32 = Color32::from_rgb(16, 27, 46);
pub const BORDER: Color32 = Color32::from_rgb(34, 52, 79);
pub const TEXT: Color32 = Color32::from_rgb(230, 238, 248);
pub const MUTED: Color32 = Color32::from_rgb(147, 165, 192);
pub const ACCENT: Color32 = Color32::from_rgb(53, 211, 232);
pub const OK: Color32 = Color32::from_rgb(63, 219, 145);
pub const WARNING: Color32 = Color32::from_rgb(245, 188, 74);
pub const ERROR: Color32 = Color32::from_rgb(255, 122, 134);

pub fn install(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BACKGROUND;
    visuals.window_fill = PANEL;
    visuals.extreme_bg_color = Color32::from_rgb(7, 13, 23);
    visuals.faint_bg_color = Color32::from_rgb(19, 31, 50);
    visuals.override_text_color = Some(TEXT);
    visuals.selection.bg_fill = Color32::from_rgb(27, 91, 112);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.noninteractive.bg_fill = PANEL;
    visuals.widgets.noninteractive.fg_stroke.color = MUTED;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.rounding = egui::Rounding::same(8.0);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(22, 36, 57);
    visuals.widgets.inactive.fg_stroke.color = TEXT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.rounding = egui::Rounding::same(8.0);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(29, 52, 75);
    visuals.widgets.hovered.fg_stroke.color = TEXT;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.hovered.rounding = egui::Rounding::same(8.0);
    visuals.widgets.active.bg_fill = Color32::from_rgb(25, 76, 96);
    visuals.widgets.active.fg_stroke.color = TEXT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.active.rounding = egui::Rounding::same(8.0);
    visuals.window_shadow = egui::Shadow::NONE;
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 7.0);
    style.spacing.button_padding = egui::vec2(12.0, 7.0);
    style.spacing.interact_size.y = 30.0;
    style.text_styles.insert(
        egui::TextStyle::Heading,
        egui::FontId::new(24.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Body,
        egui::FontId::new(14.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        egui::FontId::new(12.0, egui::FontFamily::Proportional),
    );
    ctx.set_style(style);
}

pub fn card<R>(
    ui: &mut egui::Ui,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    egui::Frame::group(ui.style())
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(egui::Rounding::same(10.0))
        .inner_margin(egui::Margin::same(12.0))
        .show(ui, add_contents)
}

pub fn stat_card(ui: &mut egui::Ui, label: &str, value: &str, note: &str, color: Color32) {
    card(ui, |ui| {
        ui.set_min_height(70.0);
        ui.label(RichText::new(label).size(10.0).strong().color(MUTED));
        ui.label(RichText::new(value).size(24.0).strong().color(color));
        ui.label(RichText::new(note).size(11.0).color(MUTED));
    });
}

pub fn primary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    ui.add(egui::Button::new(RichText::new(label).strong().color(BACKGROUND)).fill(ACCENT))
}
