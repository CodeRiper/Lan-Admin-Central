pub mod icons;
pub mod table;
pub mod theme;
pub mod widgets;

use crate::App;
use eframe::egui;

/// Keep the native eframe entry point small while the UI is split into dedicated modules.
pub fn render(app: &mut App, ctx: &egui::Context) {
    app.ui_top(ctx);
    app.ui_bottom(ctx);
    app.ui_left(ctx);
    app.ui_center(ctx);
    app.dialogs(ctx);
}
