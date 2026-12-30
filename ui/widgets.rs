use crate::model::{Device, Status};
use crate::ui::theme;
use eframe::egui::{self, Color32, Pos2, Rect, RichText, Sense, Stroke};
use std::collections::HashSet;
use std::net::Ipv4Addr;

/// A clickable discovery map. Lines show that endpoints were found on the scanned
/// network; they do not claim switch-level physical topology.
pub fn network_map(
    ui: &mut egui::Ui,
    devices: &[Device],
    selected: &mut HashSet<Ipv4Addr>,
    zoom: &mut f32,
) {
    theme::card(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Network map").size(17.0).strong());
            ui.label(
                RichText::new("All discovered endpoints · select a node to add or remove it")
                    .small()
                    .color(theme::MUTED),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Reset").clicked() {
                    *zoom = 1.0;
                }
                ui.label(
                    RichText::new(format!("{:.0}%", *zoom * 100.0))
                        .small()
                        .color(theme::MUTED),
                );
                ui.add_sized(
                    [110.0, 18.0],
                    egui::Slider::new(zoom, 0.55..=1.8)
                        .show_value(false)
                        .text("Zoom"),
                );
                if ui.small_button("+").clicked() {
                    *zoom = (*zoom + 0.1).min(1.8);
                }
                if ui.small_button("−").clicked() {
                    *zoom = (*zoom - 0.1).max(0.55);
                }
            });
        });
        let columns = 4usize;
        let rows = devices.len().div_ceil(columns).max(1);
        let scale = *zoom;
        let cell_w = 230.0 * scale;
        let row_gap = 42.0 * scale;
        let content_w = (150.0 + columns as f32 * cell_w).max(ui.available_width());
        let height = (rows as f32 * row_gap + 42.0).max(125.0);
        egui::ScrollArea::both()
            .max_height(520.0)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let (rect, _) =
                    ui.allocate_exact_size(egui::vec2(content_w, height), Sense::hover());
                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, 9.0, Color32::from_rgb(12, 21, 36));
                painter.rect_stroke(rect, 9.0, Stroke::new(1.0_f32, theme::BORDER));
                if devices.is_empty() {
                    painter.text(
                        rect.center(),
                        egui::Align2::CENTER_CENTER,
                        "Scan a network to discover endpoints",
                        egui::FontId::proportional(14.0),
                        theme::MUTED,
                    );
                    return;
                }

                let hub = Pos2::new(rect.left() + 44.0, rect.center().y);
                let trunk_x = rect.left() + 104.0;
                let first_x = trunk_x + 18.0;
                let first_y = rect.top() + 20.0;
                let chip_h = 31.0 * scale;
                let last_y = first_y + (rows.saturating_sub(1) as f32) * row_gap;
                painter.line_segment(
                    [Pos2::new(hub.x + 13.0, hub.y), Pos2::new(trunk_x, hub.y)],
                    Stroke::new(2.0_f32, theme::ACCENT),
                );
                painter.line_segment(
                    [
                        Pos2::new(trunk_x, first_y + chip_h * 0.5),
                        Pos2::new(trunk_x, last_y + chip_h * 0.5),
                    ],
                    Stroke::new(1.5_f32, theme::BORDER),
                );
                painter.circle_filled(hub, 14.0, Color32::from_rgb(25, 76, 96));
                painter.circle_stroke(hub, 14.0, Stroke::new(1.5_f32, theme::ACCENT));
                painter.text(
                    hub,
                    egui::Align2::CENTER_CENTER,
                    "LAN",
                    egui::FontId::proportional(9.0),
                    theme::TEXT,
                );

                // Paint connectors first so endpoint cards and labels always sit above them.
                for (index, device) in devices.iter().enumerate() {
                    let col = index % columns;
                    let row = index / columns;
                    let y = first_y + row as f32 * row_gap + chip_h * 0.5;
                    let left = first_x + col as f32 * cell_w;
                    let right = if col == 0 {
                        trunk_x
                    } else {
                        first_x + (col - 1) as f32 * cell_w + cell_w - 8.0 * scale
                    };
                    painter.line_segment(
                        [Pos2::new(right, y), Pos2::new(left, y)],
                        Stroke::new(
                            1.2_f32,
                            if device.status == Status::Online {
                                theme::ACCENT
                            } else {
                                theme::BORDER
                            },
                        ),
                    );
                }
                for (index, device) in devices.iter().enumerate() {
                    let col = index % columns;
                    let row = index / columns;
                    let left = first_x + col as f32 * cell_w;
                    let top = first_y + row as f32 * row_gap;
                    let chip = Rect::from_min_size(
                        Pos2::new(left, top),
                        egui::vec2(cell_w - 8.0 * scale, chip_h),
                    );
                    let center = chip.center();
                    let color = match device.status {
                        Status::Online => theme::OK,
                        Status::Offline => theme::ERROR,
                        Status::Unknown => theme::WARNING,
                    };
                    let is_selected = selected.contains(&device.ip);
                    painter.rect_filled(
                        chip,
                        7.0,
                        if is_selected {
                            Color32::from_rgb(25, 64, 80)
                        } else {
                            Color32::from_rgb(16, 29, 47)
                        },
                    );
                    painter.rect_stroke(
                        chip,
                        7.0,
                        Stroke::new(
                            1.0_f32,
                            if is_selected {
                                theme::ACCENT
                            } else {
                                theme::BORDER
                            },
                        ),
                    );
                    painter.circle_filled(
                        Pos2::new(chip.left() + 10.0 * scale, center.y),
                        4.0 * scale,
                        color,
                    );
                    let label = device.hostname.as_deref().unwrap_or("Name unavailable");
                    painter.with_clip_rect(chip.shrink(3.0 * scale)).text(
                        Pos2::new(chip.left() + 20.0 * scale, center.y),
                        egui::Align2::LEFT_CENTER,
                        format!("{} · {}", label, device.ip),
                        egui::FontId::proportional(10.5 * scale),
                        theme::TEXT,
                    );
                    let response = ui.interact(
                        chip,
                        ui.id().with(("map-device", device.ip)),
                        Sense::click(),
                    );
                    if response.clicked() && !selected.insert(device.ip) {
                        selected.remove(&device.ip);
                    }
                    response.on_hover_text(format!("{} · {} · click to select", label, device.ip));
                }
            });
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("{} endpoints shown", devices.len()))
                    .small()
                    .color(theme::MUTED),
            );
            ui.label(
                RichText::new(format!(
                    "{} online",
                    devices
                        .iter()
                        .filter(|d| d.status == Status::Online)
                        .count()
                ))
                .small()
                .color(theme::OK),
            );
            ui.label(
                RichText::new(format!(
                    "{} offline",
                    devices
                        .iter()
                        .filter(|d| d.status == Status::Offline)
                        .count()
                ))
                .small()
                .color(theme::ERROR),
            );
        });
    });
}
