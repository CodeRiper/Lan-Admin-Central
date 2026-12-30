use crate::live::HostLive;
use eframe::egui;

fn rate(bytes: u64) -> String {
    let b = bytes as f64;
    if b >= 1_048_576.0 {
        format!("{:.1} MB/s", b / 1_048_576.0)
    } else {
        format!("{:.0} KB/s", b / 1024.0)
    }
}
fn meter(ui: &mut egui::Ui, label: &str, percent: Option<f32>) {
    ui.horizontal(|ui| {
        ui.add_sized([38.0, 16.0], egui::Label::new(label));
        if let Some(p) = percent {
            ui.add(egui::ProgressBar::new((p / 100.0).clamp(0.0, 1.0)).text(format!("{p:.0}%")));
        } else {
            ui.weak("no data");
        }
    });
}
pub fn host_card(
    ui: &mut egui::Ui,
    title: &str,
    ip: &str,
    manageable: bool,
    host: Option<&HostLive>,
) -> bool {
    let mut open = false;
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_width(255.0);
        ui.vertical(|ui| {
            open = ui.link(egui::RichText::new(title).strong()).clicked();
            ui.weak(ip);
            let data = host.and_then(|h| h.last.as_ref());
            meter(ui, "CPU", data.and_then(|m| m.cpu));
            meter(ui, "RAM", data.and_then(|m| m.mem_percent()));
            meter(ui, "Disk", data.and_then(|m| m.disk_active));
            match data.map(|m| m.net_bps()) {
                Some((rx, tx)) => ui.label(format!("Net  ↓ {}   ↑ {}", rate(rx), rate(tx))),
                None => ui.weak("Net  no data"),
            };
            if !manageable {
                ui.colored_label(
                    egui::Color32::GRAY,
                    "Not manageable · needs online and TCP 135/445",
                );
            } else if let Some(HostLive {
                error: Some(e),
                updated,
                ..
            }) = host
            {
                ui.colored_label(
                    egui::Color32::from_rgb(240, 180, 80),
                    if updated.is_some() {
                        "Stale · last good values retained"
                    } else {
                        "Collection failed"
                    },
                )
                .on_hover_text(e);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(e)
                            .small()
                            .color(egui::Color32::from_rgb(240, 180, 80)),
                    )
                    .wrap(),
                );
                if let Some(at) = updated {
                    ui.weak(format!("Last good update {}s ago", at.elapsed().as_secs()));
                }
            } else if let Some(HostLive {
                updated: Some(at), ..
            }) = host
            {
                ui.weak(format!("Updated {}s ago", at.elapsed().as_secs()));
            } else {
                ui.weak("Waiting for first reply");
            }
        });
    });
    open
}
pub fn sparkline(ui: &mut egui::Ui, values: &[Option<f32>], color: egui::Color32) {
    let size = egui::vec2(ui.available_width(), 90.0);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);
    let valid: Vec<(usize, f32)> = values
        .iter()
        .enumerate()
        .filter_map(|(i, v)| v.map(|p| (i, p)))
        .collect();
    if valid.len() < 2 {
        return;
    }
    let denom = values.len().saturating_sub(1).max(1) as f32;
    let points = valid
        .iter()
        .map(|(i, v)| {
            egui::pos2(
                rect.left() + rect.width() * (*i as f32 / denom),
                rect.bottom() - rect.height() * v.clamp(0.0, 100.0) / 100.0,
            )
        })
        .collect();
    ui.painter()
        .add(egui::Shape::line(points, egui::Stroke::new(1.5_f32, color)));
}
