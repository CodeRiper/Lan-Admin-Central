use crate::activity::{activity, presence, Activity, Presence};
use crate::live::HostLive;
use crate::ui::theme;
use eframe::egui::{self, Color32, RichText};

pub const CARD_WIDTH: f32 = 330.0;

pub fn rate(bytes: u64) -> String {
    let bytes = bytes as f64;
    if bytes >= 1_048_576.0 {
        format!("{:.1} MB/s", bytes / 1_048_576.0)
    } else {
        format!("{:.0} KB/s", bytes / 1024.0)
    }
}

fn level_color(percent: f32) -> Color32 {
    if percent >= 90.0 {
        theme::ERROR
    } else if percent >= 70.0 {
        theme::WARNING
    } else {
        theme::ACCENT
    }
}

pub fn status(host: Option<&HostLive>) -> (&'static str, Color32) {
    match host {
        Some(host) if host.error.is_some() && host.last.is_none() => {
            ("Cannot connect", theme::ERROR)
        }
        Some(host) if host.error.is_some() => ("Old data", theme::WARNING),
        Some(host) => match activity(&host.history) {
            Activity::Measuring => ("Measuring", theme::MUTED),
            Activity::Idle => ("Idle", theme::MUTED),
            Activity::Working => ("Working", theme::OK),
            Activity::Strained => ("Under strain", theme::ERROR),
        },
        None => ("Waiting", theme::MUTED),
    }
}

pub fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::none()
        .fill(color.gamma_multiply(0.18))
        .rounding(10.0)
        .inner_margin(egui::Margin::symmetric(9.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().strong().color(color))
        });
}

pub fn ring(ui: &mut egui::Ui, label: &str, percent: Option<f32>) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(96.0, 92.0), egui::Sense::hover());
    let painter = ui.painter();
    let center = egui::pos2(rect.center().x, rect.top() + 36.0);
    let radius = 30.0;
    painter.circle_stroke(center, radius, egui::Stroke::new(7.0_f32, theme::BORDER));
    let value = match percent {
        Some(percent) => {
            let percent = percent.clamp(0.0, 100.0);
            let steps = (percent.ceil() as usize).max(2);
            let points = (0..=steps)
                .map(|i| {
                    let angle = -std::f32::consts::FRAC_PI_2
                        + std::f32::consts::TAU * (percent / 100.0) * i as f32 / steps as f32;
                    center + radius * egui::vec2(angle.cos(), angle.sin())
                })
                .collect();
            if percent > 0.0 {
                painter.add(egui::Shape::line(
                    points,
                    egui::Stroke::new(7.0_f32, level_color(percent)),
                ));
            }
            format!("{percent:.0}%")
        }
        None => "n/a".into(),
    };
    painter.text(
        center,
        egui::Align2::CENTER_CENTER,
        value,
        egui::FontId::proportional(15.0),
        ui.visuals().strong_text_color(),
    );
    painter.text(
        egui::pos2(center.x, rect.bottom() - 8.0),
        egui::Align2::CENTER_CENTER,
        label,
        egui::FontId::proportional(12.0),
        theme::MUTED,
    );
}

pub fn chart(ui: &mut egui::Ui, values: &[Option<f32>], max: f32, color: Color32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), height),
        egui::Sense::hover(),
    );
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 6.0, ui.visuals().extreme_bg_color);
    for quarter in 1..4 {
        let y = rect.top() + rect.height() * quarter as f32 / 4.0;
        painter.hline(rect.x_range(), y, egui::Stroke::new(1.0_f32, theme::BORDER));
    }
    let step = rect.width() / 119.0;
    let start = rect.right() - step * values.len().saturating_sub(1) as f32;
    let points: Vec<egui::Pos2> = values
        .iter()
        .enumerate()
        .filter_map(|(index, value)| {
            let value = (*value)?.clamp(0.0, max);
            let y = rect.bottom() - 2.0 - (rect.height() - 4.0) * value / max.max(1.0);
            Some(egui::pos2(start + step * index as f32, y))
        })
        .collect();
    if points.len() > 1 {
        painter.add(egui::Shape::line(points, egui::Stroke::new(1.8_f32, color)));
    }
}

pub fn host_card(ui: &mut egui::Ui, name: &str, ip: &str, host: Option<&HostLive>) -> bool {
    let (badge, color) = status(host);
    let data = host.and_then(|h| h.last.as_ref());
    let response = egui::Frame::none()
        .fill(ui.visuals().faint_bg_color)
        .stroke(egui::Stroke::new(1.0_f32, color.gamma_multiply(0.6)))
        .rounding(12.0)
        .inner_margin(14.0)
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.set_width(CARD_WIDTH - 30.0);
                ui.set_min_height(262.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(name).size(16.0).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        pill(ui, badge, color)
                    });
                });
                let who = match presence(data.and_then(|metrics| metrics.info.as_ref())) {
                    Presence::SignedIn(user) => format!("{user} signed in"),
                    Presence::Locked(user) => format!("{user} · screen locked"),
                    Presence::NoOne => "No one signed in".into(),
                    Presence::Unknown => "User unknown".into(),
                };
                ui.label(RichText::new(format!("{ip}  ·  {who}")).color(theme::MUTED));
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ring(ui, "CPU", data.and_then(|m| m.cpu));
                    ring(ui, "Memory", data.and_then(|m| m.mem_percent()));
                    ring(ui, "Disk busy", data.and_then(|m| m.disk_active));
                });
                let cpu: Vec<Option<f32>> = host
                    .map(|h| h.history.iter().map(|s| s.cpu).collect())
                    .unwrap_or_default();
                chart(ui, &cpu, 100.0, theme::ACCENT, 34.0);
                match data.map(|m| m.net_bps()) {
                    Some((rx, tx)) => {
                        ui.label(format!("Network   down {}   up {}", rate(rx), rate(tx)))
                    }
                    None => ui.label(RichText::new("Network   no data").color(theme::MUTED)),
                };
                if let Some(process) = data.and_then(|m| {
                    m.processes
                        .iter()
                        .filter(|p| p.cpu.is_some())
                        .max_by(|a, b| a.cpu.unwrap_or(0.0).total_cmp(&b.cpu.unwrap_or(0.0)))
                }) {
                    ui.label(format!(
                        "Busiest   {} ({:.0}% CPU)",
                        process.name,
                        process.cpu.unwrap_or(0.0)
                    ));
                }
                let mut footer = Vec::new();
                if let Some(info) = data.and_then(|m| m.info.as_ref()) {
                    footer.push(format!(
                        "Up {}d {}h",
                        info.uptime_min / 1440,
                        (info.uptime_min % 1440) / 60
                    ));
                    if let Some(battery) = info.battery {
                        footer.push(format!("Battery {battery}%"));
                    }
                }
                if let Some(updated) = host.and_then(|h| h.updated) {
                    footer.push(format!("{}s ago", updated.elapsed().as_secs()));
                }
                ui.label(
                    RichText::new(footer.join("  ·  "))
                        .small()
                        .color(theme::MUTED),
                );
                if let Some(error) = host.and_then(|h| h.error.as_deref()) {
                    ui.add(
                        egui::Label::new(RichText::new(error).small().color(theme::WARNING))
                            .truncate(),
                    )
                    .on_hover_text(error);
                }
            });
        })
        .response;
    ui.interact(
        response.rect,
        ui.id().with(("host-card", ip)),
        egui::Sense::click(),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
    .clicked()
}

pub fn detail_charts(ui: &mut egui::Ui, host: &HostLive) {
    let cpu: Vec<Option<f32>> = host.history.iter().map(|s| s.cpu).collect();
    let ram: Vec<Option<f32>> = host.history.iter().map(|s| s.ram).collect();
    let disk: Vec<Option<f32>> = host.history.iter().map(|s| s.disk).collect();
    let net: Vec<Option<f32>> = host
        .history
        .iter()
        .map(|s| Some(s.net_bps as f32))
        .collect();
    let peak = host
        .history
        .iter()
        .map(|s| s.net_bps)
        .max()
        .unwrap_or(0)
        .max(1);
    let latest = host.history.back().copied().unwrap_or_default();
    let percent =
        |value: Option<f32>| value.map_or("no data".into(), |value| format!("{value:.0}%"));
    ui.columns(2, |columns| {
        columns[0].strong(format!("CPU  {}", percent(latest.cpu)));
        chart(&mut columns[0], &cpu, 100.0, theme::ACCENT, 120.0);
        columns[1].strong(format!("Memory  {}", percent(latest.ram)));
        chart(&mut columns[1], &ram, 100.0, theme::OK, 120.0);
        columns[0].strong(format!("Disk busy  {}", percent(latest.disk)));
        chart(&mut columns[0], &disk, 100.0, theme::WARNING, 120.0);
        columns[1].strong(format!("Network  {}", rate(latest.net_bps)));
        chart(&mut columns[1], &net, peak as f32, theme::ACCENT, 120.0);
    });
}
