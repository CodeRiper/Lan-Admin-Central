use crate::model::{Device, Status, UserState};
use crate::ui::theme;
use eframe::egui::{self, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use std::collections::HashSet;
use std::net::Ipv4Addr;

fn click_cell(ui: &mut egui::Ui, content: impl Into<egui::WidgetText>) -> egui::Response {
    ui.add(egui::Label::new(content).sense(Sense::click()))
}

#[derive(Default)]
pub struct TableAction {
    pub details: Option<Ipv4Addr>,
    pub cancel_pending: Option<Ipv4Addr>,
}

/// A bounded, sticky-header table. TableBuilder owns horizontal/vertical scrolling so
/// the inventory remains usable beside the overview map and on smaller window sizes.
pub fn endpoint_table(
    ui: &mut egui::Ui,
    rows: &[Device],
    selected: &mut HashSet<Ipv4Addr>,
) -> TableAction {
    let mut action = TableAction::default();
    TableBuilder::new(ui)
        .max_scroll_height(430.0)
        .striped(true)
        .resizable(true)
        .column(Column::initial(30.0).at_least(30.0))
        .column(Column::initial(105.0).at_least(96.0))
        .column(Column::initial(132.0).at_least(110.0))
        .column(Column::initial(72.0).at_least(66.0))
        .column(Column::initial(62.0).at_least(56.0))
        .column(Column::initial(116.0).at_least(105.0))
        .column(Column::initial(118.0).at_least(102.0))
        .column(Column::initial(132.0).at_least(116.0))
        .column(Column::initial(88.0).at_least(78.0))
        .column(Column::initial(98.0).at_least(88.0))
        .column(Column::remainder().at_least(112.0))
        .header(36.0, |mut header| {
            for title in [
                "✓",
                "IP",
                "Hostname",
                "Status",
                "Latency",
                "Logged-in user",
                "OS guess",
                "MAC",
                "Vendor",
                "Detected",
                "Pending action",
            ] {
                header.col(|ui| {
                    let label = ui.label(RichText::new(title).size(12.0).strong().color(theme::MUTED));
                    match title {
                        "Hostname" => { label.on_hover_text("Name resolution may be unavailable when DNS or NetBIOS is blocked."); }
                        "Logged-in user" => { label.on_hover_text("Session query requires target RPC/session permissions; unavailable means the target did not return a user."); }
                        _ => {}
                    }
                });
            }
        })
        .body(|body| {
            body.rows(34.0, rows.len(), |mut row| {
                let device = &rows[row.index()];
                let mut checkbox_clicked = false;
                row.set_selected(selected.contains(&device.ip));
                row.col(|ui| {
                    let mut is_selected = selected.contains(&device.ip);
                    let response = ui.checkbox(&mut is_selected, "");
                    checkbox_clicked = response.clicked();
                    if response.changed() {
                        if is_selected {
                            selected.insert(device.ip);
                        } else {
                            selected.remove(&device.ip);
                        }
                    }
                });
                row.col(|ui| {
                    let response = ui.add(
                        egui::Label::new(
                            RichText::new(device.ip.to_string())
                                .monospace()
                                .strong()
                                .color(theme::ACCENT),
                        )
                        .sense(Sense::click()),
                    );
                    if response.double_clicked() {
                        action.details = Some(device.ip);
                    }
                    response.on_hover_text("Click to select · double-click for endpoint details");
                });
                row.col(|ui| {
                    click_cell(ui, device.hostname.as_deref().unwrap_or("Not available"));
                });
                row.col(|ui| {
                    let (label, color) = match device.status {
                        Status::Online => ("Online", theme::OK),
                        Status::Offline => ("Offline", theme::ERROR),
                        Status::Unknown if device.detect == "ARP cache only (unconfirmed)" => {
                            ("ARP candidate", theme::WARNING)
                        }
                        Status::Unknown => ("Not scanned", theme::MUTED),
                    };
                    click_cell(ui, RichText::new(label).strong().color(color));
                });
                row.col(|ui| {
                    click_cell(ui,
                        device
                            .latency_ms
                            .map(|ms| format!("{ms:.0} ms"))
                            .unwrap_or_else(|| "Not available".into()),
                    );
                });
                row.col(|ui| {
                    let user = device.user.as_deref().unwrap_or(match device.user_state {
                        UserState::NotChecked | UserState::Found => "Not available",
                        UserState::NoActiveSession => "No active session",
                        UserState::AccessDenied => "Access denied",
                        UserState::TimedOut => "Query timed out",
                        UserState::Unavailable => "Unavailable",
                    });
                    click_cell(ui, user);
                });
                row.col(|ui| {
                    click_cell(ui, device.os_guess.as_deref().unwrap_or("Not available"));
                });
                row.col(|ui| {
                    click_cell(ui,
                        RichText::new(device.mac.as_deref().unwrap_or("Not available")).monospace(),
                    );
                });
                row.col(|ui| {
                    click_cell(ui, device.vendor.as_deref().unwrap_or("Not available"));
                });
                row.col(|ui| {
                    click_cell(ui, if device.detect.is_empty() {
                        "Not available"
                    } else {
                        &device.detect
                    });
                });
                row.col(|ui| {
                    if let Some(pending) = &device.pending {
                        ui.horizontal(|ui| {
                            ui.label(pending);
                            if ui.small_button("Cancel").clicked() {
                                action.cancel_pending = Some(device.ip);
                            }
                        });
                    } else {
                        click_cell(ui, "—");
                    }
                });
                let response = row.response();
                if response.clicked() && !response.double_clicked() && !checkbox_clicked {
                    if !selected.insert(device.ip) {
                        selected.remove(&device.ip);
                    }
                }
            });
        });
    action
}
