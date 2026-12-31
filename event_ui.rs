use crate::event_view::{apply, build_rows, short_name, summarize, Filters, Kind, Row, View};
use crate::events::parse_events;
use crate::store::{Health, StoredEvent};
use crate::ui::theme;
use eframe::egui::{self, RichText};
use egui_extras::{Column, TableBuilder};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Page {
    Activity,
    Applications,
    Users,
    Health,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventActions {
    pub load_older: bool,
    pub export: bool,
}

#[derive(Default)]
pub struct EventPage {
    pub filters: Filters,
    rows: Vec<Row>,
    view: View,
    applied: Option<(Filters, i64)>,
    selected: Option<(String, String, u64, String)>,
    page: Option<Page>,
    showing_limit: bool,
}

fn key(e: &StoredEvent) -> (String, String, u64, String) {
    (
        e.host.clone(),
        e.channel.clone(),
        e.record_id,
        e.time_utc.clone(),
    )
}

fn local(r: &Row) -> String {
    r.time
        .with_timezone(&chrono::Local)
        .format("%d %b  %H:%M:%S")
        .to_string()
}

fn picker(
    ui: &mut egui::Ui,
    label: &str,
    choice: &mut Option<String>,
    options: &BTreeMap<String, usize>,
) {
    ui.label(label);
    egui::ComboBox::from_id_salt(("event-filter", label))
        .width(190.0)
        .truncate()
        .selected_text(choice.as_deref().unwrap_or("All"))
        .show_ui(ui, |ui| {
            ui.selectable_value(choice, None, "All");
            for (name, n) in options {
                ui.selectable_value(choice, Some(name.clone()), format!("{name}  ({n})"));
            }
        });
}

impl EventPage {
    /// Replace the display snapshot only when the audit store reports new data.
    pub fn set_data(&mut self, events: &[StoredEvent]) {
        self.showing_limit = events.len() >= 20_000;
        self.rows = build_rows(events);
        self.applied = None;
    }

    /// Event indexes currently represented in the Activity table, for CSV export.
    pub fn filtered(&self) -> Vec<usize> {
        self.view
            .groups
            .iter()
            .flat_map(|g| g.rows.iter().map(|&r| self.rows[r].index))
            .collect()
    }

    pub fn user_source_for(&self, event_index: usize) -> &'static str {
        self.rows
            .iter()
            .find(|row| row.index == event_index)
            .map(|row| row.user_source)
            .unwrap_or("not recorded")
    }

    fn refresh(&mut self) {
        let minute = chrono::Utc::now().timestamp() / 60;
        if self.applied.as_ref() != Some(&(self.filters.clone(), minute)) {
            self.view = apply(&self.rows, &self.filters, chrono::Utc::now());
            self.applied = Some((self.filters.clone(), minute));
        }
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        events: &[StoredEvent],
        health: &[Health],
    ) -> EventActions {
        self.refresh();
        let mut actions = EventActions::default();
        ui.horizontal(|ui| {
            for (page, label) in [
                (Page::Activity, "Activity"),
                (Page::Applications, "Applications"),
                (Page::Users, "Users"),
                (Page::Health, "Collection health"),
            ] {
                if ui
                    .selectable_label(self.page == Some(page), label)
                    .clicked()
                {
                    self.page = Some(page);
                }
            }
        });
        ui.separator();
        match self.page.unwrap_or(Page::Activity) {
            Page::Activity => actions = self.activity(ui, events),
            Page::Applications => self.applications(ui),
            Page::Users => self.users(ui),
            Page::Health => self.health(ui, health),
        }
        actions
    }

    fn activity(&mut self, ui: &mut egui::Ui, events: &[StoredEvent]) -> EventActions {
        let mut actions = EventActions::default();
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filters.search)
                    .desired_width(320.0)
                    .hint_text("Search PC, user, application or words"),
            );
            for (hours, label) in [
                (Some(24), "24 hours"),
                (Some(168), "7 days"),
                (Some(720), "30 days"),
                (None, "All"),
            ] {
                ui.selectable_value(&mut self.filters.hours, hours, label);
            }
            if ui.button("Load older").clicked() {
                actions.load_older = true;
            }
            if ui.button("Export CSV").clicked() {
                actions.export = true;
            }
            if ui.button("Clear filters").clicked() {
                self.filters = Filters {
                    hours: self.filters.hours,
                    ..Default::default()
                };
            }
        });
        ui.horizontal_wrapped(|ui| {
            picker(ui, "PC", &mut self.filters.host, &self.view.hosts);
            picker(ui, "User", &mut self.filters.user, &self.view.users);
            picker(ui, "Application", &mut self.filters.app, &self.view.apps);
        });
        ui.horizontal_wrapped(|ui| {
            for kind in Kind::EVERY {
                let n = self.view.counts.get(kind.label()).copied().unwrap_or(0);
                if ui
                    .selectable_label(self.filters.kind == kind, format!("{}  {n}", kind.label()))
                    .clicked()
                {
                    self.filters.kind = kind;
                }
            }
            ui.checkbox(&mut self.filters.show_routine, "Show routine error reports");
            if self.view.hidden_routine > 0 {
                ui.label(
                    RichText::new(format!("{} hidden", self.view.hidden_routine))
                        .color(theme::MUTED),
                );
            }
        });
        self.refresh();
        if self.showing_limit {
            ui.label(
                RichText::new("Showing the newest 20,000 saved events.")
                    .small()
                    .color(theme::MUTED),
            );
        }
        ui.separator();

        let chosen = self
            .selected
            .as_ref()
            .and_then(|k| self.rows.iter().position(|r| key(&events[r.index]) == *k));
        if let Some(row) = chosen {
            let mut close = false;
            egui::SidePanel::right("event-details")
                .resizable(true)
                .default_width(390.0)
                .width_range(300.0..=560.0)
                .show_inside(ui, |ui| {
                    close = ui.button("Close details").clicked();
                    egui::ScrollArea::vertical().show(ui, |ui| self.details(ui, events, row));
                });
            if close {
                self.selected = None;
            }
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::none())
            .show_inside(ui, |ui| self.table(ui, events));
        actions
    }

    fn table(&mut self, ui: &mut egui::Ui, events: &[StoredEvent]) {
        if self.view.groups.is_empty() {
            ui.label(
                "Nothing matches. Clear filters, widen the time range, or check Collection health.",
            );
            return;
        }
        ui.style_mut().interaction.selectable_labels = false;
        let mut clicked = None;
        let (view, rows, selected) = (&self.view, &self.rows, &self.selected);
        TableBuilder::new(ui)
            .striped(true)
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::exact(130.0))
            .column(Column::initial(125.0).clip(true).resizable(true))
            .column(Column::initial(115.0).clip(true).resizable(true))
            .column(Column::initial(175.0).clip(true).resizable(true))
            .column(Column::remainder().clip(true))
            .header(28.0, |mut header| {
                for title in ["When", "PC", "User", "Application", "What happened"] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(32.0, view.groups.len(), |mut line| {
                    let group = &view.groups[line.index()];
                    let r = &rows[group.rows[0]];
                    let event = &events[r.index];
                    line.set_selected(selected.as_ref() == Some(&key(event)));
                    line.col(|ui| {
                        ui.label(local(r));
                    });
                    line.col(|ui| {
                        ui.label(&r.host);
                    });
                    line.col(|ui| {
                        ui.label(if r.user.is_empty() {
                            "-"
                        } else {
                            short_name(&r.user)
                        });
                    });
                    line.col(|ui| {
                        ui.label(if r.app.is_empty() { "-" } else { &r.app });
                    });
                    line.col(|ui| {
                        let color = match r.severity {
                            0 => theme::MUTED,
                            1 => theme::WARNING,
                            _ => theme::ERROR,
                        };
                        let (dot, _) =
                            ui.allocate_exact_size(egui::vec2(10.0, 10.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot.center(), 4.0, color);
                        if group.rows.len() > 1 {
                            ui.strong(format!("{} times", group.rows.len()));
                        }
                        ui.label(&r.what);
                    });
                    if line.response().clicked() {
                        clicked = Some(key(event));
                    }
                });
            });
        if clicked.is_some() {
            self.selected = clicked;
        }
    }

    fn details(&self, ui: &mut egui::Ui, events: &[StoredEvent], row: usize) {
        let r = &self.rows[row];
        let e = &events[r.index];
        ui.heading(&r.what);
        egui::Grid::new("event-facts")
            .num_columns(2)
            .show(ui, |ui| {
                for (name, value) in [
                    ("When", local(r)),
                    ("PC", r.host.clone()),
                    ("User", format!("{} ({})", r.user, r.user_source)),
                    ("Application", r.app.clone()),
                    ("Event", format!("{} from {}", e.event_id, e.provider)),
                    ("Log", e.channel.clone()),
                ] {
                    ui.label(RichText::new(name).color(theme::MUTED));
                    ui.add(egui::Label::new(value).wrap());
                    ui.end_row();
                }
            });
        ui.separator();
        ui.strong("Everything Windows recorded");
        if let Some(parsed) = parse_events(&e.raw_xml).first() {
            for (name, value) in parsed
                .data
                .iter()
                .filter(|(_, v)| !v.is_empty() && *v != "-")
            {
                ui.add(egui::Label::new(format!("{name}: {value}")).wrap());
            }
        }
        if ui.button("Copy raw XML").clicked() {
            ui.output_mut(|o| o.copied_text = e.raw_xml.clone());
        }
        ui.separator();
        ui.strong("Same PC, five minutes before and after");
        for other in self
            .rows
            .iter()
            .filter(|o| {
                o.host == r.host
                    && o.index != r.index
                    && (o.time - r.time).num_seconds().abs() <= 300
            })
            .take(25)
        {
            let time = other.time.with_timezone(&chrono::Local).format("%H:%M:%S");
            ui.add(egui::Label::new(format!("{time}  {}", other.what)).wrap());
        }
    }

    fn applications(&mut self, ui: &mut egui::Ui) {
        ui.heading("Applications");
        ui.label("Applications involved in the current time range. Select one to open Activity filtered to that application.");
        let list = summarize(self.rows.iter(), |r| r.app.to_lowercase());
        if list.is_empty() {
            ui.weak("No application events match the current time range.");
            return;
        }
        let mut selected = None;
        TableBuilder::new(ui)
            .striped(true)
            .sense(egui::Sense::click())
            .column(Column::initial(190.0).clip(true))
            .column(Column::exact(90.0))
            .column(Column::exact(90.0))
            .column(Column::exact(110.0))
            .column(Column::initial(170.0).clip(true))
            .header(28.0, |mut h| {
                for title in [
                    "Application",
                    "Crashes / freezes",
                    "PCs affected",
                    "Last time",
                    "Last problem",
                ] {
                    h.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(30.0, list.len(), |mut row| {
                    let (name, summary) = &list[row.index()];
                    row.col(|ui| {
                        ui.label(name);
                    });
                    row.col(|ui| {
                        ui.label(summary.problems.to_string());
                    });
                    row.col(|ui| {
                        ui.label(summary.pcs.len().to_string());
                    });
                    row.col(|ui| {
                        ui.label(
                            summary
                                .last
                                .map(|t| {
                                    t.with_timezone(&chrono::Local)
                                        .format("%d %b %H:%M")
                                        .to_string()
                                })
                                .unwrap_or_else(|| "-".into()),
                        );
                    });
                    row.col(|ui| {
                        ui.label(&summary.last_what);
                    });
                    if row.response().clicked() {
                        selected = Some(name.clone());
                    }
                });
            });
        if let Some(app) = selected {
            self.filters.app = Some(app);
            self.page = Some(Page::Activity);
        }
    }

    fn users(&mut self, ui: &mut egui::Ui) {
        ui.heading("Users");
        ui.label("Users attributed to the saved events, including clearly labelled inferences.");
        let list = summarize(self.rows.iter(), |r| short_name(&r.user).to_lowercase());
        if list.is_empty() {
            ui.weak("No user-attributed events match the current time range.");
            return;
        }
        let mut selected = None;
        TableBuilder::new(ui)
            .striped(true)
            .sense(egui::Sense::click())
            .column(Column::initial(190.0).clip(true))
            .column(Column::exact(90.0))
            .column(Column::exact(110.0))
            .column(Column::exact(110.0))
            .column(Column::initial(170.0).clip(true))
            .header(28.0, |mut h| {
                for title in ["User", "Events", "Failed sign-ins", "PCs used", "Last seen"] {
                    h.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(30.0, list.len(), |mut row| {
                    let (name, summary) = &list[row.index()];
                    row.col(|ui| {
                        ui.label(name);
                    });
                    row.col(|ui| {
                        ui.label(summary.events.to_string());
                    });
                    row.col(|ui| {
                        ui.label(summary.failed_sign_ins.to_string());
                    });
                    row.col(|ui| {
                        ui.label(summary.pcs.len().to_string());
                    });
                    row.col(|ui| {
                        ui.label(
                            summary
                                .last
                                .map(|t| {
                                    t.with_timezone(&chrono::Local)
                                        .format("%d %b %H:%M")
                                        .to_string()
                                })
                                .unwrap_or_else(|| "-".into()),
                        );
                    });
                    if row.response().clicked() {
                        selected = Some(name.clone());
                    }
                });
            });
        if let Some(user) = selected {
            self.filters.user = Some(user);
            self.page = Some(Page::Activity);
        }
    }

    fn health(&self, ui: &mut egui::Ui, health: &[Health]) {
        ui.heading("Collection health");
        ui.label("Collection problems are separate from an empty event list. Resolve these endpoint or log permissions before interpreting silence.");
        if health.is_empty() {
            ui.weak("No collection attempts yet. Select online endpoints and leave this page open for a poll.");
        }
        for h in health {
            let state = if h.status == "OK" {
                "OK"
            } else {
                "Needs attention"
            };
            let detail = if h.status == "OK" && h.error.is_empty() {
                format!("{}: collected {} event(s).", h.channel, h.count)
            } else if h.error.to_ascii_lowercase().contains("access denied") {
                format!("{}: access denied. The account needs Event Log Readers or administrator rights.", h.channel)
            } else {
                format!("{}: {}", h.channel, h.error)
            };
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    if state == "OK" {
                        theme::OK
                    } else {
                        theme::WARNING
                    },
                    state,
                );
                ui.label(format!("{} · {} · {}", h.host, h.ip, detail));
            });
        }
        ui.separator();
        ui.heading("Setup notes");
        ui.label("Remote Event Log collection requires the target firewall rule and an account allowed to read the requested log. LAN Admin Central only copies setup commands; it never changes target policy automatically.");
        ui.label("Logs cannot recover records written before auditing was enabled or after a log was overwritten. USB, file access, and lock/unlock events require matching audit policy. Domain-controller authentication events require an explicitly configured controller target.");
    }
}
