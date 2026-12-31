#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod activity;
mod collect;
mod event_ui;
mod event_view;
mod events;
mod fetch;
mod live;
mod live_cards;
mod model;
mod ops;
mod reclassify;
mod store;
mod ui;

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use model::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

const GREEN: Color32 = ui::theme::OK;
const RED: Color32 = ui::theme::ERROR;
const GREY: Color32 = ui::theme::MUTED;
const BLUE: Color32 = ui::theme::ACCENT;
const ORANGE: Color32 = ui::theme::WARNING;
const DARKRED: Color32 = ui::theme::ERROR;
const TEAL: Color32 = ui::theme::ACCENT;
const SLATE: Color32 = ui::theme::BORDER;

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    All,
    Online,
    Offline,
    LiveMonitor,
    Monitoring,
    Actions,
    ActivityLog,
}

struct ResultEntry {
    ip: String,
    ok: bool,
    title: String,
    text: String,
    msi_products: Vec<(String, String)>,
    installed_apps: Vec<InstalledApp>,
}

struct RunningAction {
    label: String,
    hosts: Vec<String>,
    started: Instant,
    stop: Arc<AtomicBool>,
    finished: usize,
    succeeded: usize,
    failed: usize,
}

fn monitor_db_path() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("LanAdminCentral").join("monitor.db")
}

fn open_monitor_db() -> rusqlite::Result<rusqlite::Connection> {
    let path = monitor_db_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = rusqlite::Connection::open(path)?;
    // Keep legacy tables for existing installations; new collection writes
    // only to the event-centric tables created by store::migrate.
    conn.execute_batch("CREATE TABLE IF NOT EXISTS monitor_snapshots(id INTEGER PRIMARY KEY AUTOINCREMENT,ip TEXT NOT NULL,collected_at TEXT NOT NULL,ok INTEGER NOT NULL,summary TEXT NOT NULL,event_text TEXT NOT NULL); CREATE TABLE IF NOT EXISTS monitor_cursors(ip TEXT NOT NULL,channel TEXT NOT NULL,record_id INTEGER NOT NULL,PRIMARY KEY(ip,channel));")?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS monitor_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            collected_at TEXT NOT NULL,
            ok INTEGER NOT NULL,
            summary TEXT NOT NULL,
            event_text TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_monitor_snapshots_ip ON monitor_snapshots(ip, id DESC);",
    )?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS monitor_cursors (
            ip TEXT NOT NULL,
            channel TEXT NOT NULL,
            record_id INTEGER NOT NULL,
            PRIMARY KEY(ip, channel)
        );",
    )?;
    Ok(conn)
}

fn read_audit_store() -> (Vec<store::StoredEvent>, Vec<store::Health>) {
    let Ok(db) = open_monitor_db() else {
        return (Vec::new(), Vec::new());
    };
    let _ = store::migrate(&db);
    (
        store::events(&db).unwrap_or_default(),
        store::health(&db).unwrap_or_default(),
    )
}

struct App {
    tx: Tx,
    rx: Receiver<Event>,

    devices: BTreeMap<u32, Device>,
    selected: HashSet<Ipv4Addr>,

    subnet: String,
    route_warning: Option<String>,
    probe_ports: bool,
    threads: usize,
    scanning: bool,
    scan_stop: Arc<AtomicBool>,
    progress: (usize, usize),
    last_scan: String,
    identity: String,
    scan_range: HashSet<u32>,
    sparse: bool,
    name_edit: String,
    bulk_cancels: HashMap<u64, RunningAction>,
    next_bulk_id: u64,

    tab: Tab,
    filter: String,
    activity_log_filter: String,
    map_zoom: f32,
    endpoint_picker_filter: String,
    endpoint_picker_status: String,
    live: live::LiveMonitor,
    live_detail: Option<String>,
    live_detail_tab: String,
    live_process_filter: String,
    live_process_sort: String,
    live_fleet_filter: String,
    live_fleet_sort: String,
    audit_rows: Vec<store::StoredEvent>,
    audit_health: Vec<store::Health>,
    event_page: event_ui::EventPage,
    audit_in_flight: HashSet<String>,
    audit_host_due: HashMap<String, Instant>,

    creds: Creds,
    host_creds: HashMap<String, Creds>,
    cred_edit: Creds,
    cred_apply_selected: bool,
    reveal_cred_password: bool,
    show_creds: bool,
    test_ip: String,

    show_msg: bool,
    msg_text: String,
    msg_secs: u32,
    msg_custom_title: bool,
    msg_title: String,
    msg_show_time: bool,

    power_kind: Option<bool>, // Some(true)=restart, Some(false)=shutdown
    power_delay: u32,
    power_text: String,

    show_ps: bool,
    ps_cmd: String,
    show_command: bool,
    quick_text: String,
    quick_text_app: String,
    quick_apps: Vec<InstalledApp>,
    quick_apps_host: String,
    quick_apps_status: Option<String>,
    quick_app_selected: Option<usize>,
    quick_manual_app: String,
    quick_web_input: String,
    quick_fullscreen: bool,
    quick_autoplay: bool,
    show_svc: bool,
    svc_name: String,
    show_proc: bool,
    proc_target: String,
    proc_only_unresponsive: bool,
    process_rows: Vec<(String, ProcessInfo)>,
    process_poll_pending: usize,
    process_status: HashMap<String, (bool, String)>,
    process_poll_interval_secs: u64,
    process_poll_had_failure: bool,
    show_evtlog: bool,
    evtlog_name: String,
    evtlog_count: u32,
    show_software: bool,
    msi_path: String,
    exe_path: String,
    exe_args: String,
    exe_per_user: bool,
    uninstall_code: String,
    uninstall_name: String,

    show_add: bool,
    add_text: String,

    results: Vec<ResultEntry>,
    show_results: bool,
    results_title: String,

    details: Option<Ipv4Addr>,
    confirm: Option<(String, Box<dyn FnOnce(&mut App)>)>,

    log: Vec<String>,
    show_log: bool,
    minimized_windows: HashSet<String>,
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1360.0, 760.0])
            .with_min_inner_size([1100.0, 640.0])
            .with_resizable(true)
            .with_maximize_button(true)
            .with_icon(Arc::new(ui::icons::app_icon())),
        ..Default::default()
    };
    eframe::run_native(
        "LAN Admin",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}

fn action_button(ui: &mut egui::Ui, text: &str, color: Color32) -> bool {
    ui.add_sized(
        [220.0, 28.0],
        egui::Button::new(RichText::new(text).color(Color32::WHITE)).fill(color),
    )
    .clicked()
}

fn dialog_titlebar(ui: &mut egui::Ui, title: &str) -> (bool, bool) {
    let mut minimize = false;
    let mut close = false;
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).strong().size(17.0));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add_sized([26.0, 24.0], egui::Button::new("×"))
                .on_hover_text("Close window")
                .clicked()
            {
                close = true;
            }
            if ui
                .add_sized([26.0, 24.0], egui::Button::new("—"))
                .on_hover_text("Minimize to the bottom bar")
                .clicked()
            {
                minimize = true;
            }
        });
    });
    ui.separator();
    (minimize, close)
}

fn compact_event_cell(value: &str, max_chars: usize) -> String {
    let mut chars = value.chars();
    let compact: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{}…", compact)
    } else {
        compact
    }
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}
fn fmt_rate(bytes_per_sec: u64) -> String {
    format!("{}/s", fmt_bytes(bytes_per_sec))
}
fn local_event_time(utc: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(utc)
        .map(|t| {
            t.with_timezone(&chrono::Local)
                .format("%d %b %Y %H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|_| "Time unavailable".into())
}

fn csv_cell(value: &str) -> String {
    let escaped = value.replace('"', "\"\"");
    let safe = if matches!(
        value.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    ) {
        format!("'{}", escaped)
    } else {
        escaped
    };
    format!("\"{}\"", safe)
}

fn inventory_status_message(message: &str, hint: Option<&str>) -> Option<String> {
    let detail = hint.unwrap_or(message).to_ascii_lowercase();
    if message.to_ascii_lowercase().contains("partial") {
        Some(
            if detail.contains("1311") || detail.contains("domain isn't available") {
                "Some entries were read, but the full scan could not access the target share: Windows cannot reach the domain controller (error 1311). See the execution log for details.".into()
            } else {
                "Some entries were read, but the full registry scan did not finish. See the execution log for details.".into()
            },
        )
    } else if message.to_ascii_lowercase().contains("could not read") {
        Some("The target did not return its installed-program list. See the execution log for details.".into())
    } else {
        None
    }
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (tx_raw, rx) = mpsc::channel();
        let tx = Tx::new(tx_raw, cc.egui_ctx.clone());
        ui::theme::install(&cc.egui_ctx);
        let id_tx = tx.clone();
        std::thread::spawn(move || id_tx.send(Event::Identity(ops::identity())));
        let mut app = App {
            tx,
            rx,
            devices: BTreeMap::new(),
            selected: HashSet::new(),
            subnet: ops::detect_local_subnet(),
            route_warning: None,
            probe_ports: true,
            // A moderate pool reduces SYN/ping bursts on Wi-Fi APs and small office
            // switches while still keeping a /24 scan parallel and responsive.
            threads: 64,
            scanning: false,
            scan_stop: Arc::new(AtomicBool::new(false)),
            progress: (0, 0),
            last_scan: String::from("never"),
            identity: String::from("checking..."),
            scan_range: HashSet::new(),
            sparse: false,
            name_edit: String::new(),
            bulk_cancels: HashMap::new(),
            next_bulk_id: 1,
            // Start in the new monitoring workspace so the first launch shows the
            // endpoint-health feature rather than the legacy inventory table.
            tab: Tab::All,
            filter: String::new(),
            activity_log_filter: String::new(),
            map_zoom: 1.0,
            endpoint_picker_filter: String::new(),
            endpoint_picker_status: "All endpoints".to_string(),
            live: live::LiveMonitor::default(),
            live_detail: None,
            live_detail_tab: "Overview".into(),
            live_process_filter: String::new(),
            live_process_sort: "CPU".into(),
            live_fleet_filter: String::new(),
            live_fleet_sort: "Name".into(),
            audit_rows: Vec::new(),
            audit_health: Vec::new(),
            event_page: event_ui::EventPage::default(),
            audit_in_flight: HashSet::new(),
            audit_host_due: HashMap::new(),
            creds: Creds::default(),
            host_creds: HashMap::new(),
            cred_edit: Creds::default(),
            cred_apply_selected: false,
            reveal_cred_password: false,
            show_creds: false,
            test_ip: String::new(),
            show_msg: false,
            msg_text: String::new(),
            msg_secs: 30,
            msg_custom_title: false,
            msg_title: String::from("IT Department Notice"),
            msg_show_time: true,
            power_kind: None,
            power_delay: 60,
            power_text: String::from("Your computer will restart shortly. Please save your work."),
            show_ps: false,
            ps_cmd: String::from("Get-Date"),
            show_command: false,
            quick_text: String::new(),
            quick_text_app: String::new(),
            quick_apps: Vec::new(),
            quick_apps_host: String::new(),
            quick_apps_status: None,
            quick_app_selected: None,
            quick_manual_app: String::new(),
            quick_web_input: String::new(),
            quick_fullscreen: true,
            quick_autoplay: true,
            show_svc: false,
            svc_name: String::new(),
            show_proc: false,
            proc_target: String::new(),
            proc_only_unresponsive: false,
            process_rows: Vec::new(),
            process_poll_pending: 0,
            process_status: HashMap::new(),
            process_poll_interval_secs: 5,
            process_poll_had_failure: false,
            show_evtlog: false,
            evtlog_name: String::from("System"),
            evtlog_count: 20,
            show_software: false,
            msi_path: String::new(),
            exe_path: String::new(),
            exe_args: String::new(),
            exe_per_user: true,
            uninstall_code: String::new(),
            uninstall_name: String::new(),
            show_add: false,
            add_text: String::new(),
            results: Vec::new(),
            show_results: false,
            results_title: String::new(),
            details: None,
            confirm: None,
            log: Vec::new(),
            show_log: false,
            minimized_windows: HashSet::new(),
        };
        if let Ok(mut db) = open_monitor_db() {
            let _ = store::migrate(&db);
            let _ = reclassify::reclassify_once(&mut db);
            let tx = app.tx.clone();
            std::thread::spawn(move || {
                let (rows, health) = read_audit_store();
                tx.send(Event::AuditCollected {
                    ip: String::new(),
                    rows,
                    health,
                });
            });
        }
        app.log("Ready. Click 'My networks' (or type a range) and Scan, tick hosts, then use the actions on the left. Blank credentials use the current Windows login; workgroup PCs still require an account the target accepts.");
        app.log(format!("Audit log: {}", ops::audit_path().display()));
        app
    }

    fn log(&mut self, s: impl Into<String>) {
        let line = format!("{}  {}", now_hms(), s.into());
        ops::audit(&line);
        self.log.push(line);
        if self.log.len() > 3000 {
            self.log.drain(0..500);
        }
    }

    fn ask(&mut self, text: String, f: impl FnOnce(&mut App) + 'static) {
        self.confirm = Some((text, Box::new(f)));
    }

    /// IP -> the string WinRM should connect to for that host: its resolved hostname
    /// when the scan found one (lets Kerberos authenticate with your current Windows
    /// login, no TrustedHosts or password needed), else the bare IP (needs TrustedHosts
    /// + explicit credentials - a Windows rule for IP targets, not something this tool
    /// can remove).
    fn winrm_targets(&self) -> HashMap<String, String> {
        self.devices
            .values()
            .map(|d| {
                let t = d
                    .hostname
                    .clone()
                    .filter(|h| !h.trim().is_empty())
                    .unwrap_or_else(|| d.ip.to_string());
                (d.ip.to_string(), t)
            })
            .collect()
    }

    fn selected_ips(&self) -> Vec<String> {
        let mut v: Vec<Ipv4Addr> = self
            .selected
            .iter()
            .copied()
            .filter(|ip| self.devices.contains_key(&u32::from(*ip)))
            .collect();
        v.sort();
        v.into_iter().map(|i| i.to_string()).collect()
    }

    fn ui_endpoint_picker(&mut self, ui: &mut egui::Ui, id: &'static str) {
        let selected_count = self.selected.len();
        let endpoints: Vec<Device> = self.devices.values().cloned().collect();
        egui::CollapsingHeader::new(format!("Targets · {} selected", selected_count))
            .id_salt(id)
            .default_open(true)
            .show(ui, |ui| {
                if endpoints.is_empty() {
                    ui.label(
                        RichText::new("No endpoints loaded. Scan a network first.").color(GREY),
                    );
                    if ui.button("Go to Network").clicked() {
                        self.tab = Tab::All;
                    }
                    return;
                }
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.endpoint_picker_filter)
                            .desired_width(190.0)
                            .hint_text("Filter endpoints"),
                    );
                    egui::ComboBox::from_id_salt((id, "status"))
                        .selected_text(&self.endpoint_picker_status)
                        .show_ui(ui, |ui| {
                            for filter in ["All endpoints", "Online", "Offline"] {
                                ui.selectable_value(
                                    &mut self.endpoint_picker_status,
                                    filter.to_string(),
                                    filter,
                                );
                            }
                        });
                    if ui.button("Select online").clicked() {
                        let q = self.endpoint_picker_filter.trim().to_lowercase();
                        self.selected.extend(
                            endpoints
                                .iter()
                                .filter(|d| {
                                    d.status == Status::Online
                                        && (q.is_empty()
                                            || d.ip.to_string().contains(&q)
                                            || d.hostname
                                                .as_deref()
                                                .unwrap_or("")
                                                .to_lowercase()
                                                .contains(&q))
                                })
                                .map(|d| d.ip),
                        );
                    }
                    if ui.button("Select all shown").clicked() {
                        let q = self.endpoint_picker_filter.trim().to_lowercase();
                        self.selected.extend(
                            endpoints
                                .iter()
                                .filter(|d| {
                                    (self.endpoint_picker_status == "All endpoints"
                                        || (self.endpoint_picker_status == "Online"
                                            && d.status == Status::Online)
                                        || (self.endpoint_picker_status == "Offline"
                                            && d.status == Status::Offline))
                                        && (q.is_empty()
                                            || d.ip.to_string().contains(&q)
                                            || d.hostname
                                                .as_deref()
                                                .unwrap_or("")
                                                .to_lowercase()
                                                .contains(&q))
                                })
                                .map(|d| d.ip),
                        );
                    }
                    if ui.button("Clear").clicked() {
                        self.selected.clear();
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .max_height(180.0)
                    .show(ui, |ui| {
                        let q = self.endpoint_picker_filter.trim().to_lowercase();
                        for device in &endpoints {
                            let name = device.hostname.as_deref().unwrap_or("Name unavailable");
                            if self.endpoint_picker_status == "Online"
                                && device.status != Status::Online
                                || self.endpoint_picker_status == "Offline"
                                    && device.status != Status::Offline
                            {
                                continue;
                            }
                            if !q.is_empty()
                                && !device.ip.to_string().contains(&q)
                                && !name.to_lowercase().contains(&q)
                            {
                                continue;
                            }
                            ui.horizontal(|ui| {
                                let mut checked = self.selected.contains(&device.ip);
                                if ui.checkbox(&mut checked, "").changed() {
                                    if checked {
                                        self.selected.insert(device.ip);
                                    } else {
                                        self.selected.remove(&device.ip);
                                    }
                                }
                                let color = match device.status {
                                    Status::Online => GREEN,
                                    Status::Offline => GREY,
                                    Status::Unknown => ORANGE,
                                };
                                ui.label(
                                    RichText::new(if device.status == Status::Online {
                                        "Online"
                                    } else if device.status == Status::Offline {
                                        "Offline"
                                    } else {
                                        "Unknown"
                                    })
                                    .small()
                                    .strong()
                                    .color(color),
                                );
                                ui.label(RichText::new(name).strong());
                                ui.label(
                                    RichText::new(device.ip.to_string()).monospace().color(GREY),
                                );
                            });
                        }
                    });
            });
    }

    // ---------------- scanning ----------------

    fn start_scan(&mut self, ips: Vec<Ipv4Addr>) {
        if self.scanning {
            self.log("A scan is already running.");
            return;
        }
        if !self.check_route(&ips) {
            return;
        }
        if ips.is_empty() {
            self.log("Nothing to scan.");
            return;
        }
        self.scanning = true;
        self.scan_stop = Arc::new(AtomicBool::new(false));
        let stop = self.scan_stop.clone();
        let total = ips.len();
        self.progress = (0, total);
        self.log(format!(
            "Scanning {} address(es) from [{}] with {} threads{}...",
            total,
            self.subnet,
            self.threads,
            if self.probe_ports {
                " (deep: ping + ports + ARP)"
            } else {
                " (ping + ARP)"
            }
        ));
        let done = Arc::new(AtomicUsize::new(0));
        let probe = self.probe_ports;
        let quick = total > 1024;
        self.scan_range = ips.iter().map(|i| u32::from(*i)).collect();
        let tx = self.tx.clone();
        let tx_done = self.tx.clone();
        let work: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |ip: &str| {
            if let Ok(addr) = ip.parse::<Ipv4Addr>() {
                let d = ops::scan_one(addr, probe, quick);
                tx.send(Event::Device(d));
                let n = done.fetch_add(1, Ordering::SeqCst) + 1;
                tx.send(Event::Progress(n, total));
            }
        });
        let items: Vec<String> = ips.iter().map(|i| i.to_string()).collect();
        ops::run_pool(
            items,
            self.threads,
            stop,
            work,
            Box::new(move || {
                // Review the neighbor cache after active probes. A cache-only address
                // is still unconfirmed because ARP entries can be stale.
                tx_done.send(Event::Arp(ops::arp_table()));
                tx_done.send(Event::ScanDone);
            }),
        );
    }

    fn scan_from_input(&mut self) {
        if self.scanning {
            self.log("A scan is already running.");
            return;
        }
        match ops::expand_targets(&self.subnet) {
            Ok(ips) => {
                let mut warn = String::new();
                if let Some(p) = ops::has_public(&ips) {
                    warn.push_str(&format!(
                        "The targets include addresses outside private LAN ranges (for example {}). Only scan networks you are authorised to scan.\n\n",
                        p
                    ));
                }
                if ips.len() > 4096 {
                    warn.push_str(&format!("{} addresses will be probed - this can take several minutes (Stop cancels it).\n\n", ips.len()));
                }
                if warn.is_empty() {
                    self.begin_scan(ips);
                } else {
                    warn.push_str("Continue?");
                    self.ask(warn, move |app| app.begin_scan(ips));
                }
            }
            Err(e) => self.log(format!("Target error: {}", e)),
        }
    }

    fn begin_scan(&mut self, ips: Vec<Ipv4Addr>) {
        if !self.check_route(&ips) {
            return;
        }
        self.devices.clear();
        self.selected.clear();
        // Big sweeps only keep hosts that answered (a /16 would otherwise be 65k table rows).
        self.sparse = ips.len() > 2048;
        if !self.sparse {
            for ip in &ips {
                self.devices.insert(u32::from(*ip), Device::new(*ip));
            }
        }
        self.start_scan(ips);
    }

    fn rescan_offline(&mut self) {
        let ips: Vec<Ipv4Addr> = self
            .devices
            .values()
            .filter(|d| d.status == Status::Offline || d.detect == "ARP cache only (unconfirmed)")
            .map(|d| d.ip)
            .collect();
        if ips.is_empty() {
            self.log("No offline hosts to rescan.");
        } else if !self.check_route(&ips) {
            return;
        } else {
            self.start_scan(ips);
        }
    }

    fn check_route(&mut self, ips: &[Ipv4Addr]) -> bool {
        if let Some(warning) = ops::route_conflict_for_targets(ips) {
            let changed = self.route_warning.as_deref() != Some(warning.as_str());
            self.route_warning = Some(warning.clone());
            if changed {
                self.log(format!("Network route conflict: {}", warning));
            }
            false
        } else {
            self.route_warning = None;
            true
        }
    }

    // ---------------- multi-device actions ----------------

    fn bulk<F>(&mut self, label: &str, panel: bool, f: F)
    where
        F: Fn(&Creds, &str) -> ActionResult + Send + Sync + 'static,
    {
        let ips = self.selected_ips();
        if ips.is_empty() {
            self.log("Select at least one host first (tick the checkboxes).");
            return;
        }
        self.bulk_on(ips, label, panel, f);
    }

    fn bulk_on<F>(&mut self, ips: Vec<String>, label: &str, panel: bool, f: F)
    where
        F: Fn(&Creds, &str) -> ActionResult + Send + Sync + 'static,
    {
        const MAX_CONCURRENT_ACTION_QUEUES: usize = 4;
        if self.bulk_cancels.len() >= MAX_CONCURRENT_ACTION_QUEUES {
            self.log("Four action queues are already running. Wait for one to finish before starting another.");
            return;
        }
        let route_targets: Vec<Ipv4Addr> = ips.iter().filter_map(|ip| ip.parse().ok()).collect();
        if !self.check_route(&route_targets) {
            return;
        }
        if panel {
            self.results.clear();
            // Installed-software inventory is rendered inside Software Management so
            // scanning and choosing an MSI uninstall stay in the same workflow.
            self.show_results = !(label == "Installed programs" && self.show_software);
            self.results_title = label.to_string();
        }
        self.log(format!(
            ">> {} on {} host(s): {}",
            label,
            ips.len(),
            ips.join(", ")
        ));
        self.log(format!("Local operator: {}", ops::identity()));
        if ips.len() <= 16 {
            for ip in &ips {
                let profile = self.host_creds.get(ip).unwrap_or(&self.creds);
                let source = if self.host_creds.contains_key(ip) {
                    "host profile"
                } else if profile.is_set() {
                    "default profile"
                } else {
                    "current Windows login"
                };
                self.log(format!(
                    "Remote credential for {}: {} ({})",
                    ip,
                    if profile.is_set() {
                        profile.qualified()
                    } else {
                        "current Windows login".to_string()
                    },
                    source
                ));
            }
        } else {
            let profiled = ips
                .iter()
                .filter(|ip| self.host_creds.contains_key(*ip))
                .count();
            self.log(format!(
                "Remote credentials: {} host-specific profile(s); remaining hosts use the default profile or current Windows login",
                profiled
            ));
        }
        let default_creds = Arc::new(self.creds.clone());
        let host_creds = Arc::new(self.host_creds.clone());
        let f = Arc::new(f);
        let tx = self.tx.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let run_id = self.next_bulk_id;
        self.next_bulk_id = self.next_bulk_id.wrapping_add(1).max(1);
        self.bulk_cancels.insert(
            run_id,
            RunningAction {
                label: label.to_string(),
                hosts: ips.clone(),
                started: Instant::now(),
                stop: stop.clone(),
                finished: 0,
                succeeded: 0,
                failed: 0,
            },
        );
        let done_tx = self.tx.clone();
        let work: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |ip: &str| {
            let creds = host_creds.get(ip).unwrap_or(&default_creds);
            let mut r = ops::with_credentials(creds, || (*f)(creds, ip));
            if panel {
                r.panel = true;
            }
            tx.send(Event::BulkResult(run_id, r));
        });
        ops::run_action_pool(
            ips,
            20,
            stop,
            work,
            Box::new(move || done_tx.send(Event::BulkDone(run_id))),
        );
    }

    // ---------------- events ----------------

    fn drain(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                Event::Device(d) => {
                    let key = u32::from(d.ip);
                    let mut d = d;
                    if self.sparse && d.status != Status::Online && !self.devices.contains_key(&key)
                    {
                        continue;
                    }
                    if let Some(old) = self.devices.get(&key) {
                        if d.hostname.is_none() {
                            d.hostname = old.hostname.clone();
                        }
                        if d.mac.is_none() {
                            d.mac = old.mac.clone();
                        }
                        if d.vendor.is_none() {
                            d.vendor = old.vendor.clone();
                        }
                        // Was unconditional, which threw away the logged-in user a deep
                        // scan had just found the moment this same scan's base Device
                        // record (always user: None) landed on top of it. Only fall back
                        // to the old value when the new one didn't find anything.
                        if d.user.is_none() && d.user_state == UserState::NotChecked {
                            d.user = old.user.clone();
                            d.user_state = old.user_state;
                        }
                        d.pending = old.pending.clone();
                    }
                    self.devices.insert(key, d);
                }
                Event::Progress(a, b) => self.progress = (a, b),
                Event::ScanDone => {
                    self.scanning = false;
                    self.last_scan = now_hms();
                    let online = self
                        .devices
                        .values()
                        .filter(|d| d.status == Status::Online)
                        .count();
                    let arp_only = self
                        .devices
                        .values()
                        .filter(|d| d.detect == "ARP cache only (unconfirmed)")
                        .count();
                    let total = self.devices.len();
                    if self.sparse {
                        let scanned = self.progress.1;
                        self.log(format!("Scan finished: {} confirmed online host(s), {} ARP-only candidate(s), among {} scanned addresses.", online, arp_only, scanned));
                    } else {
                        let offline = self
                            .devices
                            .values()
                            .filter(|d| d.status == Status::Offline)
                            .count();
                        self.log(format!("Scan finished: {} confirmed online, {} ARP-only candidate(s), {} offline / {} total.", online, arp_only, offline, total));
                    }
                }
                Event::Log(s) => self.log(s),
                Event::Identity(s) => self.identity = s,
                Event::Metrics { ip, result } => self.live.complete(&ip, result, Instant::now()),
                Event::AuditCollected { ip, rows, health } => {
                    if !ip.is_empty() {
                        self.audit_in_flight.remove(&ip);
                    }
                    let data_changed =
                        self.audit_rows.len() != rows.len()
                            || self.audit_rows.first().map(|e| {
                                (&e.host, &e.channel, e.record_id, &e.time_utc, &e.category)
                            }) != rows.first().map(|e| {
                                (&e.host, &e.channel, e.record_id, &e.time_utc, &e.category)
                            });
                    self.audit_rows = rows;
                    self.audit_health = health;
                    if data_changed {
                        self.event_page.set_data(&self.audit_rows);
                    }
                }
                Event::Arp(list) => {
                    let mut found = 0;
                    for (ip, mac) in list {
                        let key = u32::from(ip);
                        if !self.scan_range.contains(&key) {
                            continue;
                        }
                        let vendor = ops::vendor_for(&mac);
                        let d = self.devices.entry(key).or_insert_with(|| Device::new(ip));
                        if d.status != Status::Online {
                            // `arp -a` includes cached entries, including stale neighbors.
                            // Keep these visible as candidates, but do not claim they replied
                            // during this scan unless ICMP or a TCP handshake confirmed them.
                            d.status = Status::Unknown;
                            d.detect = "ARP cache only (unconfirmed)".to_string();
                            d.last_seen = now_hms();
                            found += 1;
                        }
                        if d.mac.is_none() {
                            d.mac = Some(mac);
                        }
                        if d.vendor.is_none() {
                            d.vendor = vendor;
                        }
                    }
                    if found > 0 {
                        self.log(format!("ARP cache contains {} additional candidate(s) with no active response; entries may be stale, so they are not marked online.", found));
                    }
                }
                Event::Result(r) => self.handle_result(r),
                Event::BulkResult(id, r) => {
                    if let Some(task) = self.bulk_cancels.get_mut(&id) {
                        task.finished += 1;
                        if r.ok {
                            task.succeeded += 1;
                        } else {
                            task.failed += 1;
                        }
                    }
                    self.handle_result(r);
                }
                Event::BulkDone(id) => {
                    if let Some(task) = self.bulk_cancels.remove(&id) {
                        let queued = task.hosts.len().saturating_sub(task.finished);
                        let status = if task.stop.load(Ordering::Relaxed) {
                            format!(
                                "stopped; {} host(s) completed, {} queued host(s) cancelled",
                                task.finished, queued
                            )
                        } else {
                            format!("finished; {} host(s) completed", task.finished)
                        };
                        self.log(format!(
                            "Task complete: {} · {} · {} succeeded · {} failed",
                            task.label, status, task.succeeded, task.failed
                        ));
                    }
                }
            }
        }
    }

    fn handle_result(&mut self, r: ActionResult) {
        if r.action == "processes" {
            self.process_rows
                .extend(r.processes.iter().cloned().map(|row| (r.ip.clone(), row)));
            let detail = r
                .hint
                .as_deref()
                .filter(|hint| !hint.trim().is_empty())
                .map(|hint| format!("{} · {}", r.message, hint))
                .unwrap_or_else(|| r.message.clone());
            self.process_status.insert(r.ip.clone(), (r.ok, detail));
            self.process_poll_had_failure |= !r.ok;
            self.process_poll_pending = self.process_poll_pending.saturating_sub(1);
            if self.process_poll_pending == 0 {
                self.process_poll_interval_secs =
                    if self.process_poll_had_failure { 30 } else { 5 };
                self.process_poll_had_failure = false;
            }
        }
        if r.action == "installed programs" {
            self.quick_apps = r.installed_apps.clone();
            self.quick_apps_host = r.ip.clone();
            self.quick_apps_status = inventory_status_message(&r.message, r.hint.as_deref());
            self.quick_app_selected = None;
        }
        if let Ok(addr) = r.ip.parse::<Ipv4Addr>() {
            if let Some(d) = self.devices.get_mut(&u32::from(addr)) {
                for p in &r.patches {
                    match p {
                        Patch::User(u) => {
                            d.user = u.clone();
                            d.user_state = if u.is_some() {
                                UserState::Found
                            } else {
                                UserState::NoActiveSession
                            };
                        }
                        Patch::UserState(state) => d.user_state = *state,
                        Patch::Hostname(h) => d.hostname = Some(h.clone()),
                        Patch::Pending(p) => d.pending = p.clone(),
                    }
                }
            }
        }
        let tag = if r.warning {
            "WARN"
        } else if r.ok {
            "OK  "
        } else {
            "FAIL"
        };
        self.log(format!("[{}] {} - {}: {}", tag, r.ip, r.action, r.message));
        if let Some(h) = &r.hint {
            if !h.is_empty() {
                self.log(format!("        hint: {}", h));
            }
        }
        if r.panel {
            let mut text = if r.raw.trim().is_empty() {
                r.message.clone()
            } else {
                r.raw.clone()
            };
            if let Some(h) = &r.hint {
                if !h.is_empty() {
                    text.push_str(&format!("\n\nHINT: {}", h));
                }
            }
            let msi_products = if r.action == "installed programs" && r.ok {
                text.lines()
                    .filter_map(|line| {
                        let (left, right) = line.split_once("ProductCode:")?;
                        let code = right.trim();
                        if !code.starts_with('{') || !code.ends_with('}') {
                            return None;
                        }
                        Some((left.trim().to_string(), code.to_string()))
                    })
                    .collect()
            } else {
                Vec::new()
            };
            self.results.push(ResultEntry {
                ip: r.ip.clone(),
                ok: r.ok,
                title: r.message.clone(),
                text,
                msi_products,
                installed_apps: r.installed_apps.clone(),
            });
        }
        if !r.raw.trim().is_empty() {
            let prefix = if r.panel {
                "        output:"
            } else {
                "        detail:"
            };
            for line in r
                .raw
                .lines()
                .filter(|line| !line.trim().is_empty())
                .take(16)
            {
                let line = line.trim();
                let shortened: String = line.chars().take(600).collect();
                self.log(format!("{} {}", prefix, shortened));
            }
            let line_count = r.raw.lines().filter(|line| !line.trim().is_empty()).count();
            if line_count > 16 {
                self.log(format!(
                    "        … {} additional raw line(s) available in the result panel",
                    line_count - 16
                ));
            }
        }
    }

    fn export_csv(&mut self) {
        // A hostname like `=HYPERLINK(...)` would run as a formula if the CSV is opened
        // in Excel/Sheets straight off the network (every field here can come from an
        // untrusted host's NetBIOS/DNS/WMI reply). Prefixing with a tab-safe apostrophe
        // forces it to stay plain text, same as Excel's own CSV-injection guidance.
        let q = |s: &str| {
            let escaped = s.replace('"', "\"\"");
            if escaped.starts_with(['=', '+', '-', '@']) {
                format!("\"'{}\"", escaped)
            } else {
                format!("\"{}\"", escaped)
            }
        };
        let mut out = String::from("IP,Hostname,Status,Latency(ms),MAC,Vendor,LoggedInUser,OS guess,Detected by,Open ports,Pending,Last seen\n");
        for d in self.devices.values() {
            let ports: Vec<String> = d
                .open_ports
                .iter()
                .map(|p| format!("{}({})", p, ops::port_name(*p)))
                .collect();
            let status = match d.status {
                Status::Online => "Online",
                Status::Offline => "Offline",
                Status::Unknown if d.detect == "ARP cache only (unconfirmed)" => {
                    "ARP only (unconfirmed)"
                }
                Status::Unknown => "Not scanned",
            };
            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{}\n",
                d.ip,
                q(d.hostname.as_deref().unwrap_or("")),
                status,
                d.latency_ms
                    .map(|l| format!("{:.0}", l))
                    .unwrap_or_default(),
                d.mac.clone().unwrap_or_default(),
                q(d.vendor.as_deref().unwrap_or("")),
                q(d.user.as_deref().unwrap_or("")),
                q(d.os_guess.as_deref().unwrap_or("")),
                d.detect,
                q(&ports.join(" ")),
                q(d.pending.as_deref().unwrap_or("")),
                d.last_seen
            ));
        }
        let dir = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .map(|p| std::path::PathBuf::from(p).join("Desktop"))
            .ok()
            .filter(|d| d.is_dir())
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let path = dir.join(format!("lan_devices_{}.csv", now_stamp()));
        match std::fs::write(&path, out) {
            Ok(()) => self.log(format!(
                "Exported {} devices to {}",
                self.devices.len(),
                path.display()
            )),
            Err(e) => self.log(format!("Export failed: {}", e)),
        }
    }

    // ---------------- UI: top bar ----------------

    fn ui_top(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui::icons::paint(ui, ui::icons::Icon::Network, TEAL, 25.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("LAN Admin").size(17.0).strong());
                    ui.label(
                        RichText::new("ENDPOINT OPERATIONS")
                            .size(9.0)
                            .strong()
                            .color(GREY),
                    );
                });
                ui.separator();
                ui.label(
                    RichText::new(match self.tab {
                        Tab::All | Tab::Online | Tab::Offline => "NETWORK",
                        Tab::LiveMonitor => "LIVE MONITOR",
                        Tab::Monitoring => "CRASH REPORTS",
                        Tab::Actions => "REMOTE ACTIONS",
                        Tab::ActivityLog => "ACTIVITY LOG",
                    })
                    .small()
                    .strong()
                    .color(TEAL),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let selected_profiles = self
                        .selected
                        .iter()
                        .filter(|ip| self.host_creds.contains_key(&ip.to_string()))
                        .count();
                    let credential_label = if selected_profiles > 0 {
                        format!("{} host profile(s)", selected_profiles)
                    } else if self.creds.is_set() {
                        self.creds.qualified()
                    } else {
                        "Current Windows login".to_string()
                    };
                    if ui.button(&credential_label).clicked() {
                        self.cred_edit = if selected_profiles == 1 {
                            self.selected
                                .iter()
                                .find_map(|ip| self.host_creds.get(&ip.to_string()))
                                .cloned()
                                .unwrap_or_else(|| self.creds.clone())
                        } else {
                            self.creds.clone()
                        };
                        if self.selected.len() == 1 {
                            self.test_ip = self
                                .selected
                                .iter()
                                .next()
                                .map(|ip| ip.to_string())
                                .unwrap_or_default();
                        }
                        self.cred_apply_selected = false;
                        self.reveal_cred_password = false;
                        self.show_creds = true;
                    }
                    ui.label(
                        RichText::new(format!("{}", self.identity))
                            .small()
                            .color(GREY),
                    );
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui::icons::paint(
                            ui,
                            ui::icons::Icon::Activity,
                            Color32::from_rgb(120, 198, 182),
                            14.0,
                        );
                        ui.label(
                            RichText::new("Event reports · 30s while open")
                                .small()
                                .color(Color32::from_rgb(120, 198, 182)),
                        );
                    });
                    ui.add(
                        egui::TextEdit::singleline(&mut self.filter)
                            .desired_width(190.0)
                            .hint_text("Search IP or hostname"),
                    );
                });
            });
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("NETWORK TARGET").small().strong().color(GREY));
                ui.add(
                    egui::TextEdit::singleline(&mut self.subnet)
                        .desired_width(300.0)
                        .hint_text("192.0.2.0/24  |  10.0.0.5-40"),
                );
                if ui
                    .button("My networks")
                    .on_hover_text("Fill in the subnet of every active adapter")
                    .clicked()
                {
                    let nets = ops::local_networks();
                    if nets.is_empty() {
                        self.log("No active IPv4 network adapter found.");
                    } else {
                        self.log(format!("This PC is on: {}", nets.join(", ")));
                        self.subnet = nets.join(" ");
                    }
                }
                ui.checkbox(&mut self.probe_ports, "Deep scan")
                    .on_hover_text("Also probes common TCP ports and NetBIOS names.");
                ui.add(
                    egui::Slider::new(&mut self.threads, 10..=300)
                        .text("threads")
                        .show_value(true),
                );
                if self.scanning {
                    if ui.button("Stop scan").clicked() {
                        self.scan_stop.store(true, Ordering::Relaxed);
                        self.log("Stopping scan...");
                    }
                } else if ui::theme::primary_button(ui, "Scan network").clicked() {
                    self.scan_from_input();
                }
                if ui
                    .add_enabled(!self.scanning, egui::Button::new("Rescan offline"))
                    .clicked()
                {
                    self.rescan_offline();
                }
                if ui.button("Add IPs").clicked() {
                    self.show_add = true;
                }
                if ui.button("Export CSV").clicked() {
                    self.export_csv();
                }
            });
            let total = self.devices.len();
            let online = self
                .devices
                .values()
                .filter(|d| d.status == Status::Online)
                .count();
            let offline = self
                .devices
                .values()
                .filter(|d| d.status == Status::Offline)
                .count();
            let rpc = self.devices.values().filter(|d| d.has_rpc()).count();
            let winrm = self.devices.values().filter(|d| d.has_winrm()).count();
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("{} endpoints", total)).strong());
                ui.label(RichText::new(format!("● {} online", online)).color(GREEN));
                ui.label(RichText::new(format!("● {} offline", offline)).color(GREY));
                ui.label(
                    RichText::new(format!("SMB/RPC {}  ·  WinRM {}", rpc, winrm))
                        .small()
                        .color(GREY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("Last discovery  {}", self.last_scan))
                            .small()
                            .color(GREY),
                    );
                });
            });
            if let Some(warning) = &self.route_warning {
                ui.colored_label(ORANGE, warning);
            }
            ui.add_space(6.0);
        });
    }

    // ---------------- UI: action panel ----------------

    fn ui_left(&mut self, ctx: &egui::Context) {
        if matches!(
            self.tab,
            Tab::All
                | Tab::Online
                | Tab::Offline
                | Tab::LiveMonitor
                | Tab::Monitoring
                | Tab::Actions
                | Tab::ActivityLog
        ) {
            egui::SidePanel::left("actions")
                .resizable(false)
                .exact_width(220.0)
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        ui.add_space(15.0);
                        ui.label(RichText::new("FLEET").small().strong().color(GREY));
                        ui.add_space(5.0);
                        if ui::icons::navigation_button(
                            ui,
                            ui::icons::Icon::Network,
                            "Network",
                            matches!(self.tab, Tab::All | Tab::Online | Tab::Offline),
                        )
                        .clicked()
                        {
                            self.tab = Tab::All;
                        }
                        if ui::icons::navigation_button(
                            ui,
                            ui::icons::Icon::Monitor,
                            "Live monitor",
                            self.tab == Tab::LiveMonitor,
                        )
                        .clicked()
                        {
                            self.tab = Tab::LiveMonitor;
                        }
                        if ui::icons::navigation_button(
                            ui,
                            ui::icons::Icon::Report,
                            "Crash reports",
                            self.tab == Tab::Monitoring,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Monitoring;
                        }
                        ui.add_space(12.0);
                        ui.label(RichText::new("OPERATIONS").small().strong().color(GREY));
                        ui.add_space(5.0);
                        if ui::icons::navigation_button(
                            ui,
                            ui::icons::Icon::Actions,
                            "Remote actions",
                            self.tab == Tab::Actions,
                        )
                        .clicked()
                        {
                            self.tab = Tab::Actions;
                        }
                        if ui::icons::navigation_button(
                            ui,
                            ui::icons::Icon::Activity,
                            "Activity log",
                            self.tab == Tab::ActivityLog,
                        )
                        .clicked()
                        {
                            self.tab = Tab::ActivityLog;
                            self.show_log = false;
                        }
                        if !matches!(
                            self.tab,
                            Tab::All
                                | Tab::Online
                                | Tab::Offline
                                | Tab::LiveMonitor
                                | Tab::Monitoring
                                | Tab::Actions
                                | Tab::ActivityLog
                        ) {
                            ui.separator();
                            ui.label(RichText::new("TARGETS").small().strong().color(GREY));
                            ui.label(
                                RichText::new(format!(
                                    "{} online  /  {} total",
                                    self.devices
                                        .values()
                                        .filter(|d| d.status == Status::Online)
                                        .count(),
                                    self.devices.len()
                                ))
                                .strong(),
                            );
                            ui.label(
                                RichText::new(format!("{} selected", self.selected.len()))
                                    .color(GREY),
                            );
                            ui.horizontal(|ui| {
                                if ui.small_button("Select online").clicked() {
                                    self.selected = self
                                        .devices
                                        .values()
                                        .filter(|d| d.status == Status::Online)
                                        .map(|d| d.ip)
                                        .collect();
                                }
                                if ui.small_button("Clear").clicked() {
                                    self.selected.clear();
                                }
                            });
                            ui.add_space(6.0);

                            ui.label(
                                RichText::new("REMOTE RESPONSE")
                                    .small()
                                    .strong()
                                    .color(GREY),
                            );
                            let enabled = !self.selected.is_empty();
                            if ui
                                .add_enabled(enabled, egui::Button::new("Process manager"))
                                .clicked()
                            {
                                self.show_proc = true;
                            }
                            if ui
                                .add_enabled(
                                    enabled,
                                    egui::Button::new("Service controls (in app)"),
                                )
                                .clicked()
                            {
                                self.show_svc = true;
                            }
                            if ui
                                .add_enabled(enabled, egui::Button::new("Open Services console"))
                                .clicked()
                            {
                                let targets = self.winrm_targets();
                                self.bulk("Services console", false, move |c, ip| {
                                    let target = targets.get(ip).map(String::as_str).unwrap_or(ip);
                                    ops::open_services_console(ip, target, c.is_set())
                                });
                            }
                            if ui
                                .add_enabled(
                                    enabled,
                                    egui::Button::new("Deploy / uninstall software"),
                                )
                                .clicked()
                            {
                                self.show_software = true;
                            }
                            if ui
                                .add_enabled(enabled, egui::Button::new("Installed applications"))
                                .clicked()
                            {
                                let targets = self.winrm_targets();
                                self.bulk("Installed programs", true, move |creds, ip| {
                                    ops::installed_programs(
                                        creds,
                                        ip,
                                        targets.get(ip).map(String::as_str).unwrap_or(ip),
                                    )
                                });
                            }
                            if ui
                                .add_enabled(enabled, egui::Button::new("Quick command"))
                                .clicked()
                            {
                                self.show_command = true;
                            }
                            if ui
                                .add_enabled(enabled, egui::Button::new("Remote PowerShell"))
                                .clicked()
                            {
                                self.show_ps = true;
                            }
                            if ui
                                .add_enabled(enabled, egui::Button::new("File manager"))
                                .clicked()
                            {
                                let targets = self.winrm_targets();
                                self.bulk("File Manager", false, move |creds, ip| {
                                    ops::open_file_manager(
                                        creds,
                                        ip,
                                        targets.get(ip).map(String::as_str).unwrap_or(ip),
                                    )
                                });
                            }
                            if ui
                                .add_enabled(enabled, egui::Button::new("Diagnose endpoint"))
                                .clicked()
                            {
                                let targets = self.winrm_targets();
                                self.bulk("Diagnose host", true, move |creds, ip| {
                                    ops::diagnose(
                                        creds,
                                        ip,
                                        targets.get(ip).map(String::as_str).unwrap_or(ip),
                                    )
                                });
                            }
                            ui.add_space(8.0);
                            ui.separator();
                            ui.label(
                                RichText::new("EVENT COLLECTION")
                                    .small()
                                    .strong()
                                    .color(GREY),
                            );
                            ui.label(
                                RichText::new("On-demand Windows logs")
                                    .small()
                                    .color(Color32::from_rgb(120, 198, 182)),
                            );
                        } else {
                            ui.add_space(18.0);
                            ui.separator();
                            egui::Frame::group(ui.style()).show(ui, |card| {
                                card.horizontal(|card| {
                                    ui::icons::paint(
                                        card,
                                        ui::icons::Icon::Activity,
                                        Color32::from_rgb(120, 198, 182),
                                        14.0,
                                    );
                                    card.label(
                                        RichText::new("Event report history")
                                            .small()
                                            .strong()
                                            .color(Color32::from_rgb(120, 198, 182)),
                                    );
                                });
                                card.label(
                                    RichText::new("Windows logs · locally saved")
                                        .small()
                                        .color(GREY),
                                );
                                card.label(
                                    RichText::new(format!(
                                        "{} endpoints discovered",
                                        self.devices.len()
                                    ))
                                    .small()
                                    .color(GREY),
                                );
                            });
                        }
                    });
                });
            return;
        }

        egui::SidePanel::left("actions").resizable(false).exact_width(244.0).show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.add_space(6.0);
                ui.label(RichText::new(format!("Selected hosts: {}", self.selected.len())).strong());
                if !ops::IS_WINDOWS {
                    ui.label(RichText::new("Not running on Windows: message, lock, sign-out, users, details and PowerShell need a Windows PC. Restart/Shutdown/Abort use 'net rpc'.").color(ORANGE).small());
                }
                ui.horizontal(|ui| {
                    if ui.small_button("All").clicked() {
                        self.selected = self.devices.values().map(|d| d.ip).collect();
                    }
                    if ui.small_button("Online").clicked() {
                        self.selected = self
                            .devices
                            .values()
                            .filter(|d| d.status == Status::Online)
                            .map(|d| d.ip)
                            .collect();
                    }
                    if ui.small_button("Clear").clicked() {
                        self.selected.clear();
                    }
                });
                ui.separator();

                ui.label(RichText::new("Message & power").color(GREY));
                if action_button(ui, "Send Message", BLUE) {
                    self.show_msg = true;
                }
                if action_button(ui, "Restart", ORANGE) {
                    self.power_kind = Some(true);
                }
                if action_button(ui, "Shutdown", DARKRED) {
                    self.power_kind = Some(false);
                }
                if action_button(ui, "Abort Pending Restart/Shutdown", SLATE) {
                    let targets = self.winrm_targets();
                    self.bulk("Abort pending job", false, move |c, ip| {
                        ops::abort(c, ip, targets.get(ip).map(|s| s.as_str()).unwrap_or(ip))
                    });
                }

                ui.add_space(6.0);
                ui.label(RichText::new("Sessions").color(GREY));
                if action_button(ui, "Lock Screen", TEAL) {
                    let t = self.winrm_targets();
                    self.bulk("Lock screen", false, move |c, ip| ops::lock_screen(c, ip, t.get(ip).map(|s| s.as_str()).unwrap_or(ip)));
                }
                if action_button(ui, "Disconnect Session (fast lock)", TEAL) {
                    let t = self.winrm_targets();
                    self.bulk("Disconnect session", false, move |c, ip| ops::disconnect(c, ip, t.get(ip).map(|s| s.as_str()).unwrap_or(ip)));
                }
                if action_button(ui, "Sign Out User", DARKRED) {
                    // Snapshot the ticked hosts now, not when "Yes" is clicked - ticks can
                    // change while the confirm dialog is open, and the dialog's own host
                    // count would otherwise no longer match who the action actually runs on.
                    let ips = self.selected_ips();
                    let t = self.winrm_targets();
                    self.ask(format!("Sign out the active user on {} PC(s)? Unsaved work will be lost.", ips.len()), move |app| {
                        app.bulk_on(ips, "Sign out", false, move |c, ip| ops::sign_out(c, ip, t.get(ip).map(|s| s.as_str()).unwrap_or(ip)));
                    });
                }
                if action_button(ui, "Show Logged-in Users", BLUE) {
                    let t = self.winrm_targets();
                    self.bulk("Logged-in users", true, move |c, ip| ops::query_users(c, ip, t.get(ip).map(|s| s.as_str()).unwrap_or(ip)));
                }

                ui.add_space(6.0);
                ui.label(RichText::new("Inspect & run").color(GREY));
                if action_button(ui, "Applications & Quick Command", BLUE) {
                    self.show_command = true;
                }
                if action_button(ui, "System Details", BLUE) {
                    let targets = self.winrm_targets();
                    self.bulk("System details", true, move |c, ip| {
                        let t = targets.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                        ops::system_details(c, ip, &t)
                    });
                }
                if action_button(ui, "Remote PowerShell", BLUE) {
                    self.show_ps = true;
                }
                            if action_button(ui, "Service controls (in app)", BLUE) {
                    self.show_svc = true;
                }
                            if action_button(ui, "Open Services console", BLUE) {
                    let targets = self.winrm_targets();
                    self.bulk("Services console", false, move |c, ip| {
                        let t = targets.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                        ops::open_services_console(ip, &t, c.is_set())
                    });
                }
                if action_button(ui, "Open Event Viewer", BLUE) {
                    // Opens the real Windows Event Viewer connected to each selected host,
                    // instead of this app's own wevtutil-based text panel.
                    let targets = self.winrm_targets();
                    self.bulk("Event Log", false, move |c, ip| {
                        let t = targets.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                        ops::open_event_viewer(ip, &t, c.is_set())
                    });
                }
                if action_button(ui, "Computer Management", BLUE) {
                    // Services, Device Manager, Disk Management, Local Users/Groups and
                    // Event Viewer, all in the one real Windows console, connected to each
                    // selected host.
                    let targets = self.winrm_targets();
                    self.bulk("Computer Management", false, move |c, ip| {
                        let t = targets.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                        ops::open_computer_management(ip, &t, c.is_set())
                    });
                }
                if action_button(ui, "Diagnose Host", SLATE) {
                    let targets = self.winrm_targets();
                    self.bulk("Diagnose", true, move |c, ip| {
                        let t = targets.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                        ops::diagnose(c, ip, &t)
                    });
                }
                if action_button(ui, "File Manager", BLUE) {
                    // Opens the real Windows Explorer on this PC, browsing the target's C$
                    // admin share - same "use the OS's own tool" approach as Event Viewer /
                    // Computer Management above, rather than this app reimplementing a file
                    // browser (and the credentials, permissions and locking all stay exactly
                    // what Explorer itself enforces).
                    let targets = self.winrm_targets();
                    self.bulk("File Manager", false, move |c, ip| {
                        let t = targets.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                        ops::open_file_manager(c, ip, &t)
                    });
                }
                if action_button(ui, "Processes", BLUE) {
                    self.show_proc = true;
                }
                if action_button(ui, "Installed Programs", BLUE) {
                    let targets = self.winrm_targets();
                    self.bulk("Installed programs", true, move |c, ip| {
                        let t = targets.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                        ops::installed_programs(c, ip, &t)
                    });
                }
                if action_button(ui, "Software Deployment", ORANGE) {
                    self.show_software = true;
                }

                ui.add_space(6.0);
                ui.label(RichText::new("No credentials needed").color(GREY));
                if action_button(ui, "Wake-on-LAN", SLATE) {
                    let macs: HashMap<String, String> = self
                        .devices
                        .values()
                        .filter(|d| self.selected.contains(&d.ip))
                        .filter_map(|d| d.mac.clone().map(|m| (d.ip.to_string(), m)))
                        .collect();
                    self.bulk("Wake-on-LAN", false, move |_c, ip| match macs.get(ip) {
                        Some(m) => ops::send_wol(m, ip),
                        None => ActionResult::new(ip, "wake-on-lan", false, "No MAC known for this host - scan it first"),
                    });
                }
                if action_button(ui, "NetBIOS Info", SLATE) {
                    self.bulk("NetBIOS info", false, |_c, ip| ops::netbios(ip));
                }
                if action_button(ui, "Lock THIS PC", SLATE) {
                    let r = ops::lock_local();
                    self.handle_result(r);
                }

                ui.add_space(6.0);
                ui.label(RichText::new("Tools").color(GREY));
                if action_button(ui, "Add selected to TrustedHosts", SLATE) {
                    let hosts = self.selected_ips();
                    if hosts.is_empty() {
                        self.log("Select at least one host first.");
                    } else {
                        let tx = self.tx.clone();
                        self.log("Updating this PC's WinRM TrustedHosts (needs Administrator)...");
                        std::thread::spawn(move || {
                            let r = ops::add_trusted_hosts(&hosts);
                            tx.send(Event::Result(r));
                        });
                    }
                }
                if action_button(ui, "Export CSV (Desktop)", SLATE) {
                    self.export_csv();
                }
                ui.add_space(8.0);
            });
        });
    }

    // ---------------- UI: log + status ----------------

    fn ui_bottom(&mut self, ctx: &egui::Context) {
        if matches!(
            self.tab,
            Tab::LiveMonitor | Tab::Monitoring | Tab::Actions | Tab::ActivityLog
        ) && !self.show_log
            && self.minimized_windows.is_empty()
        {
            return;
        }
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if self.scanning {
                    let frac = if self.progress.1 == 0 {
                        0.0
                    } else {
                        self.progress.0 as f32 / self.progress.1 as f32
                    };
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .desired_width(240.0)
                            .text(format!("{}/{}", self.progress.0, self.progress.1)),
                    );
                } else {
                    ui.label("Idle");
                }
                ui.separator();
                ui.label(format!("{} host(s) selected", self.selected.len()));
                ui.separator();
                if !self.bulk_cancels.is_empty() {
                    if ui.small_button("Stop actions").clicked() {
                        for task in self.bulk_cancels.values() {
                            task.stop.store(true, Ordering::Relaxed);
                        }
                        self.log(
                            "Stop requested for all running task queues. Hosts already in a Windows command are allowed to finish.",
                        );
                    }
                    ui.label(format!("{} action queue(s) running", self.bulk_cancels.len()));
                    ui.separator();
                }
                let t = if self.show_log {
                    "Hide log"
                } else {
                    "Show log"
                };
                if ui.small_button(t).clicked() {
                    self.show_log = !self.show_log;
                }
                if !self.minimized_windows.is_empty() {
                    ui.separator();
                    let minimized: Vec<String> = self.minimized_windows.iter().cloned().collect();
                    for key in minimized {
                        let label = match key.as_str() {
                            "credentials" => "Credentials",
                            "quick" => "Quick Command",
                            "software" => "Software Management",
                            "message" => "Send Message",
                            "power" => "Power action",
                            "powershell" => "Remote PowerShell",
                            "services" => "Services",
                            "processes" => "Processes",
                            "eventlog" => "Event Log",
                            "addips" => "Add IPs",
                            "results" => "Results",
                            "device" => "Device details",
                            _ => "Window",
                        };
                        if ui.small_button(format!("▢ {}", label)).clicked() {
                            self.minimized_windows.remove(&key);
                        }
                    }
                }
            });
        });
        if self.show_log {
            egui::TopBottomPanel::bottom("log")
                .resizable(true)
                .default_height(245.0)
                .min_height(120.0)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Execution log").strong());
                        if ui.small_button("Open full Activity Log").clicked() {
                            self.tab = Tab::ActivityLog;
                        }
                        if ui.small_button("Clear").clicked() {
                            self.log.clear();
                        }
                        if ui.small_button("Copy").clicked() {
                            let all = self.log.join("\n");
                            ui.output_mut(|o| o.copied_text = all);
                        }
                    });
                    egui::ScrollArea::vertical()
                        .stick_to_bottom(true)
                        .auto_shrink([false, false])
                        .scroll_bar_visibility(
                            egui::scroll_area::ScrollBarVisibility::AlwaysVisible,
                        )
                        .show(ui, |ui| {
                            for l in &self.log {
                                let color = if l.contains("[FAIL]") {
                                    RED
                                } else if l.contains("[WARN]") {
                                    Color32::from_rgb(220, 180, 80)
                                } else if l.contains("[OK  ]") {
                                    GREEN
                                } else if l.contains("hint:") {
                                    Color32::from_rgb(220, 180, 80)
                                } else {
                                    ui.visuals().text_color()
                                };
                                ui.label(RichText::new(l).monospace().color(color));
                            }
                        });
                });
        }
    }

    // ---------------- UI: device table ----------------

    fn tick_audit(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        {
            let names = self.winrm_targets();
            let selected = self.selected_ips();
            let mut jobs = Vec::new();
            for ip in selected {
                if self.audit_in_flight.len() + jobs.len() >= 8 {
                    break;
                }
                if self.audit_in_flight.contains(&ip)
                    || self.audit_host_due.get(&ip).is_some_and(|due| now < *due)
                {
                    continue;
                }
                let Some(addr) = ip.parse::<Ipv4Addr>().ok() else {
                    continue;
                };
                let Some(device) = self.devices.get(&u32::from(addr)) else {
                    continue;
                };
                if device.status != Status::Online
                    || !(device.open_ports.contains(&135) || device.open_ports.contains(&445))
                {
                    continue;
                }
                let host = names
                    .get(&ip)
                    .cloned()
                    .or_else(|| device.hostname.clone())
                    .unwrap_or_else(|| ip.clone());
                jobs.push((ip, host));
            }
            let routes: Vec<Ipv4Addr> = jobs.iter().filter_map(|(ip, _)| ip.parse().ok()).collect();
            if !self.check_route(&routes) {
                ctx.request_repaint_after(Duration::from_secs(1));
                return;
            }
            for (ip, host) in jobs {
                self.audit_in_flight.insert(ip.clone());
                self.audit_host_due
                    .insert(ip.clone(), now + Duration::from_secs(30));
                let creds = self.host_creds.get(&ip).unwrap_or(&self.creds).clone();
                let tx = self.tx.clone();
                std::thread::spawn(move || {
                    if let Ok(mut db) = open_monitor_db() {
                        let _ = store::migrate(&db);
                        for (source_index, source) in events::SOURCES.iter().enumerate() {
                            let previous = store::cursor(&db, &host, source_index).ok().flatten();
                            let mut cursor = previous;
                            if let Some(old) = previous {
                                if let Ok((rows, _, _)) =
                                    fetch::fetch(&creds, &host, source, Some(old), 1)
                                {
                                    if rows.is_empty() {
                                        if let Ok(Some(latest)) =
                                            fetch::newest_id(&creds, &host, source)
                                        {
                                            if latest < old {
                                                let _ =
                                                    store::reset_cursor(&db, &host, source_index);
                                                cursor = None;
                                            }
                                        }
                                    }
                                }
                            }
                            match fetch::fetch(&creds, &host, source, cursor, 30) {
                                Ok((batch, max_id, limited)) => {
                                    let inserted = store::insert(&mut db, &host, &batch);
                                    match inserted {
                                        Ok(count) => {
                                            if let Some(id) = max_id {
                                                let _ = store::save_cursor(
                                                    &db,
                                                    &host,
                                                    source_index,
                                                    id,
                                                );
                                            }
                                            let health = store::Health {
                                                host: host.clone(),
                                                ip: ip.clone(),
                                                source: source_index,
                                                channel: source.channel.into(),
                                                status: "OK".into(),
                                                count,
                                                last_success: chrono::Local::now().to_rfc3339(),
                                                error: String::new(),
                                                limited,
                                            };
                                            let _ = store::set_health(&db, &health);
                                        }
                                        Err(e) => {
                                            let health = store::Health {
                                                host: host.clone(),
                                                ip: ip.clone(),
                                                source: source_index,
                                                channel: source.channel.into(),
                                                status: "Database error".into(),
                                                count: 0,
                                                last_success: String::new(),
                                                error: e.to_string(),
                                                limited: false,
                                            };
                                            let _ = store::set_health(&db, &health);
                                        }
                                    }
                                }
                                Err(e) => {
                                    let health = store::Health {
                                        host: host.clone(),
                                        ip: ip.clone(),
                                        source: source_index,
                                        channel: source.channel.into(),
                                        status: e.to_string(),
                                        count: 0,
                                        last_success: String::new(),
                                        error: e.to_string(),
                                        limited: false,
                                    };
                                    let _ = store::set_health(&db, &health);
                                }
                            }
                        }
                    }
                    let (rows, health) = read_audit_store();
                    tx.send(Event::AuditCollected { ip, rows, health });
                });
            }
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    fn load_older_audit(&mut self) {
        let names = self.winrm_targets();
        let hosts = self.selected_ips();
        let route_ips: Vec<Ipv4Addr> = hosts.iter().filter_map(|ip| ip.parse().ok()).collect();
        if !self.check_route(&route_ips) {
            return;
        }
        for ip in hosts {
            if self.audit_in_flight.len() >= 8 {
                break;
            }
            if self.audit_in_flight.contains(&ip) {
                continue;
            }
            let Some(addr) = ip.parse::<Ipv4Addr>().ok() else {
                continue;
            };
            let Some(device) = self.devices.get(&u32::from(addr)) else {
                continue;
            };
            if device.status != Status::Online
                || !(device.open_ports.contains(&135) || device.open_ports.contains(&445))
            {
                continue;
            }
            let host = names
                .get(&ip)
                .cloned()
                .or_else(|| device.hostname.clone())
                .unwrap_or_else(|| ip.clone());
            let creds = self.host_creds.get(&ip).unwrap_or(&self.creds).clone();
            let tx = self.tx.clone();
            self.audit_in_flight.insert(ip.clone());
            std::thread::spawn(move || {
                if let Ok(mut db) = open_monitor_db() {
                    let _ = store::migrate(&db);
                    for source in events::SOURCES {
                        if let Ok(Some(before)) = store::oldest_for_source(&db, &host, source) {
                            if let Ok(batch) = fetch::fetch_older(&creds, &host, source, before) {
                                let _ = store::insert(&mut db, &host, &batch);
                            }
                        }
                    }
                }
                let (rows, health) = read_audit_store();
                tx.send(Event::AuditCollected { ip, rows, health });
            });
        }
    }

    fn ui_endpoint_monitoring(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        self.tick_audit(ctx);
        let action = self
            .event_page
            .show(ui, &self.audit_rows, &self.audit_health);
        if action.load_older {
            self.load_older_audit();
        }
        if action.export {
            self.export_event_page_csv();
        }
        ctx.request_repaint_after(Duration::from_secs(2));
    }

    #[cfg(any())]
    fn ui_endpoint_monitoring_legacy(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        self.tick_audit(ctx);
        ui.label(
            RichText::new("ENDPOINT MONITORING")
                .small()
                .strong()
                .color(TEAL),
        );
        ui.heading("Audit timeline");
        ui.label(RichText::new("Read-only Windows event collection. Each row is a saved event; collection failures are shown separately from an empty result.").color(GREY));
        self.ui_endpoint_picker(ui, "audit-targets");
        ui.horizontal_wrapped(|ui| {
            if ui.button("Select all manageable").clicked() {
                self.selected = self
                    .devices
                    .values()
                    .filter(|d| {
                        d.status == Status::Online
                            && (d.open_ports.contains(&135) || d.open_ports.contains(&445))
                    })
                    .map(|d| d.ip)
                    .collect();
            }
            ui.label(format!(
                "{} selected · up to 8 hosts collected concurrently",
                self.selected.len()
            ));
        });
        let chosen: HashSet<String> = self.selected_ips().into_iter().collect();
        let selected_rows: Vec<store::StoredEvent> = self
            .audit_rows
            .iter()
            .filter(|e| {
                chosen.contains(&e.host)
                    || chosen.contains(
                        &self
                            .audit_health
                            .iter()
                            .find(|h| h.host == e.host)
                            .map(|h| h.ip.clone())
                            .unwrap_or_default(),
                    )
            })
            .cloned()
            .collect();
        let count = |cat: &str| selected_rows.iter().filter(|e| e.category == cat).count();
        ui.horizontal(|ui| {
            for (label, cat, n, color) in [
                ("Logins", "Login", count("Login"), GREEN),
                ("Failed logons", "Failed logon", count("Failed logon"), RED),
                (
                    "Crashes / hangs",
                    "Crash/Hang",
                    count("Crash") + count("Hang"),
                    ORANGE,
                ),
                (
                    "Restarts / bluescreens",
                    "Restart/Bugcheck",
                    count("Restart") + count("Bugcheck"),
                    ORANGE,
                ),
                (
                    "Sharing / USB",
                    "Sharing/USB",
                    count("Sharing") + count("USB"),
                    TEAL,
                ),
            ] {
                if ui
                    .add(
                        egui::Button::new(RichText::new(format!("{label}  {n}")).color(color))
                            .selected(self.audit_category == cat),
                    )
                    .clicked()
                {
                    self.audit_category = if self.audit_category == cat {
                        "All".into()
                    } else {
                        cat.into()
                    };
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            for tab in [
                "Timeline",
                "Sessions",
                "Failed logons",
                "App crashes",
                "System",
                "Sharing + USB",
                "Collection health",
            ] {
                ui.selectable_value(&mut self.audit_view, tab.into(), tab);
            }
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.audit_filter)
                    .hint_text("Filter host, user, app, event, IP"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.audit_user_filter)
                    .desired_width(100.0)
                    .hint_text("User"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.audit_app_filter)
                    .desired_width(100.0)
                    .hint_text("Application"),
            );
            egui::ComboBox::from_id_salt("audit-range")
                .selected_text(&self.audit_time_range)
                .show_ui(ui, |ui| {
                    for x in ["24 hours", "7 days", "30 days", "All saved"] {
                        ui.selectable_value(&mut self.audit_time_range, x.into(), x);
                    }
                });
            if ui.button("Export CSV").clicked() {
                self.export_audit_csv();
            }
            if ui.button("Load older").clicked() {
                self.load_older_audit();
            }
        });
        ui.separator();
        if self.audit_view == "Collection health" {
            let rows = self.audit_health.clone();
            egui::ScrollArea::vertical().show(ui, |ui| {
                egui::Grid::new("audit-health").striped(true).show(ui, |ui| {
                    for h in ["Endpoint", "Source", "Channel", "State", "New events", "Last success", "Details"] { ui.strong(h); } ui.end_row();
                    for h in rows { ui.label(format!("{} · {}", h.host, h.ip)); ui.label(h.source.to_string()); ui.label(h.channel); ui.colored_label(if h.status == "OK" { GREEN } else { ORANGE }, &h.status); ui.label(h.count.to_string()); ui.label(local_event_time(&h.last_success)); ui.label(if h.limited { format!("{} · collection limit reached; older events may be missing", h.error) } else { h.error }); ui.end_row(); }
                });
                if self.audit_health.is_empty() { ui.weak("No collection attempts yet. Select online endpoints and leave this page open for a poll."); }
            });
        } else {
            let filter = self.audit_filter.to_lowercase();
            let range = self.audit_time_range.clone();
            let user_filter = self.audit_user_filter.to_lowercase();
            let app_filter = self.audit_app_filter.to_lowercase();
            let now = chrono::Utc::now();
            let mut rows: Vec<store::StoredEvent> = selected_rows
                .iter()
                .filter(|e| {
                    let category_ok = self.audit_category == "All"
                        || e.category == self.audit_category
                        || (self.audit_category == "Restart/Bugcheck"
                            && ["Restart", "Bugcheck"].contains(&e.category.as_str()))
                        || (self.audit_category == "Crash/Hang"
                            && ["Crash", "Hang", "Error report"].contains(&e.category.as_str()))
                        || (self.audit_category == "Sharing/USB"
                            && ["Sharing", "USB"].contains(&e.category.as_str()));
                    let view_ok = match self.audit_view.as_str() {
                        "Failed logons" => e.category == "Failed logon",
                        "App crashes" => {
                            e.category == "Crash"
                                || e.category == "Hang"
                                || e.category == "Error report"
                        }
                        "System" => [
                            "Restart", "Bugcheck", "Disk", "Service", "Install", "Account",
                            "Security",
                        ]
                        .contains(&e.category.as_str()),
                        "Sharing + USB" => e.category == "Sharing" || e.category == "USB",
                        "Sessions" => {
                            ["Login", "Logout", "Lock", "Session"].contains(&e.category.as_str())
                        }
                        _ => true,
                    };
                    let text_ok = filter.is_empty()
                        || format!(
                            "{} {} {} {} {} {}",
                            e.host, e.user, e.app, e.title, e.detail, e.event_id
                        )
                        .to_lowercase()
                        .contains(&filter);
                    let user_ok =
                        user_filter.is_empty() || e.user.to_lowercase().contains(&user_filter);
                    let app_ok =
                        app_filter.is_empty() || e.app.to_lowercase().contains(&app_filter);
                    let time_ok = chrono::DateTime::parse_from_rfc3339(&e.time_utc)
                        .map(|t| match range.as_str() {
                            "24 hours" => {
                                now.signed_duration_since(t.with_timezone(&chrono::Utc))
                                    .num_hours()
                                    <= 24
                            }
                            "7 days" => {
                                now.signed_duration_since(t.with_timezone(&chrono::Utc))
                                    .num_days()
                                    <= 7
                            }
                            "30 days" => {
                                now.signed_duration_since(t.with_timezone(&chrono::Utc))
                                    .num_days()
                                    <= 30
                            }
                            _ => true,
                        })
                        .unwrap_or(true);
                    category_ok && view_ok && text_ok && user_ok && app_ok && time_ok
                })
                .cloned()
                .collect();
            rows.sort_by(|a, b| b.time_utc.cmp(&a.time_utc));
            if self.audit_view == "Failed logons" {
                let mut grouped: BTreeMap<(String, String, String), Vec<&store::StoredEvent>> =
                    BTreeMap::new();
                for event in rows.iter().filter(|e| e.category == "Failed logon") {
                    grouped
                        .entry((event.host.clone(), event.user.clone(), event.title.clone()))
                        .or_default()
                        .push(event);
                }
                ui.label("Repeated failures are grouped by endpoint, account, and Windows reason; select any row below for the raw record.");
                egui::Grid::new("failed-logon-summary")
                    .striped(true)
                    .show(ui, |ui| {
                        for h in [
                            "Endpoint",
                            "Account",
                            "Reason",
                            "Attempts",
                            "First seen",
                            "Last seen",
                        ] {
                            ui.strong(h);
                        }
                        ui.end_row();
                        for ((host, user, reason), events) in grouped {
                            let first = events
                                .iter()
                                .map(|e| e.time_utc.as_str())
                                .min()
                                .unwrap_or("");
                            let last = events
                                .iter()
                                .map(|e| e.time_utc.as_str())
                                .max()
                                .unwrap_or("");
                            ui.label(host);
                            ui.label(if user.is_empty() {
                                "Not available"
                            } else {
                                &user
                            });
                            ui.label(reason);
                            ui.label(events.len().to_string());
                            ui.label(local_event_time(first));
                            ui.label(local_event_time(last));
                            ui.end_row();
                        }
                    });
                ui.separator();
            }
            if self.audit_view == "Sessions" {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    egui::Grid::new("audit-session-rows").striped(true).show(ui, |ui| {
                        for h in ["User", "Endpoint", "Logon type", "Sign in", "Sign out", "Duration", "State"] { ui.strong(h); } ui.end_row();
                        let mut paired = HashSet::new();
                        for login in rows.iter().filter(|e| e.category == "Login") {
                            let id = if login.linked_logon_id.is_empty() { &login.logon_id } else { &login.linked_logon_id };
                            if !paired.insert((login.host.clone(), id.clone(), login.time_utc.clone())) { continue; }
                            let logout = self.audit_rows.iter().find(|e| e.host == login.host && e.category == "Logout" && (e.logon_id == *id || e.linked_logon_id == *id || e.logon_id == login.logon_id));
                            let boot = self.audit_rows.iter().filter(|e| e.host == login.host && e.category == "Restart" && e.time_utc > login.time_utc).min_by(|a,b| a.time_utc.cmp(&b.time_utc));
                            let end_event = match (logout, boot) { (Some(a), Some(b)) => if a.time_utc < b.time_utc { Some((a, "Closed")) } else { Some((b, "Ended at reboot")) }, (Some(a), None) => Some((a, "Closed")), (None, Some(b)) => Some((b, "Ended at reboot")), _ => None };
                            let end = end_event.map(|(e, _)| local_event_time(&e.time_utc)).unwrap_or_else(|| "—".into());
                            let duration = end_event.and_then(|(e, _)| { let a = chrono::DateTime::parse_from_rfc3339(&login.time_utc).ok()?; let b = chrono::DateTime::parse_from_rfc3339(&e.time_utc).ok()?; Some(format!("{} min", b.signed_duration_since(a).num_minutes().max(0))) }).unwrap_or_else(|| "—".into());
                            let state = end_event.map(|(_, s)| s).unwrap_or("Open or unknown");
                            ui.label(if login.user.is_empty() { "Not available" } else { &login.user }); ui.label(&login.host); ui.label(events::logon_type(&login.logon_type)); ui.label(local_event_time(&login.time_utc)); ui.label(end); ui.label(duration); ui.label(state); ui.end_row();
                        }
                    });
                    ui.weak("Sessions are paired by Windows logon ID where both events were collected. Missing sign-out records can mean the event was not audited or the log was cleared.");
                });
                return;
            }
            ui.columns(2, |cols| {
                egui::ScrollArea::vertical().id_salt("audit-list").scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible).show(&mut cols[0], |ui| {
                    egui::Grid::new("audit-events").striped(true).min_col_width(38.0).spacing([5.0, 5.0]).show(ui, |ui| {
                        for (h, width) in [("Time", 82.0), ("Endpoint", 112.0), ("Type", 92.0), ("User / app", 128.0), ("Event details", 170.0)] { ui.add_sized([width, 20.0], egui::Label::new(RichText::new(h).strong())); } ui.end_row();
                        for e in rows.iter().take(2000) {
                            let key = (e.host.clone(), e.channel.clone(), e.record_id, e.time_utc.clone());
                            let selected = self.audit_selected_key.as_ref() == Some(&key);
                            let time = chrono::DateTime::parse_from_rfc3339(&e.time_utc).map(|t| t.with_timezone(&chrono::Local).format("%H:%M:%S").to_string()).unwrap_or_else(|_| "Time unavailable".into());
                            if ui.add_sized([82.0, 20.0], egui::Button::new(time).selected(selected)).clicked() { self.audit_selected_key = Some(key); }
                            ui.add_sized([112.0, 20.0], egui::Label::new(compact_event_cell(&e.host, 16)));
                            ui.add_sized([92.0, 20.0], egui::Label::new(RichText::new(format!("{} · {}", compact_event_cell(&e.category, 10), e.event_id)).color(if e.severity >= 2 { ORANGE } else { GREY })));
                            let user_app = if !e.user.is_empty() { &e.user } else if !e.app.is_empty() { &e.app } else { "Not available" };
                            ui.add_sized([128.0, 20.0], egui::Label::new(compact_event_cell(user_app, 19)));
                            ui.add_sized([170.0, 32.0], egui::Label::new(compact_event_cell(&format!("{} {}", e.title, e.detail), 46)).wrap());
                            ui.end_row();
                        }
                    });
                    if rows.is_empty() { ui.weak("No saved events match these filters. Check Collection health: unavailable logs are not the same as zero events."); }
                });
                let chosen_event = rows.iter().find(|e| self.audit_selected_key.as_ref().is_some_and(|k| k.0 == e.host && k.1 == e.channel && k.2 == e.record_id && k.3 == e.time_utc)).cloned();
                egui::ScrollArea::vertical().id_salt("audit-details").scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible).show(&mut cols[1], |ui| {
                    ui.heading("Event details");
                    if let Some(e) = chosen_event {
                        ui.strong(format!("{} · Event {}", e.title, e.event_id));
                        ui.label(format!("{} · {} · {}", e.host, e.channel, local_event_time(&e.time_utc)));
                        ui.label(format!("Provider: {}", e.provider));
                        if !e.user.is_empty() { ui.label(format!("User: {}", e.user)); }
                        if !e.app.is_empty() { ui.label(format!("Application: {}", e.app)); }
                        ui.label(format!("Record ID: {}", e.record_id));
                        ui.add(egui::Label::new(&e.detail).wrap());
                        ui.collapsing("Raw event XML", |ui| { ui.add(egui::TextEdit::multiline(&mut e.raw_xml.as_str()).desired_rows(18).code_editor()); if ui.button("Copy raw XML").clicked() { ui.output_mut(|o| o.copied_text = e.raw_xml.clone()); } });
                    } else { ui.weak("Select an event to inspect the full record."); }
                    ui.separator(); ui.heading("Collection setup help");
                    ui.add(egui::Label::new("These commands are shown for an administrator to review and apply through approved policy. LAN Admin only copies them; it never changes target firewall or audit policy.").wrap());
                    for (caption, command) in [("Copy Remote Event Log firewall rule", "netsh advfirewall firewall set rule group=\"Remote Event Log Management\" new enable=yes"), ("Copy audit policy examples", "auditpol /set /subcategory:\"Logon\" /success:enable /failure:enable\r\nauditpol /set /subcategory:\"Logoff\" /success:enable\r\nauditpol /set /subcategory:\"Other Logon/Logoff Events\" /success:enable /failure:enable\r\nauditpol /set /subcategory:\"User Account Management\" /success:enable /failure:enable\r\nauditpol /set /subcategory:\"Plug and Play Events\" /success:enable\r\nauditpol /set /subcategory:\"File Share\" /success:enable /failure:enable\r\nauditpol /set /subcategory:\"Removable Storage\" /success:enable /failure:enable") ] { if ui.add_sized([ui.available_width(), 30.0], egui::Button::new(caption).wrap()).clicked() { ui.output_mut(|o| o.copied_text = command.into()); } }
                    ui.add(egui::Label::new("Limits: events cannot recover records written before auditing was enabled or after a log was overwritten. Windows event logs do not provide copied-byte counts or visited websites. USB, file access, and lock/unlock events require matching audit policy and can generate substantial volume.").wrap());
                    ui.add(egui::Label::new("A domain password failure or lockout may exist only on a domain controller (for example 4771/4776/4740). This page queries endpoint logs only; controller collection needs an explicitly configured controller target.").wrap());
                });
            });
        }
        if self.audit_health.iter().any(|h| h.limited) {
            ui.colored_label(ORANGE, "At least one source hit its per-poll event limit; use Load older to page through saved history.");
        }
        ctx.request_repaint_after(Duration::from_secs(2));
    }

    #[cfg(any())]
    fn export_audit_csv_legacy(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("endpoint-events.csv")
            .add_filter("CSV", &["csv"])
            .save_file()
        else {
            return;
        };
        let mut out = String::from(
            "host,channel,record_id,time_utc,event_id,category,severity,title,user,app,detail\r\n",
        );
        for e in &self.audit_rows {
            let fields = [
                &e.host,
                &e.channel,
                &e.record_id.to_string(),
                &e.time_utc,
                &e.event_id.to_string(),
                &e.category,
                &e.severity.to_string(),
                &e.title,
                &e.user,
                &e.app,
                &e.detail,
            ];
            out.push_str(
                &fields
                    .iter()
                    .map(|v| csv_cell(v))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            out.push_str("\r\n");
        }
        if let Err(err) = std::fs::write(path, out) {
            self.log(format!("CSV export failed: {err}"));
        }
    }

    fn export_event_page_csv(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name("endpoint-events.csv")
            .add_filter("CSV", &["csv"])
            .save_file()
        else {
            return;
        };
        let mut out = String::from(
            "host,channel,record_id,time_utc,event_id,category,severity,title,user,app,detail,user_source\r\n",
        );
        for index in self.event_page.filtered() {
            let Some(e) = self.audit_rows.get(index) else {
                continue;
            };
            let source = self.event_page.user_source_for(index);
            let fields = [
                e.host.clone(),
                e.channel.clone(),
                e.record_id.to_string(),
                e.time_utc.clone(),
                e.event_id.to_string(),
                e.category.clone(),
                e.severity.to_string(),
                e.title.clone(),
                e.user.clone(),
                e.app.clone(),
                e.detail.clone(),
                source.to_string(),
            ];
            out.push_str(
                &fields
                    .iter()
                    .map(|v| csv_cell(v))
                    .collect::<Vec<_>>()
                    .join(","),
            );
            out.push_str("\r\n");
        }
        if let Err(err) = std::fs::write(path, out) {
            self.log(format!("CSV export failed: {err}"));
        }
    }

    fn ui_action_center(&mut self, ui: &mut egui::Ui) {
        let enabled = !self.selected.is_empty();
        let mut selected_labels: Vec<String> = self
            .devices
            .values()
            .filter(|device| self.selected.contains(&device.ip))
            .map(|device| {
                format!(
                    "{} ({})",
                    device.hostname.as_deref().unwrap_or("Name unavailable"),
                    device.ip
                )
            })
            .collect();
        selected_labels.sort();
        let target_summary = if selected_labels.is_empty() {
            "Choose one or more endpoints above before starting an action.".to_string()
        } else {
            let shown = selected_labels
                .iter()
                .take(6)
                .cloned()
                .collect::<Vec<_>>()
                .join(" · ");
            if selected_labels.len() > 6 {
                format!("{} · +{} more", shown, selected_labels.len() - 6)
            } else {
                shown
            }
        };
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add_space(10.0);
            ui.label(RichText::new("OPERATIONS  /  REMOTE ACTIONS").small().strong().color(TEAL));
            ui.heading(RichText::new("Remote action center").size(25.0).strong());
            ui.label(RichText::new(format!("Run approved management tasks on selected endpoints. {} host(s) selected.", self.selected.len())).color(GREY));
            self.ui_endpoint_picker(ui, "action-center-targets");
            ui::theme::card(ui, |card| {
                card.label(RichText::new("Actions will target").small().strong().color(GREY));
                card.label(&target_summary);
            });
            ui.add_space(10.0);
            ui.columns(2, |columns| {
                egui::Frame::group(columns[0].style()).show(&mut columns[0], |card| {
                    card.label(RichText::new("Power and sessions").strong().size(17.0));
                    card.label(RichText::new("User-facing actions can interrupt a session. Confirmations are shown before execution.").small().color(GREY));
                    card.add_space(8.0);
                    card.horizontal_wrapped(|card| {
                        if card.add_enabled(enabled, egui::Button::new("Send message")).clicked() { self.show_msg = true; }
                        if card.add_enabled(enabled, egui::Button::new("Restart")).clicked() { self.power_kind = Some(true); }
                        if card.add_enabled(enabled, egui::Button::new("Shutdown")).clicked() { self.power_kind = Some(false); }
                        if card.add_enabled(enabled, egui::Button::new("Abort pending power job")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("Abort pending job", false, move |c, ip| ops::abort(c, ip, targets.get(ip).map(String::as_str).unwrap_or(ip)));
                        }
                        if card.add_enabled(enabled, egui::Button::new("Lock screen")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("Lock screen", false, move |c, ip| ops::lock_screen(c, ip, targets.get(ip).map(String::as_str).unwrap_or(ip)));
                        }
                        if card.add_enabled(enabled, egui::Button::new("Disconnect session")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("Disconnect session", false, move |c, ip| ops::disconnect(c, ip, targets.get(ip).map(String::as_str).unwrap_or(ip)));
                        }
                        if card.add_enabled(enabled, egui::Button::new("Sign out user")).clicked() {
                            let ips = self.selected_ips(); let targets = self.winrm_targets();
                            self.ask(format!("Sign out the active user on {} PC(s)? Unsaved work will be lost.", ips.len()), move |app| {
                                app.bulk_on(ips, "Sign out", false, move |c, ip| ops::sign_out(c, ip, targets.get(ip).map(String::as_str).unwrap_or(ip)));
                            });
                        }
                        if card.add_enabled(enabled, egui::Button::new("Show logged-in users")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("Logged-in users", true, move |c, ip| ops::query_users(c, ip, targets.get(ip).map(String::as_str).unwrap_or(ip)));
                        }
                    });
                });
                egui::Frame::group(columns[1].style()).show(&mut columns[1], |card| {
                    card.label(RichText::new("Inspect and control").strong().size(17.0));
                    card.label(RichText::new("Process and service snapshots are on-demand; refresh to check current state.").small().color(GREY));
                    card.add_space(8.0);
                    card.horizontal_wrapped(|card| {
                        if card.add_enabled(enabled, egui::Button::new("Process manager")).clicked() { self.show_proc = true; }
                        if card.add_enabled(enabled, egui::Button::new("Service controls (in app)")).clicked() { self.show_svc = true; }
                        if card.add_enabled(enabled, egui::Button::new("Open Services console")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("Services console", false, move |c, ip| ops::open_services_console(ip, targets.get(ip).map(String::as_str).unwrap_or(ip), c.is_set()));
                        }
                        if card.add_enabled(enabled, egui::Button::new("System details")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("System details", true, move |c, ip| ops::system_details(c, ip, targets.get(ip).map(String::as_str).unwrap_or(ip)));
                        }
                        if card.add_enabled(enabled, egui::Button::new("Remote PowerShell")).clicked() { self.show_ps = true; }
                        if card.add_enabled(enabled, egui::Button::new("Event log query")).clicked() { self.show_evtlog = true; }
                        if card.add_enabled(enabled, egui::Button::new("Open Event Viewer")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("Event Log", false, move |c, ip| ops::open_event_viewer(ip, targets.get(ip).map(String::as_str).unwrap_or(ip), c.is_set()));
                        }
                        if card.add_enabled(enabled, egui::Button::new("Computer Management")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("Computer Management", false, move |c, ip| ops::open_computer_management(ip, targets.get(ip).map(String::as_str).unwrap_or(ip), c.is_set()));
                        }
                        if card.add_enabled(enabled, egui::Button::new("File manager")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("File Manager", false, move |c, ip| ops::open_file_manager(c, ip, targets.get(ip).map(String::as_str).unwrap_or(ip)));
                        }
                        if card.add_enabled(enabled, egui::Button::new("Diagnose host")).clicked() {
                            let targets = self.winrm_targets();
                            self.bulk("Diagnose", true, move |c, ip| ops::diagnose(c, ip, targets.get(ip).map(String::as_str).unwrap_or(ip)));
                        }
                    });
                });
            });
            ui.add_space(8.0);
            ui::theme::card(ui, |card| {
                card.label(RichText::new("Apps and commands").strong().size(17.0));
                card.label(RichText::new("Open or close an app, open a URL or search, request fullscreen/autoplay, open text, or run a quick command in the selected user session.").small().color(GREY));
                card.add_space(6.0);
                if card.add_enabled(enabled, egui::Button::new("Open Apps & Quick Command").fill(TEAL)).clicked() { self.show_command = true; }
            });
            ui.add_space(8.0);
            ui::theme::card(ui, |card| {
                card.label(RichText::new("Software management").strong().size(17.0));
                card.label(RichText::new("Scan selected endpoints, review every installed application, and install or uninstall supported MSI software.").small().color(GREY));
                card.add_space(6.0);
                if card.add_enabled(enabled, egui::Button::new("Open software manager").fill(TEAL)).clicked() {
                    self.show_software = true;
                }
            });
            ui.add_space(8.0);
            ui.columns(1, |columns| {
                egui::Frame::group(columns[0].style()).show(&mut columns[0], |card| {
                    card.label(RichText::new("Network utilities").strong().size(17.0));
                    card.label(RichText::new("Utilities that do not require a remote Windows account still need network reachability.").small().color(GREY));
                    card.add_space(7.0);
                    card.horizontal_wrapped(|card| {
                        if card.add_enabled(enabled, egui::Button::new("Wake-on-LAN")).clicked() {
                            let macs: HashMap<String, String> = self.devices.values().filter(|d| self.selected.contains(&d.ip)).filter_map(|d| d.mac.clone().map(|m| (d.ip.to_string(), m))).collect();
                            self.bulk("Wake-on-LAN", false, move |_c, ip| match macs.get(ip) { Some(m) => ops::send_wol(m, ip), None => ActionResult::new(ip, "wake-on-lan", false, "No MAC known for this host - scan it first") });
                        }
                        if card.add_enabled(enabled, egui::Button::new("NetBIOS info")).clicked() { self.bulk("NetBIOS info", false, |_c, ip| ops::netbios(ip)); }
                        if card.button("Lock this PC").clicked() { let r = ops::lock_local(); self.handle_result(r); }
                        if card.add_enabled(enabled, egui::Button::new("Add to TrustedHosts")).clicked() {
                            let hosts = self.selected_ips(); let tx = self.tx.clone(); self.log("Updating this PC's WinRM TrustedHosts (needs Administrator)...");
                            std::thread::spawn(move || { let r = ops::add_trusted_hosts(&hosts); tx.send(Event::Result(r)); });
                        }
                        if card.button("Export inventory CSV").clicked() { self.export_csv(); }
                    });
                });
            });
            ui.add_space(8.0);
            ui.label(RichText::new("Remote operations use the configured account and Windows management services on each target. A successful network scan does not grant remote permissions.").small().color(GREY));
        });
    }

    fn ui_live_monitor(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let mut end_choice: Option<(String, String)> = None;
        let selected = self.selected_ips();
        let names = self.winrm_targets();
        let mut endpoints: Vec<(String, String)> = selected
            .iter()
            .filter_map(|ip| {
                let addr = ip.parse::<Ipv4Addr>().ok()?;
                let device = self.devices.get(&u32::from(addr))?;
                let name = names
                    .get(ip)
                    .cloned()
                    .or_else(|| device.hostname.clone())
                    .unwrap_or_else(|| "Name unavailable".into());
                Some((ip.clone(), name))
            })
            .collect();
        let mut status_by_ip = HashMap::new();
        let mut locked_ips = HashSet::new();
        for (ip, _) in &endpoints {
            status_by_ip.insert(ip.clone(), live_cards::status(self.live.hosts.get(ip)).0);
            if self
                .live
                .hosts
                .get(ip)
                .and_then(|h| h.last.as_ref())
                .and_then(|m| m.info.as_ref())
                .is_some_and(|i| i.sessions.iter().any(|s| s.locked))
            {
                locked_ips.insert(ip.clone());
            }
        }
        let (all_count, working_count, idle_count, strained_count, locked_count, cannot_count) = {
            let count = |predicate: &dyn Fn(&str) -> bool| {
                endpoints.iter().filter(|(ip, _)| predicate(ip)).count()
            };
            (
                endpoints.len(),
                count(&|ip| status_by_ip.get(ip) == Some(&"Working")),
                count(&|ip| status_by_ip.get(ip) == Some(&"Idle")),
                count(&|ip| status_by_ip.get(ip) == Some(&"Under strain")),
                count(&|ip| locked_ips.contains(ip)),
                count(&|ip| status_by_ip.get(ip) == Some(&"Cannot connect")),
            )
        };
        ui.label(RichText::new("LIVE MONITOR").small().strong().color(TEAL));
        ui.heading(RichText::new("Endpoint activity").size(24.0).strong());
        ui.label(RichText::new("Working and Idle describe recent resource use. They do not indicate whether a person is away from the keyboard.").color(GREY));
        self.ui_endpoint_picker(ui, "live-monitor-targets");
        ui.horizontal_wrapped(|ui| {
            for label in [
                "All",
                "Working",
                "Idle",
                "Under strain",
                "Screen locked",
                "Cannot connect",
            ] {
                let count = match label {
                    "Working" => working_count,
                    "Idle" => idle_count,
                    "Under strain" => strained_count,
                    "Screen locked" => locked_count,
                    "Cannot connect" => cannot_count,
                    _ => all_count,
                };
                if ui
                    .selectable_label(
                        self.live_fleet_filter == label
                            || (label == "All" && self.live_fleet_filter.is_empty()),
                        format!("{} ({})", label, count),
                    )
                    .clicked()
                {
                    self.live_fleet_filter = if label == "All" {
                        String::new()
                    } else {
                        label.into()
                    };
                }
            }
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.live_fleet_filter)
                    .desired_width(220.0)
                    .hint_text("Search name or IP"),
            );
            egui::ComboBox::from_label("Sort by")
                .selected_text(&self.live_fleet_sort)
                .show_ui(ui, |ui| {
                    for sort in ["Name", "CPU", "Memory", "Status"] {
                        ui.selectable_value(&mut self.live_fleet_sort, sort.into(), sort);
                    }
                });
            if ui.button("Retry selected").clicked() {
                self.live.refresh_now(&selected);
            }
        });
        let filter = self.live_fleet_filter.to_ascii_lowercase();
        let selected_filter = [
            "Working",
            "Idle",
            "Under strain",
            "Screen locked",
            "Cannot connect",
        ]
        .contains(&self.live_fleet_filter.as_str());
        if !filter.is_empty() && !selected_filter {
            endpoints.retain(|(ip, name)| {
                ip.to_ascii_lowercase().contains(&filter)
                    || name.to_ascii_lowercase().contains(&filter)
            });
        } else if selected_filter {
            endpoints.retain(|(ip, _)| match self.live_fleet_filter.as_str() {
                "Screen locked" => locked_ips.contains(ip),
                label => status_by_ip.get(ip).copied() == Some(label),
            });
        }
        endpoints.sort_by(|a, b| match self.live_fleet_sort.as_str() {
            "CPU" => self
                .live
                .hosts
                .get(&b.0)
                .and_then(|h| h.last.as_ref())
                .and_then(|m| m.cpu)
                .unwrap_or(-1.0)
                .total_cmp(
                    &self
                        .live
                        .hosts
                        .get(&a.0)
                        .and_then(|h| h.last.as_ref())
                        .and_then(|m| m.cpu)
                        .unwrap_or(-1.0),
                ),
            "Memory" => self
                .live
                .hosts
                .get(&b.0)
                .and_then(|h| h.last.as_ref())
                .and_then(|m| m.mem_percent())
                .unwrap_or(-1.0)
                .total_cmp(
                    &self
                        .live
                        .hosts
                        .get(&a.0)
                        .and_then(|h| h.last.as_ref())
                        .and_then(|m| m.mem_percent())
                        .unwrap_or(-1.0),
                ),
            "Status" => status_by_ip.get(&a.0).cmp(&status_by_ip.get(&b.0)),
            _ => a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase()),
        });
        if self.live_detail.is_none() {
            let manageable: Vec<String> = selected
                .iter()
                .filter(|ip| {
                    self.devices.values().any(|d| {
                        d.ip.to_string() == **ip
                            && d.status == Status::Online
                            && (d.open_ports.contains(&135) || d.open_ports.contains(&445))
                    })
                })
                .cloned()
                .collect();
            let reporting = manageable
                .iter()
                .filter(|ip| self.live.hosts.get(*ip).is_some_and(|h| h.last.is_some()))
                .count();
            ui.columns(4, |columns| {
                ui::theme::stat_card(
                    &mut columns[0],
                    "REPORTING",
                    &reporting.to_string(),
                    "Last good metrics",
                    GREEN,
                );
                ui::theme::stat_card(
                    &mut columns[1],
                    "WORKING",
                    &working_count.to_string(),
                    "Recent resource activity",
                    TEAL,
                );
                ui::theme::stat_card(
                    &mut columns[2],
                    "IDLE",
                    &idle_count.to_string(),
                    "Quiet endpoints",
                    GREY,
                );
                ui::theme::stat_card(
                    &mut columns[3],
                    "CANNOT CONNECT",
                    &cannot_count.to_string(),
                    "No successful query",
                    RED,
                );
            });
            ui.add_space(8.0);
            let per_row = (ui.available_width() / (live_cards::CARD_WIDTH + 10.0))
                .floor()
                .max(1.0) as usize;
            for chunk in endpoints.chunks(per_row) {
                ui.horizontal_top(|ui| {
                    for (ip, name) in chunk {
                        if live_cards::host_card(ui, name, ip, self.live.hosts.get(ip)) {
                            self.live_detail = Some(ip.clone());
                        }
                    }
                });
            }
            let unavailable: Vec<String> = selected
                .iter()
                .filter(|ip| !manageable.contains(ip))
                .cloned()
                .collect();
            if !unavailable.is_empty() {
                ui.add(egui::Label::new(RichText::new(format!("{} endpoint(s) cannot be queried because they are offline or have no management port available.", unavailable.len())).color(ORANGE)).wrap());
            }
            if endpoints.is_empty() {
                ui::theme::card(ui, |card| {
                    card.heading("No endpoints match");
                    card.label("Choose endpoints in Network or change the Live Monitor filter.");
                });
            }
            self.tick_live(ctx, &manageable);
            return;
        }

        let ip = self.live_detail.clone().unwrap_or_default();
        let host = self.live.hosts.get(&ip);
        let Some(host) = host else {
            ui.label("Waiting for the first metrics snapshot.");
            self.live_detail = None;
            return;
        };
        let data = host.last.as_ref();
        let (badge, badge_color) = live_cards::status(Some(host));
        ui.horizontal(|ui| {
            if ui.button("Back to fleet").clicked() {
                self.live_detail = None;
            }
            let name = self
                .devices
                .values()
                .find(|d| d.ip.to_string() == ip)
                .and_then(|d| d.hostname.as_deref())
                .unwrap_or(&ip);
            ui.heading(name);
            live_cards::pill(ui, badge, badge_color);
            ui.weak(&ip);
        });
        let who = match activity::presence(data.and_then(|metrics| metrics.info.as_ref())) {
            activity::Presence::SignedIn(user) => format!("{user} signed in"),
            activity::Presence::Locked(user) => format!("{user} · screen locked"),
            activity::Presence::NoOne => "No one signed in".into(),
            activity::Presence::Unknown => "User unknown".into(),
        };
        ui.label(RichText::new(format!("{badge} · {who}")).color(badge_color)).on_hover_text("Working and Idle describe resource activity. Keyboard and mouse idle time is unavailable to this agentless monitor.");
        ui.add_space(6.0);
        live_cards::detail_charts(ui, host);
        if let Some(data) = data {
            ui.separator();
            ui.heading("Endpoint facts");
            ui.columns(2, |columns| {
                ui::theme::card(&mut columns[0], |card| {
                    if let Some(info) = data.info.as_ref() {
                        card.label(format!(
                            "Windows: {}",
                            if info.os.is_empty() {
                                "Not available"
                            } else {
                                &info.os
                            }
                        ));
                        card.label(format!(
                            "Model: {}",
                            if info.model.is_empty() {
                                "Not available"
                            } else {
                                &info.model
                            }
                        ));
                        card.label(format!(
                            "Uptime: {} days {} hours",
                            info.uptime_min / 1440,
                            (info.uptime_min % 1440) / 60
                        ));
                        card.label(format!(
                            "Battery: {}",
                            info.battery
                                .map(|v| format!("{v}%"))
                                .unwrap_or_else(|| "Not available".into())
                        ));
                        card.label("Signed-in sessions:");
                        for session in &info.sessions {
                            card.label(format!(
                                "{} · {}",
                                session.user,
                                if session.locked {
                                    "screen locked"
                                } else {
                                    "signed in"
                                }
                            ));
                        }
                    } else {
                        card.label("Endpoint facts are not available.");
                    }
                });
                ui::theme::card(&mut columns[1], |card| {
                    card.heading("Volumes");
                    for volume in &data.volumes {
                        let used = volume.size.saturating_sub(volume.free);
                        let percent = if volume.size > 0 {
                            used as f32 / volume.size as f32
                        } else {
                            0.0
                        };
                        card.label(format!(
                            "{} · {} used of {}",
                            volume.name,
                            fmt_bytes(used),
                            fmt_bytes(volume.size)
                        ));
                        card.add(
                            egui::ProgressBar::new(percent.clamp(0.0, 1.0))
                                .text(format!("{:.0}%", percent * 100.0)),
                        );
                    }
                });
            });
            ui.separator();
            ui.heading("Network adapters");
            egui::Grid::new("live_detail_nics")
                .striped(true)
                .show(ui, |ui| {
                    for heading in ["Adapter", "down", "up", "Link speed"] {
                        ui.strong(heading);
                    }
                    ui.end_row();
                    for nic in &data.nics {
                        ui.label(&nic.name);
                        ui.label(fmt_rate(nic.rx_bps));
                        ui.label(fmt_rate(nic.tx_bps));
                        ui.label(if nic.link_bits > 0 {
                            format!("{} Mbps", nic.link_bits / 1_000_000)
                        } else {
                            "Not available".into()
                        });
                        ui.end_row();
                    }
                });
            ui.separator();
            ui.horizontal(|ui| {
                ui.heading("Processes");
                ui.add(
                    egui::TextEdit::singleline(&mut self.live_process_filter)
                        .hint_text("Filter process name"),
                );
                egui::ComboBox::from_label("Sort by")
                    .selected_text(&self.live_process_sort)
                    .show_ui(ui, |ui| {
                        for sort in ["CPU", "Memory", "I/O"] {
                            ui.selectable_value(&mut self.live_process_sort, sort.into(), sort);
                        }
                    });
            });
            let query = self.live_process_filter.to_ascii_lowercase();
            let mut processes: Vec<_> = data
                .processes
                .iter()
                .filter(|p| query.is_empty() || p.name.to_ascii_lowercase().contains(&query))
                .collect();
            match self.live_process_sort.as_str() {
                "Memory" => processes.sort_by_key(|p| std::cmp::Reverse(p.mem)),
                "I/O" => processes.sort_by_key(|p| std::cmp::Reverse(p.io_bps)),
                _ => processes
                    .sort_by(|a, b| b.cpu.unwrap_or(-1.0).total_cmp(&a.cpu.unwrap_or(-1.0))),
            }
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .column(Column::auto())
                .column(Column::remainder())
                .column(Column::auto())
                .column(Column::auto())
                .column(Column::auto())
                .column(Column::auto())
                .header(24.0, |mut header| {
                    for title in ["PID", "Process", "CPU", "Memory", "I/O", "Action"] {
                        header.col(|ui| {
                            ui.strong(title);
                        });
                    }
                })
                .body(|body| {
                    body.rows(24.0, processes.len(), |mut row| {
                        let process = processes[row.index()];
                        row.col(|ui| {
                            ui.label(process.pid.to_string());
                        });
                        row.col(|ui| {
                            ui.label(&process.name);
                        });
                        row.col(|ui| {
                            ui.label(
                                process
                                    .cpu
                                    .map(|value| format!("{value:.1}%"))
                                    .unwrap_or_else(|| "Not available".into()),
                            );
                        });
                        row.col(|ui| {
                            ui.label(fmt_bytes(process.mem));
                        });
                        row.col(|ui| {
                            ui.label(fmt_rate(process.io_bps));
                        });
                        row.col(|ui| {
                            if ui.small_button("End task").clicked() {
                                end_choice = Some((ip.clone(), process.pid.to_string()));
                            }
                        });
                    });
                });
        } else if let Some(error) = host.error.as_deref() {
            ui.colored_label(ORANGE, error);
        }
        self.tick_live(ctx, std::slice::from_ref(&ip));
        if let Some((ip, pid)) = end_choice {
            let target = self
                .winrm_targets()
                .get(&ip)
                .cloned()
                .unwrap_or_else(|| ip.clone());
            self.ask(
                format!(
                    "End process PID {} on {}? Unsaved work in that process may be lost.",
                    pid, ip
                ),
                move |app| {
                    app.bulk_on(vec![ip], "End process", true, move |c, host| {
                        ops::end_process(c, host, &target, &pid)
                    });
                },
            );
        }
    }

    #[cfg(any())]
    fn ui_live_monitor_legacy(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let selected_ips = self.selected_ips();
        let selected_set: HashSet<String> = selected_ips.iter().cloned().collect();
        let manageable: Vec<String> = self
            .devices
            .values()
            .filter(|d| {
                selected_set.contains(&d.ip.to_string())
                    && d.status == Status::Online
                    && (d.open_ports.contains(&135) || d.open_ports.contains(&445))
            })
            .map(|d| d.ip.to_string())
            .collect();
        let mut retry = false;
        let mut end_choice: Option<(String, String)> = None;
        if self.live_detail.is_none() {
            let names = self.winrm_targets();
            let reporting: Vec<collect::Metrics> = manageable
                .iter()
                .filter_map(|ip| self.live.hosts.get(ip)?.last.clone())
                .collect();
            let reporting_count = reporting.len();
            let average = |values: Vec<f32>| {
                if values.is_empty() {
                    "no data".into()
                } else {
                    format!("{:.1}%", values.iter().sum::<f32>() / values.len() as f32)
                }
            };
            let avg_cpu = average(reporting.iter().filter_map(|m| m.cpu).collect());
            let avg_ram = average(reporting.iter().filter_map(|m| m.mem_percent()).collect());
            ui.label(RichText::new("LIVE MONITOR").small().strong().color(TEAL));
            ui.heading(RichText::new("Endpoint activity").size(24.0).strong());
            ui.label(RichText::new("Read-only WMI/CIM snapshots every 5 seconds. Existing values stay visible and are marked stale when a later collection fails.").color(GREY));
            self.ui_endpoint_picker(ui, "live-monitor-targets");
            ui.horizontal(|ui| {
                if ui.button("Select all manageable").clicked() {
                    self.selected = self
                        .devices
                        .values()
                        .filter(|d| {
                            d.status == Status::Online
                                && (d.open_ports.contains(&135) || d.open_ports.contains(&445))
                        })
                        .map(|d| d.ip)
                        .collect();
                }
                if ui
                    .add_enabled(
                        !manageable.is_empty(),
                        egui::Button::new("↻ Retry selected").fill(TEAL),
                    )
                    .clicked()
                {
                    self.live.refresh_now(&manageable);
                    retry = true;
                }
                ui.label(format!(
                    "{} selected · {} manageable",
                    selected_ips.len(),
                    manageable.len()
                ));
            });
            ui.columns(4, |c| {
                ui::theme::stat_card(
                    &mut c[0],
                    "REPORTING",
                    &reporting_count.to_string(),
                    "Last good metrics available",
                    GREEN,
                );
                ui::theme::stat_card(
                    &mut c[1],
                    "FAILING",
                    &manageable
                        .iter()
                        .filter(|ip| self.live.hosts.get(*ip).is_some_and(|h| h.error.is_some()))
                        .count()
                        .to_string(),
                    "Query failed or stale",
                    ORANGE,
                );
                ui::theme::stat_card(
                    &mut c[2],
                    "AVERAGE CPU",
                    &avg_cpu,
                    "Reporting endpoints",
                    TEAL,
                );
                ui::theme::stat_card(
                    &mut c[3],
                    "AVERAGE RAM",
                    &avg_ram,
                    "Reporting endpoints",
                    TEAL,
                );
            });
            ui.add_space(8.0);
            let per_row = (ui.available_width() / 270.0).floor().max(1.0) as usize;
            let selected_rows: Vec<String> = selected_ips.clone();
            for chunk in selected_rows.chunks(per_row) {
                ui.horizontal_top(|ui| {
                    for ip in chunk {
                        let Some(device) = ip
                            .parse::<Ipv4Addr>()
                            .ok()
                            .and_then(|a| self.devices.get(&u32::from(a)))
                        else {
                            continue;
                        };
                        let name = names
                            .get(ip)
                            .map(String::as_str)
                            .or(device.hostname.as_deref())
                            .unwrap_or("Name unavailable");
                        let can = device.status == Status::Online
                            && (device.open_ports.contains(&135)
                                || device.open_ports.contains(&445));
                        if live_ui::host_card(ui, name, ip, can, self.live.hosts.get(ip)) {
                            self.live_detail = Some(ip.clone());
                        }
                    }
                });
            }
            if selected_ips.is_empty() {
                ui::theme::card(ui, |p| {
                    p.heading("Choose endpoints");
                    p.label("Select one or more endpoints in Network, then return here. Only online hosts with TCP 135 or 445 are queried.");
                });
            }
            let active: Vec<String> = manageable.clone();
            if retry {
                self.live.refresh_now(&active);
            }
            self.tick_live(ctx, &active);
        } else {
            let ip = self.live_detail.clone().unwrap_or_default();
            let (last, history, host_error) = self
                .live
                .hosts
                .get(&ip)
                .map(|h| (h.last.clone(), h.history.clone(), h.error.clone()))
                .unwrap_or_default();
            ui.horizontal(|ui| {
                if ui.button("← Back to fleet").clicked() {
                    self.live_detail = None;
                }
                ui.heading(
                    self.devices
                        .values()
                        .find(|d| d.ip.to_string() == ip)
                        .and_then(|d| d.hostname.as_deref())
                        .unwrap_or(&ip),
                );
                ui.weak(&ip);
                if ui.button("Retry now").clicked() {
                    self.live.refresh_now(std::slice::from_ref(&ip));
                }
            });
            ui.horizontal(|ui| {
                for tab in ["Overview", "Disk", "Network", "Processes"] {
                    ui.selectable_value(&mut self.live_detail_tab, tab.to_string(), tab);
                }
            });
            ui.separator();
            if let Some(data) = last.as_ref() {
                if !data.errors.is_empty() {
                    ui.colored_label(
                        ORANGE,
                        format!("Partial metrics: {}", data.errors.join(" · ")),
                    );
                }
                match self.live_detail_tab.as_str() {
                    "Overview" => {
                        ui.columns(2, |c| {
                            ui::theme::card(&mut c[0], |p| {
                                p.heading("CPU history");
                                let v: Vec<Option<f32>> = history.iter().map(|x| x.0).collect();
                                live_ui::sparkline(p, &v, TEAL);
                            });
                            ui::theme::card(&mut c[1], |p| {
                                p.heading("RAM history");
                                let v: Vec<Option<f32>> = history.iter().map(|x| x.1).collect();
                                live_ui::sparkline(p, &v, GREEN);
                            });
                        });
                        ui.label(format!(
                            "CPU {} · RAM {}",
                            data.cpu
                                .map(|v| format!("{v:.1}%"))
                                .unwrap_or("no data".into()),
                            data.mem_percent()
                                .map(|v| format!("{v:.1}%"))
                                .unwrap_or("no data".into())
                        ));
                    }
                    "Disk" => {
                        ui.label(format!(
                            "Disk active {} · Read {} · Write {}",
                            data.disk_active
                                .map(|x| format!("{x:.1}%"))
                                .unwrap_or("no data".into()),
                            data.disk_read_bps.map(fmt_rate).unwrap_or("no data".into()),
                            data.disk_write_bps
                                .map(fmt_rate)
                                .unwrap_or("no data".into())
                        ));
                        egui::Grid::new("live_volumes")
                            .striped(true)
                            .show(ui, |ui| {
                                for h in ["Volume", "Size", "Used", "Free", "Used %"] {
                                    ui.strong(h);
                                }
                                ui.end_row();
                                for v in &data.volumes {
                                    let used = v.size.saturating_sub(v.free);
                                    ui.label(&v.name);
                                    ui.label(fmt_bytes(v.size));
                                    ui.label(fmt_bytes(used));
                                    ui.label(fmt_bytes(v.free));
                                    if v.size > 0 {
                                        ui.label(format!(
                                            "{:.1}%",
                                            used as f64 * 100.0 / v.size as f64
                                        ));
                                    } else {
                                        ui.weak("no data");
                                    }
                                    ui.end_row();
                                }
                            });
                    }
                    "Network" => {
                        egui::Grid::new("live_nics").striped(true).show(ui, |ui| {
                            for h in ["Adapter", "↓ Receive", "↑ Send", "Link speed"] {
                                ui.strong(h);
                            }
                            ui.end_row();
                            for n in &data.nics {
                                ui.label(&n.name);
                                ui.label(fmt_rate(n.rx_bps));
                                ui.label(fmt_rate(n.tx_bps));
                                ui.label(if n.link_bits > 0 {
                                    format!("{} Mbps", n.link_bits / 1_000_000)
                                } else {
                                    "no data".into()
                                });
                                ui.end_row();
                            }
                        });
                    }
                    _ => {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.live_process_filter)
                                    .hint_text("Filter process name"),
                            );
                            egui::ComboBox::from_label("Sort by")
                                .selected_text(&self.live_process_sort)
                                .show_ui(ui, |ui| {
                                    for s in ["CPU", "Memory", "I/O"] {
                                        ui.selectable_value(
                                            &mut self.live_process_sort,
                                            s.into(),
                                            s,
                                        );
                                    }
                                });
                        });
                        let q = self.live_process_filter.to_lowercase();
                        let mut procs: Vec<_> = data
                            .processes
                            .iter()
                            .filter(|p| q.is_empty() || p.name.to_lowercase().contains(&q))
                            .collect();
                        match self.live_process_sort.as_str() {
                            "Memory" => procs.sort_by_key(|p| std::cmp::Reverse(p.mem)),
                            "I/O" => procs.sort_by_key(|p| std::cmp::Reverse(p.io_bps)),
                            _ => procs.sort_by(|a, b| {
                                b.cpu.unwrap_or(-1.0).total_cmp(&a.cpu.unwrap_or(-1.0))
                            }),
                        };
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            egui::Grid::new("live_processes")
                                .striped(true)
                                .show(ui, |ui| {
                                    for h in [
                                        "PID",
                                        "Process",
                                        "CPU",
                                        "Memory",
                                        "I/O (disk + network)",
                                        "Action",
                                    ] {
                                        ui.strong(h);
                                    }
                                    ui.end_row();
                                    for p in procs {
                                        ui.label(p.pid.to_string());
                                        ui.label(&p.name);
                                        ui.label(
                                            p.cpu
                                                .map(|v| format!("{v:.1}%"))
                                                .unwrap_or_else(|| "no data".into()),
                                        );
                                        ui.label(fmt_bytes(p.mem));
                                        ui.label(fmt_rate(p.io_bps));
                                        if ui.small_button("End task").clicked() {
                                            end_choice = Some((ip.clone(), p.pid.to_string()));
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                    }
                }
            } else if host_error.is_some() {
                ui.colored_label(
                    ORANGE,
                    host_error
                        .as_deref()
                        .unwrap_or("Waiting for first collection"),
                );
            }
            self.tick_live(
                ctx,
                &self
                    .selected_ips()
                    .into_iter()
                    .filter(|ip| {
                        self.devices.values().any(|d| {
                            d.ip.to_string() == *ip
                                && d.status == Status::Online
                                && (d.open_ports.contains(&135) || d.open_ports.contains(&445))
                        })
                    })
                    .collect::<Vec<_>>(),
            );
        }
        if let Some((ip, pid)) = end_choice {
            let target = self
                .winrm_targets()
                .get(&ip)
                .cloned()
                .unwrap_or_else(|| ip.clone());
            self.ask(
                format!(
                    "End process PID {} on {}? Unsaved work in that process may be lost.",
                    pid, ip
                ),
                move |app| {
                    app.bulk_on(vec![ip], "End process", true, move |c, host| {
                        ops::end_process(c, host, &target, &pid)
                    });
                },
            );
        }
    }

    fn tick_live(&mut self, ctx: &egui::Context, manageable: &[String]) {
        let routes: Vec<Ipv4Addr> = manageable.iter().filter_map(|ip| ip.parse().ok()).collect();
        if !self.check_route(&routes) {
            ctx.request_repaint_after(Duration::from_secs(1));
            return;
        }
        let names = self.winrm_targets();
        for ip in self.live.due(manageable, Instant::now()) {
            let creds = self.host_creds.get(&ip).unwrap_or(&self.creds).clone();
            let name = names.get(&ip).cloned().unwrap_or_else(|| ip.clone());
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let result = collect::metrics(&creds, &ip, &name)
                    .map_err(|error| ops::explain(&error).unwrap_or(error));
                tx.send(Event::Metrics { ip, result });
            });
        }
        ctx.request_repaint_after(Duration::from_secs(1));
    }

    fn ui_activity_log(&mut self, ui: &mut egui::Ui) {
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("OPERATIONS  /  HISTORY")
                        .small()
                        .strong()
                        .color(TEAL),
                );
                ui.heading(RichText::new("Activity log").size(25.0).strong());
                ui.label(
                    RichText::new(format!(
                        "{} recorded entries · local execution history",
                        self.log.len()
                    ))
                    .color(GREY),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Copy all").clicked() {
                    ui.output_mut(|output| output.copied_text = self.log.join("\n"));
                }
                if ui.button("Clear log").clicked() {
                    self.log.clear();
                }
            });
        });
        ui.add_space(8.0);
        ui::theme::card(ui, |card| {
            card.horizontal(|ui| {
                ui.heading("Active tasks");
                ui.weak(format!("{} queue(s)", self.bulk_cancels.len()));
                if !self.bulk_cancels.is_empty() && ui.button("Stop all queued work").clicked() {
                    for task in self.bulk_cancels.values() {
                        task.stop.store(true, Ordering::Relaxed);
                    }
                    self.log("Stop requested for all task queues. In-flight Windows commands will finish; queued hosts will be skipped.");
                }
            });
            if self.bulk_cancels.is_empty() {
                card.weak("No remote action queues are running.");
            } else {
                let ids: Vec<u64> = self.bulk_cancels.keys().copied().collect();
                for id in ids {
                    let mut stop_requested = false;
                    if let Some(task) = self.bulk_cancels.get_mut(&id) {
                        card.horizontal(|ui| {
                            ui.label(RichText::new(&task.label).strong());
                            ui.weak(format!("{} / {} host(s)", task.finished, task.hosts.len()));
                            ui.weak(format!("{} OK · {} failed", task.succeeded, task.failed));
                            ui.weak(format!("{}s", task.started.elapsed().as_secs()));
                            let already_stopping = task.stop.load(Ordering::Relaxed);
                            if ui
                                .add_enabled(
                                    !already_stopping,
                                    egui::Button::new(if already_stopping {
                                        "Stopping queued hosts…"
                                    } else {
                                        "Stop queued hosts"
                                    }),
                                )
                                .clicked()
                            {
                                task.stop.store(true, Ordering::Relaxed);
                                stop_requested = true;
                            }
                        });
                        card.add(
                            egui::ProgressBar::new(
                                (task.finished as f32 / task.hosts.len().max(1) as f32)
                                    .clamp(0.0, 1.0),
                            )
                            .text(format!(
                                "{} of {} completed",
                                task.finished,
                                task.hosts.len()
                            )),
                        );
                    }
                    if stop_requested {
                        self.log(format!(
                            "Stop requested for task queue #{}; active host commands will finish.",
                            id
                        ));
                    }
                }
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.activity_log_filter)
                    .desired_width(340.0)
                    .hint_text("Filter by host, action, or result"),
            );
            if ui.small_button("Clear filter").clicked() {
                self.activity_log_filter.clear();
            }
            ui.label(
                RichText::new("Newest entries appear at the bottom")
                    .small()
                    .color(GREY),
            );
        });
        ui.separator();
        let filter = self.activity_log_filter.trim().to_lowercase();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let mut shown = 0usize;
                for line in &self.log {
                    if !filter.is_empty() && !line.to_lowercase().contains(&filter) {
                        continue;
                    }
                    shown += 1;
                    let color = if line.contains("[FAIL]") {
                        RED
                    } else if line.contains("[WARN]") || line.contains("hint:") {
                        ORANGE
                    } else if line.contains("[OK  ]") {
                        GREEN
                    } else {
                        GREY
                    };
                    ui.add(
                        egui::Label::new(RichText::new(line).monospace().size(12.0).color(color))
                            .wrap(),
                    );
                }
                if shown == 0 {
                    ui.add_space(24.0);
                    ui.centered_and_justified(|ui| {
                        ui.label(
                            RichText::new(if self.log.is_empty() {
                                "No activity recorded yet."
                            } else {
                                "No entries match this filter."
                            })
                            .color(GREY),
                        );
                    });
                }
            });
    }

    fn ui_network_page(&mut self, ui: &mut egui::Ui) {
        let n_all = self.devices.len();
        let n_on = self
            .devices
            .values()
            .filter(|d| d.status == Status::Online)
            .count();
        let n_off = self
            .devices
            .values()
            .filter(|d| d.status == Status::Offline)
            .count();
        let mut select_shown = false;
        let mut select_online = false;
        let mut clear_selection = false;
        ui.horizontal(|ui| {
            ui.heading("Network");
            ui.separator();
            ui.selectable_value(&mut self.tab, Tab::All, format!("All devices · {}", n_all));
            ui.selectable_value(&mut self.tab, Tab::Online, format!("Online · {}", n_on));
            ui.selectable_value(&mut self.tab, Tab::Offline, format!("Offline · {}", n_off));
            if ui.button("Select shown").clicked() {
                select_shown = true;
            }
            if ui.button("Select online").clicked() {
                select_online = true;
            }
            if ui.button("Clear selection").clicked() {
                clear_selection = true;
            }
        });
        let query = self.filter.trim().to_lowercase();
        let rows: Vec<Device> = self
            .devices
            .values()
            .filter(|device| {
                let status_matches = match self.tab {
                    Tab::Online => device.status == Status::Online,
                    Tab::Offline => device.status == Status::Offline,
                    _ => true,
                };
                status_matches
                    && (query.is_empty()
                        || device.ip.to_string().contains(&query)
                        || device
                            .hostname
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&query)
                        || device
                            .user
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&query)
                        || device
                            .vendor
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&query)
                        || device
                            .mac
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&query))
            })
            .cloned()
            .collect();
        if select_shown {
            self.selected.extend(rows.iter().map(|device| device.ip));
        }
        if select_online {
            self.selected.extend(
                self.devices
                    .values()
                    .filter(|device| device.status == Status::Online)
                    .map(|device| device.ip),
            );
        }
        if clear_selection {
            self.selected.clear();
        }

        ui.add_space(6.0);
        ui.columns(4, |columns| {
            for (column, (label, value, note, color)) in columns.iter_mut().zip([
                (
                    "ENDPOINTS",
                    n_all.to_string(),
                    "Discovered in current scan".to_string(),
                    TEAL,
                ),
                (
                    "ONLINE",
                    n_on.to_string(),
                    "Responded to discovery".to_string(),
                    GREEN,
                ),
                (
                    "OFFLINE",
                    n_off.to_string(),
                    "No response confirmed".to_string(),
                    GREY,
                ),
                (
                    "SELECTED",
                    self.selected.len().to_string(),
                    "Ready for actions".to_string(),
                    ORANGE,
                ),
            ]) {
                ui::theme::stat_card(column, label, &value, &note, color);
            }
        });
        ui.add_space(6.0);
        egui::CollapsingHeader::new("Network map and visual grouping")
            .default_open(true)
            .show(ui, |ui| {
                ui::widgets::network_map(ui, &rows, &mut self.selected, &mut self.map_zoom)
            });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Endpoint inventory").size(17.0).strong());
            ui.label(
                RichText::new(format!("{} shown", rows.len()))
                    .small()
                    .color(GREY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new("Click a row to select · double-click IP for details")
                        .small()
                        .color(GREY),
                );
            });
        });
        let table_action = ui::table::endpoint_table(ui, &rows, &mut self.selected);
        if let Some(ip) = table_action.details {
            self.details = Some(ip);
            self.name_edit = self
                .devices
                .get(&u32::from(ip))
                .and_then(|d| d.hostname.clone())
                .unwrap_or_default();
        }
        if let Some(ip) = table_action.cancel_pending {
            let targets = self.winrm_targets();
            self.bulk_on(
                vec![ip.to_string()],
                "Cancel pending job",
                false,
                move |c, target_ip| {
                    ops::abort(
                        c,
                        target_ip,
                        targets
                            .get(target_ip)
                            .map(String::as_str)
                            .unwrap_or(target_ip),
                    )
                },
            );
        }
    }

    fn ui_center(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            if self.tab == Tab::ActivityLog {
                self.ui_activity_log(ui);
                return;
            }
            if self.tab == Tab::LiveMonitor {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                    .show(ui, |ui| self.ui_live_monitor(ctx, ui));
                return;
            }
            if self.tab == Tab::Monitoring {
                self.ui_endpoint_monitoring(ctx, ui);
                return;
            }
            if self.tab == Tab::Actions {
                self.ui_action_center(ui);
                return;
            }
            if matches!(self.tab, Tab::All | Tab::Online | Tab::Offline) {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.ui_network_page(ui));
                return;
            }
            let n_all = self.devices.len();
            let n_on = self.devices.values().filter(|d| d.status == Status::Online).count();
            let n_off = self.devices.values().filter(|d| d.status == Status::Offline).count();
            let mut select_shown = false;
            ui.horizontal(|ui| {
                ui.heading("Network");
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::All, format!("All Devices ({})", n_all));
                ui.selectable_value(&mut self.tab, Tab::Online, format!("Online ({})", n_on));
                ui.selectable_value(&mut self.tab, Tab::Offline, format!("Offline ({})", n_off));
                if ui.button("Select shown").clicked() {
                    select_shown = true;
                }
            });
            ui.separator();

            let q = self.filter.to_lowercase();
            let rows: Vec<Device> = self
                .devices
                .values()
                .filter(|d| match self.tab {
                    Tab::All => true,
                    Tab::Online => d.status == Status::Online,
                    Tab::Offline => d.status == Status::Offline,
                    Tab::LiveMonitor => false,
                    Tab::Monitoring => false,
                    Tab::Actions => false,
                    Tab::ActivityLog => false,
                })
                .filter(|d| {
                    q.is_empty()
                        || d.ip.to_string().contains(&q)
                        || d.hostname.as_deref().unwrap_or("").to_lowercase().contains(&q)
                        || d.user.as_deref().unwrap_or("").to_lowercase().contains(&q)
                        || d.vendor.as_deref().unwrap_or("").to_lowercase().contains(&q)
                        || d.mac.as_deref().unwrap_or("").to_lowercase().contains(&q)
                })
                .cloned()
                .collect();

            if select_shown {
                for d in &rows {
                    self.selected.insert(d.ip);
                }
            }

            let mut cancel: Option<Ipv4Addr> = None;
            egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
                egui::Grid::new("devices").striped(true).spacing([14.0, 5.0]).show(ui, |ui| {
                    for h in ["", "IP", "Hostname", "Status", "Latency", "Logged-in user", "OS guess", "MAC", "Vendor", "Detected", "Pending action"] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for d in &rows {
                        let mut sel = self.selected.contains(&d.ip);
                        if ui.checkbox(&mut sel, "").changed() {
                            if sel {
                                self.selected.insert(d.ip);
                            } else {
                                self.selected.remove(&d.ip);
                            }
                        }
                        let r = ui.add(
                            egui::Label::new(RichText::new(d.ip.to_string()).monospace()).sense(egui::Sense::click()),
                        );
                        if r.double_clicked() {
                            self.details = Some(d.ip);
                            self.name_edit = d.hostname.clone().unwrap_or_default();
                        }
                        r.on_hover_text("Double-click for details");
                        ui.label(d.hostname.clone().unwrap_or_else(|| "-".to_string()));
                        let (txt, col) = match d.status {
                            Status::Online => ("Online", GREEN),
                            Status::Offline => ("Offline", RED),
                            Status::Unknown if d.detect == "ARP cache only (unconfirmed)" => ("ARP only?", ORANGE),
                            Status::Unknown => ("Not scanned", GREY),
                        };
                        ui.label(RichText::new(txt).color(col).strong());
                        ui.label(d.latency_ms.map(|l| format!("{:.0} ms", l)).unwrap_or_else(|| "-".to_string()));
                        let user_label = d.user.clone().unwrap_or_else(|| match d.user_state {
                            UserState::NotChecked => "Not checked".to_string(),
                            UserState::Found => "-".to_string(),
                            UserState::NoActiveSession => "No active user".to_string(),
                            UserState::AccessDenied => "Access denied".to_string(),
                            UserState::TimedOut => "Query timed out".to_string(),
                            UserState::Unavailable => "Unavailable".to_string(),
                        });
                        ui.label(user_label).on_hover_text("Session lookup runs during scans for likely Windows hosts. Use Show Logged-in Users for a fresh query. Access denied/timeouts are target-side permissions or RPC/firewall issues.");
                        ui.label(d.os_guess.clone().unwrap_or_else(|| "-".to_string()));
                        ui.label(RichText::new(d.mac.clone().unwrap_or_else(|| "-".to_string())).monospace());
                        ui.label(d.vendor.clone().unwrap_or_else(|| "-".to_string()));
                        ui.label(if d.detect.is_empty() { "-".to_string() } else { d.detect.clone() });
                        ui.horizontal(|ui| match &d.pending {
                            Some(p) => {
                                ui.label(p.as_str());
                                if ui.small_button("Cancel").on_hover_text("Cancel this host's pending restart/shutdown").clicked() {
                                    cancel = Some(d.ip);
                                }
                            }
                            None => {
                                ui.label("-");
                            }
                        });
                        ui.end_row();
                    }
                });
            });

            if let Some(cip) = cancel {
                let targets = self.winrm_targets();
                self.bulk_on(vec![cip.to_string()], "Cancel pending job", false, move |c, ip| {
                    ops::abort(c, ip, targets.get(ip).map(|s| s.as_str()).unwrap_or(ip))
                });
            }
        });
    }

    // ---------------- UI: dialogs ----------------

    fn dialogs(&mut self, ctx: &egui::Context) {
        // Credentials
        if self.show_creds && !self.minimized_windows.contains("credentials") {
            let mut open = true;
            let mut apply = false;
            let mut test = false;
            let mut clear = false;
            let mut remove_selected_profiles = false;
            egui::Window::new("Admin credentials").title_bar(false).collapsible(false).resizable(true).default_width(600.0).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, "Admin credentials");
                if minimize { self.minimized_windows.insert("credentials".into()); }
                if close { open = false; }
                ui.label("Choose the Windows account for remote actions.");
                ui.label("Domain account: enter the domain and username; the domain controller and DNS must be reachable for network sign-in.");
                ui.label("Different local password per PC: enter that PC's computer name and local username. Select one PC at a time to save a separate profile.");
                ui.label("Username can be the account alone, or DOMAIN\\username with Domain / PC name left blank.");
                ui.label("Leave account fields empty for your current Windows login. Credentials stay in memory only.");
                ui.add_space(4.0);
                egui::Grid::new("credgrid").num_columns(2).show(ui, |ui| {
                    ui.label("Domain / PC name:");
                    ui.add(egui::TextEdit::singleline(&mut self.cred_edit.domain).desired_width(220.0).hint_text("target PC name on workgroup"));
                    ui.end_row();
                    ui.label("Username:");
                    ui.add(egui::TextEdit::singleline(&mut self.cred_edit.user).desired_width(220.0));
                    ui.end_row();
                    ui.label("Password:");
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.cred_edit.pass)
                            .password(!self.reveal_cred_password)
                            .desired_width(190.0));
                        let (rect, response) = ui.allocate_exact_size(egui::vec2(26.0, 24.0), egui::Sense::click());
                        let center = rect.center();
                        let color = ui.visuals().text_color();
                        let stroke = egui::Stroke::new(1.2_f32, color);
                        let points = [
                            center + egui::vec2(-8.0, 0.0),
                            center + egui::vec2(-4.0, -4.0),
                            center + egui::vec2(0.0, -5.0),
                            center + egui::vec2(4.0, -4.0),
                            center + egui::vec2(8.0, 0.0),
                            center + egui::vec2(4.0, 4.0),
                            center + egui::vec2(0.0, 5.0),
                            center + egui::vec2(-4.0, 4.0),
                            center + egui::vec2(-8.0, 0.0),
                        ];
                        for pair in points.windows(2) {
                            ui.painter().line_segment([pair[0], pair[1]], stroke);
                        }
                        ui.painter().circle_filled(center, 2.0, color);
                        if !self.reveal_cred_password {
                            ui.painter().line_segment([
                                center + egui::vec2(-7.0, 7.0),
                                center + egui::vec2(7.0, -7.0),
                            ], stroke);
                        }
                        let response = response.on_hover_text(if self.reveal_cred_password { "Hide password" } else { "Show password" });
                        if response.clicked() {
                            self.reveal_cred_password = !self.reveal_cred_password;
                        }
                    });
                    ui.end_row();
                    ui.label("Test against IP:");
                    ui.add(egui::TextEdit::singleline(&mut self.test_ip).desired_width(220.0).hint_text("192.0.2.20"));
                    ui.end_row();
                });
                ui.add_space(6.0);
                ui.label("Test checks SMB login to this IP using the values shown. Selecting one PC fills its IP and loads its saved profile. It does not prove RPC/session permissions.");
                ui.checkbox(&mut self.cred_apply_selected, "Apply this account only to selected hosts");
                if self.cred_apply_selected {
                    ui.label(format!("{} host(s) selected. For unique passwords, select one PC, apply its profile, then repeat for each PC.", self.selected.len()));
                } else {
                    ui.label("This account is the default for hosts without a host-specific profile.");
                }
                ui.horizontal(|ui| {
                    if ui.button("Apply").clicked() {
                        apply = true;
                    }
                    if ui.button("Test SMB login").clicked() {
                        test = true;
                    }
                    if ui.button("Clear").clicked() {
                        clear = true;
                    }
                    if ui.button("Remove selected profiles").clicked() {
                        remove_selected_profiles = true;
                    }
                });
            });
            if remove_selected_profiles {
                let selected: Vec<String> = self.selected.iter().map(|ip| ip.to_string()).collect();
                for ip in &selected {
                    self.host_creds.remove(ip);
                }
                self.log(format!("Removed credential overrides for {} selected host(s); they use the default account.", selected.len()));
            }
            if clear {
                self.cred_edit = Creds::default();
                if self.cred_apply_selected {
                    let selected: Vec<String> =
                        self.selected.iter().map(|ip| ip.to_string()).collect();
                    for ip in &selected {
                        self.host_creds.remove(ip);
                    }
                    self.log(format!(
                        "Cleared credential overrides for {} selected host(s).",
                        selected.len()
                    ));
                } else {
                    self.creds = Creds::default();
                    self.log("Default credentials cleared - using the current Windows login where no host override is set.");
                }
            }
            if apply {
                if self.cred_apply_selected {
                    if self.selected.is_empty() {
                        self.log("Select host(s) first, or turn off the selected-host option to set the default account.");
                    } else {
                        let profile = self.cred_edit.clone();
                        let selected: Vec<String> =
                            self.selected.iter().map(|ip| ip.to_string()).collect();
                        for ip in &selected {
                            if profile.is_set() {
                                self.host_creds.insert(ip.clone(), profile.clone());
                            } else {
                                self.host_creds.remove(ip);
                            }
                        }
                        self.show_creds = false;
                        self.log(format!(
                            "Host-specific credentials applied to {} selected host(s).",
                            selected.len()
                        ));
                    }
                } else {
                    self.creds = self.cred_edit.clone();
                    self.show_creds = false;
                    self.log(format!(
                        "Default credentials set for {}",
                        if self.creds.is_set() {
                            self.creds.qualified()
                        } else {
                            "current Windows login".to_string()
                        }
                    ));
                }
            }
            if test {
                let ip = self.test_ip.trim().to_string();
                if ip.parse::<Ipv4Addr>().is_err() {
                    self.log("Enter a valid IP in 'Test against IP'.");
                } else {
                    let c = self.cred_edit.clone();
                    let tx = self.tx.clone();
                    self.log(format!("Testing credentials against {} ...", ip));
                    std::thread::spawn(move || {
                        let r = ops::test_credentials(&c, &ip);
                        tx.send(Event::Result(r));
                    });
                }
            }
            if !open {
                self.show_creds = false;
                self.reveal_cred_password = false;
            }
        }

        // Agentless command palette. Commands are parsed locally and only map to
        // a small app allowlist; arbitrary shell text is never sent from this box.
        if self.show_command && !self.minimized_windows.contains("quick") {
            let mut open = true;
            let mut scan_apps = false;
            let mut app_action: Option<(usize, bool)> = None;
            let mut navigate = false;
            let mut launch_manual = false;
            let mut close_manual = false;
            let mut navigate_manual = false;
            let mut open_manual_text = false;
            egui::Window::new("Quick Command").title_bar(false).collapsible(false).default_pos([70.0, 125.0]).default_size([860.0, 760.0]).min_size([680.0, 520.0]).resizable(true).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, "Quick Command");
                if minimize { self.minimized_windows.insert("quick".into()); }
                if close { open = false; }
                egui::ScrollArea::vertical().auto_shrink([false, false]).max_height(620.0).show(ui, |ui| {
                self.ui_endpoint_picker(ui, "quick-targets");
                let selected_for_ui = self.selected_ips();
                ui.label(RichText::new(format!("App, browser, and text actions target all {} selected endpoint(s). Inventory is read from one host; select that host along with the destinations to use its app list.", selected_for_ui.len())).color(TEAL));
                let only_ip = if selected_for_ui.len() == 1 { selected_for_ui.first().cloned().unwrap_or_default() } else { String::new() };
                let inventory_host_selected = selected_for_ui.iter().any(|ip| ip == &self.quick_apps_host);
                ui.label(if only_ip.is_empty() { "Select one host to scan its app inventory. Actions below still support multiple selected endpoints.".to_string() } else { format!("Inventory host: {}", only_ip) });
                if ui.add_enabled(selected_for_ui.len() == 1, egui::Button::new("Scan installed applications on this PC")).clicked() { scan_apps = true; }
                if inventory_host_selected && !self.quick_apps.is_empty() {
                    ui.label(format!("{} installed entries from {}. Open/Close applies to all selected endpoints.", self.quick_apps.len(), self.quick_apps_host));
                    if let Some(status) = &self.quick_apps_status {
                        ui.label(RichText::new(format!("Partial inventory: {}", status)).color(ORANGE));
                    }
                    egui::ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                        egui::Grid::new("quick_installed_apps").striped(true).show(ui, |ui| {
                            ui.strong("Application"); ui.strong("Version"); ui.strong("Actions"); ui.end_row();
                            for (idx, app) in self.quick_apps.iter().enumerate() {
                                ui.selectable_value(&mut self.quick_app_selected, Some(idx), &app.name);
                                ui.label(&app.version);
                                ui.horizontal(|ui| {
                                    if ui.small_button("Open all").clicked() { app_action = Some((idx, true)); }
                                    if ui.small_button("Close all").clicked() { app_action = Some((idx, false)); }
                                });
                                ui.end_row();
                            }
                        });
                    });
                    ui.separator();
                    if ui.button("Open search or link in selected browser").clicked() { navigate = true; }
                } else if !only_ip.is_empty() {
                    if self.quick_apps_host == only_ip {
                        if let Some(status) = &self.quick_apps_status {
                            ui.label(RichText::new(format!("Application inventory unavailable: {}", status)).color(ORANGE));
                        } else {
                            ui.label(RichText::new("No application entries were returned for this host.").color(GREY));
                        }
                    } else {
                        ui.label(RichText::new("No app list loaded for this selected host yet. Scan it above.").color(GREY));
                    }
                }
                ui.separator();
                ui.label("Browser URL or search (works with a scanned or manually named browser):");
                ui.add(egui::TextEdit::singleline(&mut self.quick_web_input).desired_width(410.0).hint_text("search words or https://youtube.com/watch?..."));
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.quick_fullscreen, "Fullscreen browser (YouTube uses kiosk mode)");
                    ui.checkbox(&mut self.quick_autoplay, "Request YouTube autoplay");
                });
                ui.label("Open a common app by executable name (works even when app inventory is incomplete):");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.quick_manual_app).desired_width(210.0).hint_text("edge.exe, chrome.exe, notepad.exe, winword.exe"));
                    if ui.button("Open app by name").clicked() { launch_manual = true; }
                    if ui.button("Close app by name").clicked() { close_manual = true; }
                    if ui.button("Open search/link in this browser").clicked() { navigate_manual = true; }
                });
                ui.label(RichText::new("Supported: Edge, Chrome, Brave, Firefox, Notepad, Word, Excel, Calculator, Paint. URLs/searches work with browser names.").color(GREY).small());
                ui.horizontal(|ui| {
                    ui.label("Text editor:");
                    ui.add(egui::TextEdit::singleline(&mut self.quick_text_app).desired_width(180.0).hint_text("blank = Notepad, or winword.exe"));
                });
                ui.label("Text to open:");
                ui.add(egui::TextEdit::multiline(&mut self.quick_text).desired_width(410.0).desired_rows(4).hint_text("Type up to 4 KiB of text"));
                if ui.button("Open text in app name").clicked() { open_manual_text = true; }
                ui.label(RichText::new("Visible app actions need a logged-in target user. Typed text is created in that user's Documents\\LanAdminCentral folder and opened on the desktop (4 KiB limit). YouTube requests muted autoplay; browser or site restrictions can still require a click. Kiosk mode hides browser controls; Alt+F4 closes the kiosk window.").color(GREY).small());
                });
            });
            let selected_ips = self.selected_ips();
            if scan_apps {
                if selected_ips.len() != 1 {
                    self.log("Select exactly one host to scan its installed applications.");
                } else {
                    let ip = selected_ips[0].to_string();
                    let targets = self.winrm_targets();
                    let target = targets.get(&ip).cloned().unwrap_or_else(|| ip.clone());
                    self.quick_apps.clear();
                    self.quick_apps_host = ip.clone();
                    self.bulk_on(
                        vec![ip.clone()],
                        "Scan installed applications",
                        true,
                        move |c, host| ops::installed_programs(c, host, &target),
                    );
                }
            }
            if let Some((idx, do_open)) = app_action {
                if !selected_ips.is_empty() {
                    if let Some(app) = self.quick_apps.get(idx).cloned() {
                        let ips = selected_ips.clone();
                        let targets = self.winrm_targets();
                        let host_count = ips.len();
                        if let Some(path) = app.launch_path.clone() {
                            if do_open {
                                self.ask(
                                format!(
                                    "Open '{}' on {} selected PC(s) in each logged-in user's desktop?",
                                    app.name, host_count
                                ),
                                move |a| {
                                    a.bulk_on(
                                        ips,
                                        "Open installed app",
                                        false,
                                        move |c, host| {
                                            let server = targets.get(host).map(String::as_str).unwrap_or(host);
                                            ops::launch_installed_app(
                                                c, host, server, &path, "", false,
                                            )
                                        },
                                    );
                                },
                            );
                            } else {
                                self.ask(
                                    format!(
                                    "Close '{}' on {} selected PC(s)? Unsaved work may be lost.",
                                    app.name, host_count
                                ),
                                    move |a| {
                                        a.bulk_on(
                                            ips,
                                            "Close installed app",
                                            true,
                                            move |c, host| {
                                                let server = targets
                                                    .get(host)
                                                    .map(String::as_str)
                                                    .unwrap_or(host);
                                                ops::close_installed_app(c, host, &server, &path)
                                            },
                                        );
                                    },
                                );
                            }
                        } else if ops::manual_app_executable(&app.name).is_some() {
                            let name = app.name.clone();
                            if do_open {
                                self.ask(
                                format!(
                                    "Open '{}' on {} selected PC(s) in each logged-in user's desktop?",
                                    name, host_count
                                ),
                                move |a| {
                                    a.bulk_on(
                                        ips,
                                        "Open installed app",
                                        false,
                                        move |c, host| {
                                            let server = targets.get(host).map(String::as_str).unwrap_or(host);
                                            ops::launch_named_app(
                                                c, host, server, &name, "", false,
                                            )
                                        },
                                    );
                                },
                            );
                            } else {
                                self.ask(format!("Close '{}' on {} selected PC(s)? Unsaved work may be lost.", name, host_count),
                                move |a| {
                                    a.bulk_on(
                                        ips,
                                        "Close installed app",
                                        true,
                                        move |c, host| {
                                            let server = targets.get(host).map(String::as_str).unwrap_or(host);
                                            ops::close_named_app(c, host, &server, &name)
                                        },
                                    );
                                },
                            );
                            }
                        } else {
                            self.log(format!(
                                "{} has no usable executable path or supported executable name.",
                                app.name
                            ));
                        }
                    }
                } else {
                    self.log(
                        "Select one or more endpoints before opening or closing an installed app.",
                    );
                }
            }
            if navigate {
                let url = ops::web_navigation_target(&self.quick_web_input);
                let app = self
                    .quick_app_selected
                    .and_then(|i| self.quick_apps.get(i))
                    .cloned();
                if selected_ips.is_empty() {
                    self.log("Select one or more endpoints first.");
                } else if let Some(app) = app {
                    if !ops::manual_app_executable(&app.name)
                        .map(|(_, _, browser)| browser)
                        .unwrap_or(false)
                    {
                        self.log("Select an installed browser before opening a link.");
                    } else if let Some(mut url) = url {
                        if self.quick_autoplay
                            && (url.contains("youtube.com/") || url.contains("youtu.be/"))
                        {
                            url = ops::youtube_autoplay_target(&url).unwrap_or_else(|| {
                                let mut target = url;
                                if !target.contains("autoplay=") {
                                    target.push(if target.contains('?') { '&' } else { '?' });
                                    target.push_str("autoplay=1");
                                }
                                if !target.contains("mute=") {
                                    target.push(if target.contains('?') { '&' } else { '?' });
                                    target.push_str("mute=1");
                                }
                                target
                            });
                        }
                        let fullscreen = self.quick_fullscreen;
                        let ips = selected_ips.clone();
                        let targets = self.winrm_targets();
                        let host_count = ips.len();
                        self.ask(
                            format!(
                                "Open this page in {} on {} selected PC(s){}?\n{}",
                                app.name,
                                host_count,
                                if fullscreen {
                                    " (fullscreen requested)"
                                } else {
                                    ""
                                },
                                url
                            ),
                            move |a| {
                                a.bulk_on(ips, "Open browser page", false, move |c, host| {
                                    let server =
                                        targets.get(host).map(String::as_str).unwrap_or(host);
                                    ops::launch_named_app(
                                        c, host, server, &app.name, &url, fullscreen,
                                    )
                                });
                            },
                        );
                    } else {
                        self.log("Enter a search phrase or a valid HTTP(S) URL.");
                    }
                } else {
                    self.log("Scan the host's apps and select a browser first.");
                }
            }
            if launch_manual {
                if selected_ips.is_empty() {
                    self.log("Select one or more endpoints first.");
                } else {
                    let ips = selected_ips.clone();
                    let targets = self.winrm_targets();
                    let host_count = ips.len();
                    let name = self.quick_manual_app.trim().to_string();
                    if name.is_empty() {
                        self.log("Enter an executable name such as msedge.exe or notepad.exe.");
                    } else {
                        self.ask(
                            format!(
                                "Open {} on {} selected PC(s) in each logged-in user's desktop?",
                                name, host_count
                            ),
                            move |a| {
                                a.bulk_on(
                                    ips,
                                    "Open app by executable name",
                                    false,
                                    move |c, host| {
                                        let server =
                                            targets.get(host).map(String::as_str).unwrap_or(host);
                                        ops::launch_named_app(c, host, server, &name, "", false)
                                    },
                                );
                            },
                        );
                    }
                }
            }
            if navigate_manual {
                if selected_ips.is_empty() {
                    self.log("Select one or more endpoints first.");
                } else if let Some(mut url) = ops::web_navigation_target(&self.quick_web_input) {
                    let name = if self.quick_manual_app.trim().is_empty() {
                        self.quick_text_app.trim().to_string()
                    } else {
                        self.quick_manual_app.trim().to_string()
                    };
                    if ![
                        "edge",
                        "edge.exe",
                        "msedge.exe",
                        "chrome",
                        "chrome.exe",
                        "brave",
                        "brave.exe",
                        "firefox",
                        "firefox.exe",
                    ]
                    .iter()
                    .any(|n| name.eq_ignore_ascii_case(n))
                    {
                        self.log(
                            "Enter Edge, Chrome, Brave, or Firefox executable name to open a URL.",
                        );
                    } else {
                        if self.quick_autoplay
                            && (url.contains("youtube.com/") || url.contains("youtu.be/"))
                        {
                            url = ops::youtube_autoplay_target(&url).unwrap_or_else(|| {
                                let mut target = url;
                                if !target.contains("autoplay=") {
                                    target.push(if target.contains('?') { '&' } else { '?' });
                                    target.push_str("autoplay=1");
                                }
                                if !target.contains("mute=") {
                                    target.push(if target.contains('?') { '&' } else { '?' });
                                    target.push_str("mute=1");
                                }
                                target
                            });
                        }
                        let fullscreen = self.quick_fullscreen;

                        let ips = selected_ips.clone();
                        let targets = self.winrm_targets();
                        let host_count = ips.len();
                        self.ask(
                            format!(
                                "Open this page with {} on {} selected PC(s)?\n{}",
                                name, host_count, url
                            ),
                            move |a| {
                                a.bulk_on(
                                    ips,
                                    "Open URL in named browser",
                                    false,
                                    move |c, host| {
                                        let server =
                                            targets.get(host).map(String::as_str).unwrap_or(host);
                                        ops::launch_named_app(
                                            c, host, server, &name, &url, fullscreen,
                                        )
                                    },
                                );
                            },
                        );
                    }
                } else {
                    self.log("Enter search text or a valid HTTP(S) URL.");
                }
            }
            if close_manual {
                if selected_ips.is_empty() {
                    self.log("Select one or more endpoints first.");
                } else {
                    let ips = selected_ips.clone();
                    let targets = self.winrm_targets();
                    let host_count = ips.len();
                    let name = if self.quick_manual_app.trim().is_empty() {
                        "notepad.exe".to_string()
                    } else {
                        self.quick_manual_app.trim().to_string()
                    };
                    self.ask(
                        format!(
                            "Close all {} processes on {} selected PC(s)? Unsaved work may be lost.",
                            name, host_count
                        ),
                        move |a| {
                            a.bulk_on(
                                ips,
                                "Close app by executable name",
                                true,
                                move |c, host| {
                                    let server = targets.get(host).map(String::as_str).unwrap_or(host);
                                    ops::close_named_app(c, host, server, &name)
                                },
                            );
                        },
                    );
                }
            }
            if open_manual_text {
                if selected_ips.is_empty() {
                    self.log("Select one or more endpoints first.");
                } else if self.quick_text.len() > 4 * 1024 {
                    self.log("Text is limited to 4 KiB for a safe target-side command line.");
                } else {
                    let ips = selected_ips.clone();
                    let targets = self.winrm_targets();
                    let host_count = ips.len();
                    let name = self.quick_manual_app.trim().to_string();
                    let text = self.quick_text.clone();
                    let display = if name.is_empty() {
                        "Notepad".to_string()
                    } else {
                        name.clone()
                    };
                    self.ask(
                        format!(
                            "Open the text document in {} on {} selected PC(s)?",
                            display, host_count
                        ),
                        move |a| {
                            a.bulk_on(ips, "Open text in app name", false, move |c, host| {
                                let server = targets.get(host).map(String::as_str).unwrap_or(host);
                                ops::open_text_named_app(c, host, server, &name, &text)
                            });
                        },
                    );
                }
            }
            if !open {
                self.show_command = false;
            }
        }

        // MSI deployment: packages are copied over the target's administrative
        // share and installed silently by a temporary SYSTEM scheduled task.
        let mut software_uninstall_choice: Option<(String, String)> = None;
        if self.show_software && !self.minimized_windows.contains("software") {
            let mut open = true;
            let mut install = false;
            let mut install_exe = false;
            let mut uninstall = false;
            let mut uninstall_named = false;
            let mut scan_inventory = false;
            egui::Window::new("Software Management").title_bar(false).collapsible(false).resizable(true).default_pos([120.0, 140.0]).default_width(760.0).default_height(680.0).min_width(620.0).min_height(420.0).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, "Software Management");
                if minimize { self.minimized_windows.insert("software".into()); }
                if close { open = false; }
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.heading("Software management");
                self.ui_endpoint_picker(ui, "software-targets");
                ui.label(format!("Windows targets: {} selected host(s)", self.selected.len()));
                ui.horizontal(|ui| {
                    ui.label("Installed software");
                    if ui.add_enabled(!self.selected.is_empty(), egui::Button::new(format!("Scan selected PCs ({})", self.selected.len()))).clicked() { scan_inventory = true; }
                });
                ui.label(RichText::new("Scan the selected PCs, then choose Uninstall beside an MSI application. Non-MSI entries remain visible without an uninstall control.").color(GREY).small());
                if self.results_title == "Installed programs" && !self.results.is_empty() {
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical().max_height(210.0).show(ui, |ui| {
                        for result in &self.results {
                            egui::CollapsingHeader::new(format!(
                                "{}  ·  {}  ·  {}",
                                result.ip,
                                if result.ok { "Inventory ready" } else { "Scan failed" },
                                result.title
                            ))
                            .default_open(true)
                            .show(ui, |ui| {
                                if result.ok && !result.installed_apps.is_empty() {
                                    ui.label(format!(
                                        "{} installed application(s)",
                                        result.installed_apps.len()
                                    ));
                                    egui::Grid::new(("software_inventory", &result.ip))
                                        .striped(true)
                                        .show(ui, |ui| {
                                            ui.strong("Application");
                                            ui.strong("Version");
                                            ui.strong("Installer");
                                            ui.strong("Action");
                                            ui.end_row();
                                            for app in &result.installed_apps {
                                                ui.label(&app.name);
                                                ui.label(if app.version.is_empty() {
                                                    "Not available"
                                                } else {
                                                    &app.version
                                                });
                                                ui.label(if app.product_code.is_some() {
                                                    "MSI"
                                                } else {
                                                    "Other / unknown"
                                                });
                                                if let Some(code) = &app.product_code {
                                                    if ui.small_button("Uninstall MSI").clicked() {
                                                        software_uninstall_choice =
                                                            Some((app.name.clone(), code.clone()));
                                                    }
                                                } else {
                                                    ui.label("—");
                                                }
                                                ui.end_row();
                                            }
                                        });
                                } else if result.ok && !result.msi_products.is_empty() {
                                    for (name, code) in &result.msi_products {
                                        ui.horizontal(|ui| {
                                            ui.label(format!("{}  ({})", name, code));
                                            if ui.small_button("Uninstall MSI").clicked() {
                                                software_uninstall_choice =
                                                    Some((name.clone(), code.clone()));
                                            }
                                        });
                                    }
                                } else if result.ok {
                                    ui.label("No installed application entries were returned.");
                                } else {
                                    ui.label(RichText::new(&result.text).small().color(RED));
                                }
                            });
                        }
                    });
                }
                ui.separator();
                ui.label("Install MSI package from this PC:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.msi_path).desired_width(340.0).hint_text("Choose an MSI package"));
                    if ui.button("Browse…").clicked() {
                        if let Some(path) = rfd::FileDialog::new().add_filter("Windows Installer package", &["msi"]).pick_file() {
                            self.msi_path = path.display().to_string();
                        }
                    }
                    if ui.button(format!("Install on {} selected", self.selected.len())).clicked() { install = true; }
                });
                ui.label(RichText::new("Uses /qn /norestart and returns an MSI log excerpt. MSI only; EXE setup switches vary by vendor.").color(GREY).small());
                ui.separator();
                ui.label("Install a vendor EXE installer:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.exe_path).desired_width(340.0).hint_text("Choose an EXE installer"));
                    if ui.button("Browse…").clicked() {
                        if let Some(path) = rfd::FileDialog::new().add_filter("Windows executable", &["exe"]).pick_file() {
                            self.exe_path = path.display().to_string();
                        }
                    }
                    if ui.button(format!("Run EXE on {} selected", self.selected.len())).clicked() { install_exe = true; }
                });
                ui.horizontal(|ui| {
                    ui.label("Documented installer switches:");
                    ui.add(egui::TextEdit::singleline(&mut self.exe_args).desired_width(290.0).hint_text("/silent /install"));
                });
                egui::ComboBox::from_label("Install context")
                    .selected_text(if self.exe_per_user { "Logged-in user (per-user apps)" } else { "SYSTEM (machine-wide)" })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.exe_per_user, true, "Logged-in user (per-user apps)");
                        ui.selectable_value(&mut self.exe_per_user, false, "SYSTEM (machine-wide)");
                    });
                ui.label(RichText::new("EXE installers have publisher-specific switches. Per-user context needs a logged-in user; SYSTEM context may require admin rights and may not create an app in that user's profile. Verify completion in Installed Programs.").color(GREY).small());
                ui.separator();
                ui.label("Uninstall MSI by ProductCode GUID:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.uninstall_code).desired_width(360.0).hint_text("{12345678-1234-1234-1234-123456789ABC}"));
                    if ui.button(format!("Uninstall on {} selected", self.selected.len())).clicked() { uninstall = true; }
                });
                ui.label(RichText::new("Only Windows Installer (MSI) product codes are accepted. A reboot-required result is reported; the app will not reboot targets automatically.").color(GREY).small());
                ui.separator();
                ui.label("Uninstall an installed application by exact display name:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.uninstall_name).desired_width(360.0).hint_text("Exact name from Installed software scan"));
                    if ui.button(format!("Find and uninstall on {} selected", self.selected.len())).clicked() { uninstall_named = true; }
                });
                ui.label(RichText::new("The app checks each selected PC's installed-program list and only uninstalls an exact MSI name match. EXE/store apps require their publisher's uninstaller.").color(GREY).small());
                ui.label(RichText::new("Requires target C$ access and Remote Scheduled Tasks RPC. Local elevation alone does not grant target permissions.").color(GREY).small());
                });
            });
            if scan_inventory {
                let targets = self.winrm_targets();
                self.bulk("Installed programs", true, move |c, ip| {
                    ops::installed_programs(
                        c,
                        ip,
                        targets.get(ip).map(String::as_str).unwrap_or(ip),
                    )
                });
            }
            if install || install_exe || uninstall || uninstall_named {
                let ips = self.selected_ips();
                let package = self.msi_path.trim().to_string();
                let exe = self.exe_path.trim().to_string();
                let exe_args = self.exe_args.trim().to_string();
                let exe_per_user = self.exe_per_user;
                let product = self.uninstall_code.trim().to_string();
                let app_name = self.uninstall_name.trim().to_string();
                if ips.is_empty() {
                    self.log("Select at least one host before software deployment.");
                } else if install_exe {
                    let path = std::path::Path::new(&exe);
                    match path.metadata() {
                        Ok(meta)
                            if path
                                .extension()
                                .and_then(|x| x.to_str())
                                .map(|x| x.eq_ignore_ascii_case("exe"))
                                == Some(true) =>
                        {
                            let bytes = meta.len();
                            let context = if exe_per_user {
                                "the logged-in user's desktop"
                            } else {
                                "SYSTEM"
                            };
                            self.ask(format!("Run this EXE installer on {} selected PC(s) as {}?\n{}\nArguments: {}\nSize: {} bytes\nUse only switches documented by this software's publisher.", ips.len(), context, exe, if exe_args.is_empty() { "(none)" } else { &exe_args }, bytes), move |app| {
                                app.bulk_on(ips, "EXE software install", true, move |c, ip| ops::install_exe(c, ip, &exe, &exe_args, exe_per_user));
                            });
                        }
                        _ => self.log("Enter a readable local .exe installer path first."),
                    }
                } else if install {
                    let path = std::path::Path::new(&package);
                    match path.metadata() {
                        Ok(meta)
                            if path
                                .extension()
                                .and_then(|x| x.to_str())
                                .map(|x| x.eq_ignore_ascii_case("msi"))
                                == Some(true) =>
                        {
                            let count = meta.len();
                            self.ask(format!("Install this MSI on {} selected host(s)?\n{}\nSize: {} bytes\nA silent system-wide install will run; no target will be restarted automatically.", ips.len(), package, count), move |app| {
                                app.log(format!("Approved MSI install: {} ({} bytes)", package, count));
                                app.bulk_on(ips, "Software install", true, move |c, ip| ops::install_msi(c, ip, &package));
                            });
                        }
                        _ => self.log("Enter a readable local .msi file path first."),
                    }
                } else if uninstall_named {
                    if app_name.is_empty() {
                        self.log("Enter the exact installed application name first.");
                    } else {
                        let targets = self.winrm_targets();
                        self.ask(format!("Find the exact installed app '{}' on {} selected PC(s), then uninstall it if it is an MSI?", app_name, ips.len()), move |app| {
                            app.bulk_on(ips, "Software uninstall", true, move |c, ip| {
                                ops::uninstall_msi_by_name(c, ip, targets.get(ip).map(String::as_str).unwrap_or(ip), &app_name)
                            });
                        });
                    }
                } else if product.is_empty() {
                    self.log("Enter the MSI ProductCode GUID first.");
                } else {
                    self.ask(format!("Uninstall MSI product {} from {} selected host(s)? This may remove the application for every user.", product, ips.len()), move |app| {
                        app.log(format!("Approved MSI uninstall: {}", product));
                        app.bulk_on(ips, "Software uninstall", true, move |c, ip| ops::uninstall_msi(c, ip, &product));
                    });
                }
            }
            if !open {
                self.show_software = false;
            }
        }
        if let Some((name, _product_code)) = software_uninstall_choice {
            let ips = self.selected_ips();
            if ips.is_empty() {
                self.log("Select the endpoint(s) that should receive this uninstall before choosing the MSI row.");
            } else {
                self.ask(
                    format!(
                        "Uninstall '{}' from {} selected PC(s)? This may remove it for all users and can disrupt open work.",
                        name, ips.len()
                    ),
                    move |app| {
                        let targets = app.winrm_targets();
                        app.bulk_on(ips, "Software uninstall", true, move |c, host| {
                            ops::uninstall_msi_by_name(
                                c,
                                host,
                                targets.get(host).map(String::as_str).unwrap_or(host),
                                &name,
                            )
                        });
                    },
                );
            }
        }

        // Message
        if self.show_msg && !self.minimized_windows.contains("message") {
            let mut open = true;
            let mut send = false;
            egui::Window::new("Send Message").title_bar(false).collapsible(false).resizable(false).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, "Send Message");
                if minimize { self.minimized_windows.insert("message".into()); }
                if close { open = false; }
                ui.label(format!("To {} selected host(s)", self.selected.len()));
                ui.add(egui::TextEdit::multiline(&mut self.msg_text).desired_rows(4).desired_width(380.0));
                ui.checkbox(&mut self.msg_custom_title, "Use a custom title instead of Windows' own \"Message from <you> <time>\"");
                if self.msg_custom_title {
                    ui.horizontal(|ui| {
                        ui.label("Title:");
                        ui.add(egui::TextEdit::singleline(&mut self.msg_title).desired_width(260.0));
                    });
                    ui.checkbox(&mut self.msg_show_time, "Include date/time");
                    ui.label(
                        RichText::new("The popup always shows who it's from, so it can't be anonymous or look like it's from Windows/Microsoft - that's what keeps it an accountable IT notice.")
                            .color(GREY)
                            .small(),
                    );
                } else {
                    ui.horizontal(|ui| {
                        ui.label("Show for (seconds):");
                        ui.add(egui::DragValue::new(&mut self.msg_secs).range(5..=600));
                    });
                }
                if ui.button(RichText::new("Send").strong()).clicked() {
                    send = true;
                }
            });
            if send && !self.msg_text.trim().is_empty() {
                let text = self.msg_text.clone();
                self.show_msg = false;
                if self.msg_custom_title {
                    let title = self.msg_title.trim().to_string();
                    let title = if title.is_empty() {
                        "Message".to_string()
                    } else {
                        title
                    };
                    let from = std::env::var("USERNAME").unwrap_or_else(|_| "IT".to_string());
                    let show_time = self.msg_show_time;
                    let t = self.winrm_targets();
                    self.bulk("Send message", false, move |c, ip| {
                        let alt = t.get(ip).map(|s| s.as_str()).unwrap_or(ip);
                        ops::send_custom_popup(c, ip, alt, &title, &text, &from, show_time)
                    });
                } else {
                    let secs = self.msg_secs;
                    let t = self.winrm_targets();
                    self.bulk("Send message", false, move |c, ip| {
                        let alt = t.get(ip).map(|s| s.as_str()).unwrap_or(ip);
                        ops::send_message(c, ip, alt, &text, secs)
                    });
                }
            }
            if !open {
                self.show_msg = false;
            }
        }

        // Restart / Shutdown
        if let Some(restart) = self
            .power_kind
            .filter(|_| !self.minimized_windows.contains("power"))
        {
            let mut open = true;
            let mut go = false;
            let title = if restart { "Restart" } else { "Shutdown" };
            egui::Window::new(title)
                .title_bar(false)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
                    let (minimize, close) = dialog_titlebar(ui, title);
                    if minimize {
                        self.minimized_windows.insert("power".into());
                    }
                    if close {
                        open = false;
                    }
                    ui.label(format!(
                        "{} {} selected host(s)",
                        title,
                        self.selected.len()
                    ));
                    ui.horizontal(|ui| {
                        ui.label("Delay (seconds):");
                        ui.add(egui::DragValue::new(&mut self.power_delay).range(0..=3600));
                    });
                    ui.label("Message shown to the user:");
                    ui.add(
                        egui::TextEdit::multiline(&mut self.power_text)
                            .desired_rows(3)
                            .desired_width(380.0),
                    );
                    if ui
                        .button(RichText::new(format!("{} ...", title)).strong())
                        .clicked()
                    {
                        go = true;
                    }
                });
            if go {
                let delay = self.power_delay;
                let text = self.power_text.clone();
                // Same snapshot-before-confirm fix as Sign Out above.
                let ips = self.selected_ips();
                let targets = self.winrm_targets();
                self.power_kind = None;
                self.ask(
                    format!("{} {} PC(s) in {} seconds?", title, ips.len(), delay),
                    move |app| {
                        app.bulk_on(
                            ips,
                            if restart { "Restart" } else { "Shutdown" },
                            false,
                            move |c, ip| {
                                ops::power(
                                    c,
                                    ip,
                                    targets.get(ip).map(|s| s.as_str()).unwrap_or(ip),
                                    restart,
                                    delay,
                                    &text,
                                )
                            },
                        );
                    },
                );
            }
            if !open {
                self.power_kind = None;
            }
        }

        // PowerShell
        if self.show_ps && !self.minimized_windows.contains("powershell") {
            let mut open = true;
            let mut run = false;
            egui::Window::new("Remote PowerShell").title_bar(false).collapsible(false).default_width(520.0).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, "Remote PowerShell");
                if minimize { self.minimized_windows.insert("powershell".into()); }
                if close { open = false; }
                ui.label(format!("Runs on {} selected host(s) over WinRM (needs port 5985 and TrustedHosts for IPs).", self.selected.len()));
                ui.add(
                    egui::TextEdit::multiline(&mut self.ps_cmd)
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(5)
                        .desired_width(f32::INFINITY),
                );
                if ui.button(RichText::new("Run").strong()).clicked() {
                    run = true;
                }
            });
            if run && !self.ps_cmd.trim().is_empty() {
                let cmd = self.ps_cmd.clone();
                let ips = self.selected_ips();
                if ips.is_empty() {
                    self.log("Select at least one host first (tick the checkboxes).");
                } else {
                    let shown: String = cmd.chars().take(400).collect();
                    let targets = self.winrm_targets();
                    self.ask(
                        format!("Run this command on {} PC(s)?\n\n{}", ips.len(), shown),
                        move |app| {
                            let audit_command = cmd.replace('\r', "\\r").replace('\n', "\\n");
                            app.log(format!(
                                "Remote PowerShell command (full): {}",
                                audit_command
                            ));
                            app.bulk_on(ips, "Remote PowerShell", true, move |c, ip| {
                                let t = targets.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                                ops::remote_powershell(c, ip, &t, &cmd)
                            });
                        },
                    );
                }
            }
            if !open {
                self.show_ps = false;
            }
        }

        // Services (sc.exe - Computer Management's service list/control, over the same
        // RPC/SMB session as everything else; not PowerShell, no scheduled task).
        if self.show_svc && !self.minimized_windows.contains("services") {
            let mut open = true;
            let mut list = false;
            let mut verb: Option<ops::ServiceVerb> = None;
            egui::Window::new("Services").title_bar(false).collapsible(false).default_width(480.0).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, "Services");
                if minimize { self.minimized_windows.insert("services".into()); }
                if close { open = false; }
                ui.label(format!("Runs on {} selected host(s).", self.selected.len()));
                if ui.button("List services").clicked() {
                    list = true;
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("Service name:");
                    ui.add(egui::TextEdit::singleline(&mut self.svc_name).hint_text("exact SERVICE_NAME, e.g. Spooler"));
                });
                ui.label(RichText::new("Use the exact short name from 'List services' (SERVICE_NAME column), not the display name.").color(GREY).small());
                ui.horizontal(|ui| {
                    if ui.button(RichText::new("Start").color(GREEN)).clicked() {
                        verb = Some(ops::ServiceVerb::Start);
                    }
                    if ui.button(RichText::new("Stop").color(RED)).clicked() {
                        verb = Some(ops::ServiceVerb::Stop);
                    }
                    if ui.button(RichText::new("Restart").color(ORANGE)).clicked() {
                        verb = Some(ops::ServiceVerb::Restart);
                    }
                });
            });
            if list {
                let t = self.winrm_targets();
                self.bulk("Services", true, move |c, ip| {
                    let target = t.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                    ops::list_services(c, ip, &target)
                });
            }
            if let Some(v) = verb {
                let name = self.svc_name.trim().to_string();
                if name.is_empty() {
                    self.log("Type the service's exact name first (see List services).");
                } else {
                    let t = self.winrm_targets();
                    let ips = self.selected_ips();
                    let action = match v {
                        ops::ServiceVerb::Start => "start",
                        ops::ServiceVerb::Stop => "stop",
                        ops::ServiceVerb::Restart => "restart",
                    };
                    self.ask(format!("{} service '{}' on {} selected host(s)? Stopping a service can interrupt users or dependent applications.", action, name, ips.len()), move |app| {
                        app.bulk_on(ips, "Service control", true, move |c, ip| {
                            let target = t.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                            ops::control_service(c, ip, &target, &name, v)
                        });
                    });
                }
            }
            if !open {
                self.show_svc = false;
            }
        }

        // Processes (tasklist/taskkill - remote equivalent of Task Manager's process list;
        // Task Manager itself has no "connect to another computer" feature the way Event
        // Viewer and Computer Management do, so this is its closest real counterpart, same
        // RPC/SMB session as everything else - no PowerShell, no scheduled task).
        if self.show_proc && !self.minimized_windows.contains("processes") {
            let mut open = true;
            let mut list = false;
            let mut end = false;
            let mut end_row: Option<(String, String, String)> = None;
            egui::Window::new("Processes").title_bar(false).collapsible(false).default_width(480.0).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, "Processes");
                if minimize { self.minimized_windows.insert("processes".into()); }
                if close { open = false; }
                ui.label(format!("Runs on {} selected host(s). Snapshot from Windows Task List; refresh to check again.", self.selected.len()));
                ui.horizontal(|ui| {
                    if ui.button("Refresh processes").clicked() { list = true; }
                    let unresponsive = self.process_rows.iter().filter(|(_, row)| row.status.eq_ignore_ascii_case("not responding")).count();
                    ui.selectable_value(&mut self.proc_only_unresponsive, false, "All processes");
                    ui.selectable_value(&mut self.proc_only_unresponsive, true, format!("Not Responding ({})", unresponsive));
                });
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label("PID or exact image name:");
                    ui.add(egui::TextEdit::singleline(&mut self.proc_target).hint_text("e.g. 4821 or notepad.exe"));
                });
                if ui.button(RichText::new("End Task").color(RED)).clicked() {
                    end = true;
                }
                if !self.process_rows.is_empty() {
                    ui.separator();
                    let visible_count = self.process_rows.iter().filter(|(_, row)| !self.proc_only_unresponsive || row.status.eq_ignore_ascii_case("not responding")).count();
                    ui.label(RichText::new(format!("{} shown · {} process(es) loaded", visible_count, self.process_rows.len())).strong());
                    egui::ScrollArea::vertical().max_height(330.0).show(ui, |ui| {
                        egui::Grid::new("process_rows").striped(true).spacing([10.0, 4.0]).show(ui, |ui| {
                            for heading in ["Host", "PID", "Image", "State", "Memory KB", ""] { ui.label(RichText::new(heading).strong()); }
                            ui.end_row();
                            for (host, row) in &self.process_rows {
                                if self.proc_only_unresponsive && !row.status.eq_ignore_ascii_case("not responding") { continue; }
                                ui.label(host);
                                ui.label(RichText::new(&row.pid).monospace());
                                ui.label(&row.name);
                                ui.label(RichText::new(&row.status).color(if row.status.eq_ignore_ascii_case("not responding") { RED } else { GREEN }));
                                ui.label(&row.mem_kb);
                                if ui.small_button("End").clicked() {
                                    end_row = Some((host.clone(), row.pid.clone(), row.name.clone()));
                                }
                                ui.end_row();
                            }
                        });
                    });
                }
            });
            if list {
                self.process_rows.clear();
                let t = self.winrm_targets();
                self.bulk("Processes", false, move |c, ip| {
                    let target = t.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                    ops::list_processes(c, ip, &target)
                });
            }
            if let Some((ip, pid, name)) = end_row {
                let target = self
                    .winrm_targets()
                    .remove(&ip)
                    .unwrap_or_else(|| ip.clone());
                self.ask(
                    format!(
                        "End {} (PID {}) on {}? The process will be stopped immediately.",
                        name, pid, ip
                    ),
                    move |app| {
                        app.bulk_on(vec![ip.clone()], "End process", true, move |c, host| {
                            ops::end_process(c, host, &target, &pid)
                        });
                    },
                );
            }
            if end {
                let name = self.proc_target.trim().to_string();
                if name.is_empty() {
                    self.log("Type a PID or exact image name first (see List processes).");
                } else {
                    let ips = self.selected_ips();
                    let t = self.winrm_targets();
                    self.ask(
                        format!(
                            "End '{}' on {} PC(s)? Unsaved work in that process will be lost.",
                            name,
                            ips.len()
                        ),
                        move |app| {
                            app.bulk_on(ips, "End process", true, move |c, ip| {
                                let target = t.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                                ops::end_process(c, ip, &target, &name)
                            });
                        },
                    );
                }
            }
            if !open {
                self.show_proc = false;
            }
        }

        // Event Log (wevtutil.exe - what Event Viewer's "Connect to Another Computer" wraps;
        // same reasoning as Services above - no PowerShell, no scheduled task).
        if self.show_evtlog && !self.minimized_windows.contains("eventlog") {
            let mut open = true;
            let mut fetch = false;
            egui::Window::new("Event Log").title_bar(false).collapsible(false).default_width(480.0).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, "Event Log");
                if minimize { self.minimized_windows.insert("eventlog".into()); }
                if close { open = false; }
                ui.label(format!("Reads the newest entries from {} selected host(s).", self.selected.len()));
                ui.horizontal(|ui| {
                    ui.label("Log:");
                    egui::ComboBox::from_id_salt("evtlog_name")
                        .selected_text(&self.evtlog_name)
                        .show_ui(ui, |ui| {
                            for l in ["System", "Application", "Security", "Setup"] {
                                ui.selectable_value(&mut self.evtlog_name, l.to_string(), l);
                            }
                        });
                    ui.label("Count:");
                    ui.add(egui::DragValue::new(&mut self.evtlog_count).range(1..=200));
                });
                ui.label(
                    RichText::new("Security needs the account to be in the target's 'Event Log Readers' group, not just a local admin.")
                        .color(GREY)
                        .small(),
                );
                if ui.button(RichText::new("Fetch").strong()).clicked() {
                    fetch = true;
                }
            });
            if fetch {
                let log = self.evtlog_name.clone();
                let count = self.evtlog_count;
                let t = self.winrm_targets();
                self.bulk("Event log", true, move |c, ip| {
                    let target = t.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                    ops::event_log(c, ip, &target, &log, count)
                });
            }
            if !open {
                self.show_evtlog = false;
            }
        }

        // Add IPs
        if self.show_add && !self.minimized_windows.contains("addips") {
            let mut open = true;
            let mut add = false;
            let mut add_scan = false;
            egui::Window::new("Add IPs").title_bar(false).collapsible(false).default_width(420.0).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, "Add IPs");
                if minimize { self.minimized_windows.insert("addips".into()); }
                if close { open = false; }
                ui.label("One per line or comma separated. Supports 192.0.2.20, 10.0.0.5-40, 192.0.2.0/24");
                ui.add(egui::TextEdit::multiline(&mut self.add_text).desired_rows(8).desired_width(f32::INFINITY));
                ui.horizontal(|ui| {
                    if ui.button("Add").clicked() {
                        add = true;
                    }
                    if ui.button("Add & Scan").clicked() {
                        add_scan = true;
                    }
                });
            });
            if add || add_scan {
                match ops::expand_targets(&self.add_text) {
                    Ok(ips) => {
                        for ip in &ips {
                            self.devices
                                .entry(u32::from(*ip))
                                .or_insert_with(|| Device::new(*ip));
                            self.selected.insert(*ip);
                        }
                        self.log(format!("Added {} host(s) and selected them.", ips.len()));
                        self.show_add = false;
                        if add_scan {
                            self.start_scan(ips);
                        }
                    }
                    Err(e) => self.log(format!("Add IPs error: {}", e)),
                }
            }
            if !open {
                self.show_add = false;
            }
        }

        // Results window
        let mut uninstall_choice: Option<(String, String, String)> = None;
        if self.show_results && !self.minimized_windows.contains("results") {
            let mut open = true;
            egui::Window::new(format!("Results - {}", self.results_title))
                .title_bar(false)
                .default_pos([520.0, 155.0])
                .default_size([720.0, 460.0])
                .show(ctx, |ui| {
                    let (minimize, close) =
                        dialog_titlebar(ui, &format!("Results - {}", self.results_title));
                    if minimize {
                        self.minimized_windows.insert("results".into());
                    }
                    if close {
                        open = false;
                    }
                    ui.horizontal(|ui| {
                        ui.label(format!("{} result(s)", self.results.len()));
                        if ui.small_button("Copy all").clicked() {
                            let all: Vec<String> = self
                                .results
                                .iter()
                                .map(|e| format!("== {} ==\n{}", e.ip, e.text))
                                .collect();
                            let all = all.join("\n\n");
                            ui.output_mut(|o| o.copied_text = all);
                        }
                        if ui.small_button("Clear").clicked() {
                            self.results.clear();
                        }
                    });
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for e in &self.results {
                                let head = RichText::new(format!(
                                    "{}  -  {}  -  {}",
                                    e.ip,
                                    if e.ok { "OK" } else { "FAILED" },
                                    e.title
                                ))
                                .color(if e.ok { GREEN } else { RED })
                                .strong();
                                egui::CollapsingHeader::new(head).default_open(true).show(
                                    ui,
                                    |ui| {
                                        for (name, code) in &e.msi_products {
                                            ui.horizontal(|ui| {
                                                ui.label(format!("{}  ({})", name, code));
                                                if ui.small_button("Uninstall this MSI").clicked() {
                                                    uninstall_choice = Some((
                                                        e.ip.clone(),
                                                        name.clone(),
                                                        code.clone(),
                                                    ));
                                                }
                                            });
                                        }
                                        let mut t: &str = &e.text;
                                        ui.add(
                                            egui::TextEdit::multiline(&mut t)
                                                .font(egui::TextStyle::Monospace)
                                                .desired_width(f32::INFINITY)
                                                .desired_rows(3),
                                        );
                                    },
                                );
                            }
                        });
                });
            if !open {
                self.show_results = false;
            }
        }
        if let Some((ip, name, code)) = uninstall_choice {
            self.ask(format!("Uninstall '{}' from {}? This may remove it for all users and can disrupt open work.", name, ip), move |app| {
                app.bulk_on(vec![ip], "Software uninstall", true, move |c, host| ops::uninstall_msi(c, host, &code));
            });
        }

        // Device details
        if let Some(ip) = self
            .details
            .filter(|_| !self.minimized_windows.contains("device"))
        {
            let mut open = true;
            let dev = self.devices.get(&u32::from(ip)).cloned();
            let mut apply_name = false;
            egui::Window::new(format!("Device {}", ip)).title_bar(false).collapsible(false).show(ctx, |ui| {
                let (minimize, close) = dialog_titlebar(ui, &format!("Device {}", ip));
                if minimize { self.minimized_windows.insert("device".into()); }
                if close { open = false; }
                if let Some(d) = dev {
                    egui::Grid::new("detailgrid").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
                        let mut row = |k: &str, v: String| {
                            ui.label(RichText::new(k).strong());
                            ui.label(v);
                            ui.end_row();
                        };
                        row("IP", d.ip.to_string());
                        row("Hostname", d.hostname.clone().unwrap_or_else(|| "-".into()));
                        row(
                            "Status",
                            match d.status {
                                Status::Online => "Online".into(),
                                Status::Offline => "Offline".into(),
                                Status::Unknown if d.detect == "ARP cache only (unconfirmed)" => "ARP only (unconfirmed)".into(),
                                Status::Unknown => "Not scanned".into(),
                            },
                        );
                        row("Latency", d.latency_ms.map(|l| format!("{:.0} ms", l)).unwrap_or_else(|| "-".into()));
                        row("MAC", d.mac.clone().unwrap_or_else(|| "-".into()));
                        row("Vendor", d.vendor.clone().unwrap_or_else(|| "-".into()));
                        row("Logged-in user", d.user.clone().unwrap_or_else(|| "-".into()));
                        row("OS guess", d.os_guess.clone().unwrap_or_else(|| "-".into()));
                        row("Detected by", if d.detect.is_empty() { "-".into() } else { d.detect.clone() });
                        let ports: Vec<String> = d.open_ports.iter().map(|p| format!("{} ({})", p, ops::port_name(*p))).collect();
                        row("Open ports", if ports.is_empty() { "-".into() } else { ports.join(", ") });
                        row("Pending action", d.pending.clone().unwrap_or_else(|| "-".into()));
                        row("Last seen", if d.last_seen.is_empty() { "-".into() } else { d.last_seen.clone() });
                    });
                    ui.separator();
                    ui.horizontal(|ui| {
                        ui.label("Set hostname:");
                        ui.add(egui::TextEdit::singleline(&mut self.name_edit).desired_width(180.0).hint_text("e.g. PC-ACCOUNTS-07"));
                        if ui
                            .button("Apply")
                            .on_hover_text("Used for by-name attempts (Kerberos) when a by-IP connection is refused")
                            .clicked()
                        {
                            apply_name = true;
                        }
                    });
                } else {
                    ui.label("Device no longer in the list.");
                }
            });
            if apply_name {
                let n = self.name_edit.trim().to_string();
                if let Some(d) = self.devices.get_mut(&u32::from(ip)) {
                    d.hostname = if n.is_empty() { None } else { Some(n.clone()) };
                }
                self.log(format!("Hostname for {} set to '{}'.", ip, n));
            }
            if !open {
                self.details = None;
            }
        }

        // Confirmation
        if let Some((text, f)) = self.confirm.take() {
            let mut yes = false;
            let mut no = false;
            egui::Window::new("Please confirm")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(&text);
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .button(RichText::new("Yes, do it").color(Color32::WHITE).strong())
                            .clicked()
                        {
                            yes = true;
                        }
                        if ui.button("Cancel").clicked() {
                            no = true;
                        }
                    });
                });
            if yes {
                f(self);
            } else if !no {
                self.confirm = Some((text, f));
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain();
        ui::render(self, ctx);
    }
}

#[cfg(test)]
mod monitor_tests {
    use super::inventory_status_message;
    #[test]
    fn app_inventory_error_is_shortened_for_the_command_window() {
        let status = inventory_status_message(
            "5 application(s), partial list",
            Some("Target-local completion failed: domain isn't available (os error 1311)"),
        );
        assert!(status.unwrap().contains("domain controller (error 1311)"));
    }
}
