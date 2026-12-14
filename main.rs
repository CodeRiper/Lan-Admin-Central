#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod model;
mod ops;

use eframe::egui::{self, Color32, RichText};
use model::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

const GREEN: Color32 = Color32::from_rgb(70, 190, 110);
const RED: Color32 = Color32::from_rgb(220, 90, 90);
const GREY: Color32 = Color32::from_rgb(140, 140, 150);
const BLUE: Color32 = Color32::from_rgb(45, 110, 190);
const ORANGE: Color32 = Color32::from_rgb(200, 120, 30);
const DARKRED: Color32 = Color32::from_rgb(170, 50, 50);
const TEAL: Color32 = Color32::from_rgb(30, 130, 130);
const SLATE: Color32 = Color32::from_rgb(70, 75, 90);

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    All,
    Online,
    Offline,
}

struct ResultEntry {
    ip: String,
    ok: bool,
    title: String,
    text: String,
    msi_products: Vec<(String, String)>,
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
    bulk_cancels: HashMap<u64, Arc<AtomicBool>>,
    next_bulk_id: u64,

    tab: Tab,
    filter: String,

    creds: Creds,
    host_creds: HashMap<String, Creds>,
    cred_edit: Creds,
    cred_apply_selected: bool,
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
    quick_app_selected: Option<usize>,
    quick_manual_app: String,
    quick_web_input: String,
    quick_fullscreen: bool,
    quick_autoplay: bool,
    show_svc: bool,
    svc_name: String,
    show_proc: bool,
    proc_target: String,
    process_rows: Vec<(String, ProcessInfo)>,
    show_evtlog: bool,
    evtlog_name: String,
    evtlog_count: u32,
    show_software: bool,
    msi_path: String,
    exe_path: String,
    exe_args: String,
    exe_per_user: bool,
    uninstall_code: String,

    show_add: bool,
    add_text: String,

    results: Vec<ResultEntry>,
    show_results: bool,
    results_title: String,

    details: Option<Ipv4Addr>,
    confirm: Option<(String, Box<dyn FnOnce(&mut App)>)>,

    log: Vec<String>,
    show_log: bool,
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1320.0, 800.0])
            .with_min_inner_size([980.0, 560.0]),
        ..Default::default()
    };
    eframe::run_native(
        "LAN Admin Central",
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

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (tx_raw, rx) = mpsc::channel();
        let tx = Tx::new(tx_raw, cc.egui_ctx.clone());
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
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
            tab: Tab::All,
            filter: String::new(),
            creds: Creds::default(),
            host_creds: HashMap::new(),
            cred_edit: Creds::default(),
            cred_apply_selected: false,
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
            quick_app_selected: None,
            quick_manual_app: String::new(),
            quick_web_input: String::new(),
            quick_fullscreen: true,
            quick_autoplay: true,
            show_svc: false,
            svc_name: String::new(),
            show_proc: false,
            proc_target: String::new(),
            process_rows: Vec::new(),
            show_evtlog: false,
            evtlog_name: String::from("System"),
            evtlog_count: 20,
            show_software: false,
            msi_path: String::new(),
            exe_path: String::new(),
            exe_args: String::new(),
            exe_per_user: true,
            uninstall_code: String::new(),
            show_add: false,
            add_text: String::new(),
            results: Vec::new(),
            show_results: false,
            results_title: String::new(),
            details: None,
            confirm: None,
            log: Vec::new(),
            show_log: true,
        };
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
            self.route_warning = Some(warning.clone());
            self.log(format!("Network route conflict: {}", warning));
            false
        } else {
            self.route_warning = None;
            true
        }
    }

    // ---------------- bulk actions ----------------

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
            self.show_results = true;
            self.results_title = label.to_string();
        }
        self.log(format!(
            ">> {} on {} host(s): {}",
            label,
            ips.len(),
            ips.join(", ")
        ));
        self.log(format!("Operator: {}", ops::identity()));
        let default_creds = Arc::new(self.creds.clone());
        let host_creds = Arc::new(self.host_creds.clone());
        let f = Arc::new(f);
        let tx = self.tx.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let run_id = self.next_bulk_id;
        self.next_bulk_id = self.next_bulk_id.wrapping_add(1).max(1);
        self.bulk_cancels.insert(run_id, stop.clone());
        let done_tx = self.tx.clone();
        let work: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |ip: &str| {
            let creds = host_creds.get(ip).unwrap_or(&default_creds);
            let mut r = ops::with_credentials(creds, || (*f)(creds, ip));
            if panel {
                r.panel = true;
            }
            tx.send(Event::Result(r));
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
                Event::BulkDone(id) => {
                    self.bulk_cancels.remove(&id);
                    self.log("Bulk action queue finished. Already-running commands were allowed to finish; queued hosts were cancelled if Stop actions was used.");
                }
            }
        }
    }

    fn handle_result(&mut self, r: ActionResult) {
        if r.action == "processes" {
            self.process_rows
                .extend(r.processes.iter().cloned().map(|row| (r.ip.clone(), row)));
        }
        if r.action == "installed programs" {
            self.quick_apps = r.installed_apps.clone();
            self.quick_apps_host = r.ip.clone();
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
            });
        } else if !r.ok && !r.raw.trim().is_empty() {
            for l in r.raw.lines().filter(|l| !l.trim().is_empty()).take(3) {
                self.log(format!("        {}", l.trim()));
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
            ui.horizontal_wrapped(|ui| {
                ui.heading("LAN Admin Central");
                ui.separator();
                ui.label("Targets:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.subnet)
                        .desired_width(280.0)
                        .hint_text("192.168.1.0/24  |  10.0.0.5-40  |  192.168.1.7"),
                );
                ui.checkbox(&mut self.probe_ports, "Deep scan")
                    .on_hover_text("Also probes common TCP ports and NetBIOS names. On Windows, unresponsive targets get an active same-LAN ARP probe; cached ARP entries are shown as unconfirmed candidates.");
                ui.add(egui::Slider::new(&mut self.threads, 10..=300).text("threads"));
                if self.scanning {
                    if ui.button("Stop").clicked() {
                        self.scan_stop.store(true, Ordering::Relaxed);
                        self.log("Stopping scan...");
                    }
                } else if ui.button(RichText::new("Scan").strong()).clicked() {
                    self.scan_from_input();
                }
                if ui.add_enabled(!self.scanning, egui::Button::new("Rescan Offline")).clicked() {
                    self.rescan_offline();
                }
                if ui.button("Add IPs...").clicked() {
                    self.show_add = true;
                }
                if ui
                    .button("My networks")
                    .on_hover_text("Fill in the subnet of every network adapter of this PC, then press Scan")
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
                ui.separator();
                let selected_profiles = self.selected.iter()
                    .filter(|ip| self.host_creds.contains_key(&ip.to_string()))
                    .count();
                let label = if selected_profiles > 0 {
                    format!("Credentials: {} host profile(s)", selected_profiles)
                } else if self.creds.is_set() {
                    format!("Credentials: {}", self.creds.qualified())
                } else {
                    "Credentials: current Windows login".to_string()
                };
                if ui.button(label).clicked() {
                    self.cred_edit = if selected_profiles == 1 {
                        self.selected.iter().find_map(|ip| self.host_creds.get(&ip.to_string())).cloned().unwrap_or_else(|| self.creds.clone())
                    } else {
                        self.creds.clone()
                    };
                    self.cred_apply_selected = false;
                    self.show_creds = true;
                }
            });
            let total = self.devices.len();
            let online = self.devices.values().filter(|d| d.status == Status::Online).count();
            let offline = self.devices.values().filter(|d| d.status == Status::Offline).count();
            let arp_only = self.devices.values().filter(|d| d.detect == "ARP cache only (unconfirmed)").count();
            let rpc = self.devices.values().filter(|d| d.has_rpc()).count();
            let winrm = self.devices.values().filter(|d| d.has_winrm()).count();
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("Total {}", total)).strong());
                ui.label(RichText::new(format!("Online {}", online)).color(GREEN).strong());
                if arp_only > 0 {
                    ui.label(RichText::new(format!("ARP only {} (unconfirmed)", arp_only)).color(ORANGE));
                }
                if self.sparse {
                    ui.label(RichText::new(format!("Scanned {}", self.progress.1)).color(GREY));
                } else {
                    ui.label(RichText::new(format!("Offline {}", offline)).color(RED).strong());
                }
                ui.label(format!("RPC/SMB {}   WinRM {}   Last scan {}", rpc, winrm, self.last_scan));
                ui.label(RichText::new(format!("Running as: {}", self.identity)).color(GREY));
            });
            if let Some(warning) = &self.route_warning {
                ui.colored_label(ORANGE, warning);
            }
            ui.add_space(4.0);
        });
    }

    // ---------------- UI: action panel ----------------

    fn ui_left(&mut self, ctx: &egui::Context) {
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
                if action_button(ui, "Services", BLUE) {
                    self.show_svc = true;
                }
                if action_button(ui, "Open Services Console", BLUE) {
                    let targets = self.winrm_targets();
                    self.bulk("Services console", false, move |c, ip| {
                        let t = targets.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                        ops::open_services_console(ip, &t, c.is_set())
                    });
                }
                if action_button(ui, "Event Log", BLUE) {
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
                        for stop in self.bulk_cancels.values() {
                            stop.store(true, Ordering::Relaxed);
                        }
                        self.log(
                            "Stopping queued work in all action queues; commands already running will finish.",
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
            });
        });
        if self.show_log {
            egui::TopBottomPanel::bottom("log")
                .resizable(true)
                .default_height(170.0)
                .min_height(60.0)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Execution log").strong());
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

    fn ui_center(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            let n_all = self.devices.len();
            let n_on = self.devices.values().filter(|d| d.status == Status::Online).count();
            let n_off = self.devices.values().filter(|d| d.status == Status::Offline).count();
            let mut select_shown = false;
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::All, format!("All Devices ({})", n_all));
                ui.selectable_value(&mut self.tab, Tab::Online, format!("Online ({})", n_on));
                ui.selectable_value(&mut self.tab, Tab::Offline, format!("Offline ({})", n_off));
                ui.separator();
                ui.label("Filter:");
                ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(200.0).hint_text("ip / host / user / vendor / mac"));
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
        if self.show_creds {
            let mut open = true;
            let mut apply = false;
            let mut test = false;
            let mut clear = false;
            let mut remove_selected_profiles = false;
            egui::Window::new("Admin credentials").open(&mut open).collapsible(false).resizable(false).show(ctx, |ui| {
                ui.label("Choose the Windows account for remote actions.");
                ui.label("For a workgroup PC, use its computer name as Domain / PC name and enter its local admin account.");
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
                    ui.add(egui::TextEdit::singleline(&mut self.cred_edit.pass).password(true).desired_width(220.0));
                    ui.end_row();
                    ui.label("Test against IP:");
                    ui.add(egui::TextEdit::singleline(&mut self.test_ip).desired_width(220.0).hint_text("192.168.1.20"));
                    ui.end_row();
                });
                ui.add_space(6.0);
                ui.checkbox(&mut self.cred_apply_selected, "Apply this account only to selected hosts");
                if self.cred_apply_selected {
                    ui.label(format!("{} host(s) selected. A username can have a different password on each PC.", self.selected.len()));
                } else {
                    ui.label("This account is the default for hosts without a host-specific profile.");
                }
                ui.horizontal(|ui| {
                    if ui.button("Apply").clicked() {
                        apply = true;
                    }
                    if ui.button("Test").clicked() {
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
            }
        }

        // Agentless command palette. Commands are parsed locally and only map to
        // a small app allowlist; arbitrary shell text is never sent from this box.
        if self.show_command {
            let mut open = true;
            let mut scan_apps = false;
            let mut app_action: Option<(usize, bool)> = None;
            let mut navigate = false;
            let mut launch_manual = false;
            let mut close_manual = false;
            let mut navigate_manual = false;
            let mut open_manual_text = false;
            egui::Window::new("Quick Command").open(&mut open).collapsible(false).resizable(true).show(ctx, |ui| {
                let only_ip = if self.selected.len() == 1 { self.selected_ips().first().map(|ip| ip.to_string()).unwrap_or_default() } else { String::new() };
                ui.label(if only_ip.is_empty() { "Select exactly one host to scan and control its installed apps.".to_string() } else { format!("Target: {}", only_ip) });
                if ui.button("Scan installed applications on this PC").clicked() { scan_apps = true; }
                if self.quick_apps_host == only_ip && !self.quick_apps.is_empty() {
                    ui.label(format!("{} installed entries found. Select an app, then open or close it.", self.quick_apps.len()));
                    egui::ScrollArea::vertical().max_height(190.0).show(ui, |ui| {
                        egui::Grid::new("quick_installed_apps").striped(true).show(ui, |ui| {
                            ui.strong("Application"); ui.strong("Version"); ui.strong("Actions"); ui.end_row();
                            for (idx, app) in self.quick_apps.iter().enumerate() {
                                ui.selectable_value(&mut self.quick_app_selected, Some(idx), &app.name);
                                ui.label(&app.version);
                                ui.horizontal(|ui| {
                                    if ui.small_button("Open").clicked() { app_action = Some((idx, true)); }
                                    if ui.small_button("Close").clicked() { app_action = Some((idx, false)); }
                                });
                                ui.end_row();
                            }
                        });
                    });
                    ui.separator();
                    if ui.button("Open search or link in selected browser").clicked() { navigate = true; }
                } else if !only_ip.is_empty() {
                    ui.label(RichText::new("No app list loaded for this selected host yet. Scan it above.").color(GREY));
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
                if let (Some(ip), Some(app)) =
                    (selected_ips.first(), self.quick_apps.get(idx).cloned())
                {
                    let server = self
                        .winrm_targets()
                        .get(ip)
                        .cloned()
                        .unwrap_or_else(|| ip.clone());
                    if let Some(path) = app.launch_path.clone() {
                        let target = ip.clone();
                        let server = server.clone();
                        let host = ip.to_string();
                        if do_open {
                            self.ask(
                                format!(
                                    "Open '{}' on {} in the logged-in user's desktop?",
                                    app.name, host
                                ),
                                move |a| {
                                    a.bulk_on(
                                        vec![target.clone()],
                                        "Open installed app",
                                        false,
                                        move |c, host| {
                                            ops::launch_installed_app(
                                                c, host, &server, &path, "", false,
                                            )
                                        },
                                    );
                                },
                            );
                        } else {
                            self.ask(
                                format!(
                                    "Close '{}' on {}? Unsaved work may be lost.",
                                    app.name, host
                                ),
                                move |a| {
                                    let server = server.clone();
                                    a.bulk_on(
                                        vec![target],
                                        "Close installed app",
                                        true,
                                        move |c, host| {
                                            ops::close_installed_app(c, host, &server, &path)
                                        },
                                    );
                                },
                            );
                        }
                    } else if ops::manual_app_executable(&app.name).is_some() {
                        let target = ip.clone();
                        let server = server.clone();
                        let name = app.name.clone();
                        let host = target.clone();
                        if do_open {
                            self.ask(
                                format!(
                                    "Open '{}' on {} in the logged-in user's desktop?",
                                    name, host
                                ),
                                move |a| {
                                    a.bulk_on(
                                        vec![target],
                                        "Open installed app",
                                        false,
                                        move |c, host| {
                                            ops::launch_named_app(
                                                c, host, &server, &name, "", false,
                                            )
                                        },
                                    );
                                },
                            );
                        } else {
                            self.ask(
                                format!("Close '{}' on {}? Unsaved work may be lost.", name, host),
                                move |a| {
                                    let server = server.clone();
                                    a.bulk_on(
                                        vec![target],
                                        "Close installed app",
                                        true,
                                        move |c, host| {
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
            }
            if navigate {
                let url = ops::web_navigation_target(&self.quick_web_input);
                let app = self
                    .quick_app_selected
                    .and_then(|i| self.quick_apps.get(i))
                    .cloned();
                if selected_ips.len() != 1 {
                    self.log("Select exactly one host first.");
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
                        let target = selected_ips[0].clone();
                        let server = self
                            .winrm_targets()
                            .get(&target)
                            .cloned()
                            .unwrap_or_else(|| target.clone());
                        let host = target.clone();
                        self.ask(
                            format!(
                                "Open this page in {} on {}{}?\n{}",
                                app.name,
                                host,
                                if fullscreen {
                                    " (fullscreen requested)"
                                } else {
                                    ""
                                },
                                url
                            ),
                            move |a| {
                                a.bulk_on(
                                    vec![target],
                                    "Open browser page",
                                    false,
                                    move |c, host| {
                                        ops::launch_named_app(
                                            c, host, &server, &app.name, &url, fullscreen,
                                        )
                                    },
                                );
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
                if selected_ips.len() != 1 {
                    self.log("Select exactly one host first.");
                } else {
                    let target = selected_ips[0].clone();
                    let name = self.quick_manual_app.trim().to_string();
                    if name.is_empty() {
                        self.log("Enter an executable name such as msedge.exe or notepad.exe.");
                    } else {
                        let host = target.clone();
                        let server = self
                            .winrm_targets()
                            .get(&target)
                            .cloned()
                            .unwrap_or_else(|| target.clone());
                        self.ask(
                            format!("Open {} on {} in the logged-in user's desktop?", name, host),
                            move |a| {
                                a.bulk_on(
                                    vec![target],
                                    "Open app by executable name",
                                    false,
                                    move |c, host| {
                                        ops::launch_named_app(c, host, &server, &name, "", false)
                                    },
                                );
                            },
                        );
                    }
                }
            }
            if navigate_manual {
                if selected_ips.len() != 1 {
                    self.log("Select exactly one host first.");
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

                        let target = selected_ips[0].clone();
                        let server = self
                            .winrm_targets()
                            .get(&target)
                            .cloned()
                            .unwrap_or_else(|| target.clone());
                        let host = target.clone();
                        self.ask(
                            format!("Open this page with {} on {}?\n{}", name, host, url),
                            move |a| {
                                a.bulk_on(
                                    vec![target],
                                    "Open URL in named browser",
                                    false,
                                    move |c, host| {
                                        ops::launch_named_app(
                                            c, host, &server, &name, &url, fullscreen,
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
                if selected_ips.len() != 1 {
                    self.log("Select exactly one host first.");
                } else {
                    let target = selected_ips[0].clone();
                    let name = if self.quick_manual_app.trim().is_empty() {
                        "notepad.exe".to_string()
                    } else {
                        self.quick_manual_app.trim().to_string()
                    };
                    let host = target.clone();
                    let server = self
                        .winrm_targets()
                        .get(&target)
                        .cloned()
                        .unwrap_or_else(|| target.clone());
                    self.ask(
                        format!(
                            "Close all {} processes on {}? Unsaved work may be lost.",
                            name, host
                        ),
                        move |a| {
                            a.bulk_on(
                                vec![target],
                                "Close app by executable name",
                                true,
                                move |c, host| ops::close_named_app(c, host, &server, &name),
                            );
                        },
                    );
                }
            }
            if open_manual_text {
                if selected_ips.len() != 1 {
                    self.log("Select exactly one host first.");
                } else if self.quick_text.len() > 4 * 1024 {
                    self.log("Text is limited to 4 KiB for a safe target-side command line.");
                } else {
                    let target = selected_ips[0].clone();
                    let server = self
                        .winrm_targets()
                        .get(&target)
                        .cloned()
                        .unwrap_or_else(|| target.clone());
                    let name = self.quick_manual_app.trim().to_string();
                    let text = self.quick_text.clone();
                    let host = target.clone();
                    let display = if name.is_empty() {
                        "Notepad".to_string()
                    } else {
                        name.clone()
                    };
                    self.ask(
                        format!("Open the text document in {} on {}?", display, host),
                        move |a| {
                            a.bulk_on(
                                vec![target],
                                "Open text in app name",
                                false,
                                move |c, host| {
                                    ops::open_text_named_app(c, host, &server, &name, &text)
                                },
                            );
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
        if self.show_software {
            let mut open = true;
            let mut install = false;
            let mut install_exe = false;
            let mut uninstall = false;
            egui::Window::new("Software Deployment (MSI)").open(&mut open).collapsible(false).resizable(true).default_width(560.0).show(ctx, |ui| {
                ui.label(format!("Windows targets: {} selected host(s)", self.selected.len()));
                ui.label("Install MSI package from this PC:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.msi_path).desired_width(430.0).hint_text("C:\\Packages\\Application.msi"));
                    if ui.button("Install on selected").clicked() { install = true; }
                });
                ui.label(RichText::new("Uses /qn /norestart and returns an MSI log excerpt. MSI only; EXE setup switches vary by vendor.").color(GREY).small());
                ui.separator();
                ui.label("Install a vendor EXE installer:");
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.exe_path).desired_width(430.0).hint_text("C:\\Packages\\Setup.exe"));
                    if ui.button("Run EXE on selected").clicked() { install_exe = true; }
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
                    if ui.button("Uninstall on selected").clicked() { uninstall = true; }
                });
                ui.label(RichText::new("Only Windows Installer (MSI) product codes are accepted. A reboot-required result is reported; the app will not reboot targets automatically.").color(GREY).small());
                ui.label(RichText::new("Requires target C$ access and Remote Scheduled Tasks RPC. Local elevation alone does not grant target permissions.").color(GREY).small());
            });
            if install || install_exe || uninstall {
                let ips = self.selected_ips();
                let package = self.msi_path.trim().to_string();
                let exe = self.exe_path.trim().to_string();
                let exe_args = self.exe_args.trim().to_string();
                let exe_per_user = self.exe_per_user;
                let product = self.uninstall_code.trim().to_string();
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

        // Message
        if self.show_msg {
            let mut open = true;
            let mut send = false;
            egui::Window::new("Send Message").open(&mut open).collapsible(false).resizable(false).show(ctx, |ui| {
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
        if let Some(restart) = self.power_kind {
            let mut open = true;
            let mut go = false;
            let title = if restart { "Restart" } else { "Shutdown" };
            egui::Window::new(title)
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .show(ctx, |ui| {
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
        if self.show_ps {
            let mut open = true;
            let mut run = false;
            egui::Window::new("Remote PowerShell").open(&mut open).collapsible(false).default_width(520.0).show(ctx, |ui| {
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
        if self.show_svc {
            let mut open = true;
            let mut list = false;
            let mut verb: Option<ops::ServiceVerb> = None;
            egui::Window::new("Services").open(&mut open).collapsible(false).default_width(480.0).show(ctx, |ui| {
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
                    self.bulk("Service control", true, move |c, ip| {
                        let target = t.get(ip).cloned().unwrap_or_else(|| ip.to_string());
                        ops::control_service(c, ip, &target, &name, v)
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
        if self.show_proc {
            let mut open = true;
            let mut list = false;
            let mut end = false;
            let mut end_row: Option<(String, String, String)> = None;
            egui::Window::new("Processes").open(&mut open).collapsible(false).default_width(480.0).show(ctx, |ui| {
                ui.label(format!("Runs on {} selected host(s). This is a snapshot, not a live view - click List again to refresh.", self.selected.len()));
                if ui.button("List processes").clicked() {
                    list = true;
                }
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
                    ui.label(RichText::new(format!("{} process(es) loaded", self.process_rows.len())).strong());
                    egui::ScrollArea::vertical().max_height(330.0).show(ui, |ui| {
                        egui::Grid::new("process_rows").striped(true).spacing([10.0, 4.0]).show(ui, |ui| {
                            for heading in ["Host", "PID", "Image", "Memory KB", ""] { ui.label(RichText::new(heading).strong()); }
                            ui.end_row();
                            for (host, row) in &self.process_rows {
                                ui.label(host);
                                ui.label(RichText::new(&row.pid).monospace());
                                ui.label(&row.name);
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
        if self.show_evtlog {
            let mut open = true;
            let mut fetch = false;
            egui::Window::new("Event Log").open(&mut open).collapsible(false).default_width(480.0).show(ctx, |ui| {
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
        if self.show_add {
            let mut open = true;
            let mut add = false;
            let mut add_scan = false;
            egui::Window::new("Add IPs (bulk)").open(&mut open).collapsible(false).default_width(420.0).show(ctx, |ui| {
                ui.label("One per line or comma separated. Supports 192.168.1.20, 10.0.0.5-40, 192.168.1.0/24");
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
        if self.show_results {
            let mut open = true;
            egui::Window::new(format!("Results - {}", self.results_title))
                .open(&mut open)
                .default_size([720.0, 460.0])
                .show(ctx, |ui| {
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
        if let Some(ip) = self.details {
            let mut open = true;
            let dev = self.devices.get(&u32::from(ip)).cloned();
            let mut apply_name = false;
            egui::Window::new(format!("Device {}", ip)).open(&mut open).collapsible(false).show(ctx, |ui| {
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
        self.ui_top(ctx);
        self.ui_bottom(ctx);
        self.ui_left(ctx);
        self.ui_center(ctx);
        self.dialogs(ctx);
    }
}
