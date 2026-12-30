//! Shared data types.

use eframe::egui;
use std::net::Ipv4Addr;
use std::sync::mpsc::Sender;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Unknown,
    Online,
    Offline,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum UserState {
    #[default]
    NotChecked,
    Found,
    NoActiveSession,
    AccessDenied,
    TimedOut,
    Unavailable,
}

#[derive(Clone, Debug)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub status: Status,
    pub latency_ms: Option<f32>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub user: Option<String>,
    pub user_state: UserState,
    pub pending: Option<String>,
    pub os_guess: Option<String>,
    pub open_ports: Vec<u16>,
    pub detect: String,
    pub last_seen: String,
}

impl Device {
    pub fn new(ip: Ipv4Addr) -> Self {
        Device {
            ip,
            hostname: None,
            status: Status::Unknown,
            latency_ms: None,
            mac: None,
            vendor: None,
            user: None,
            user_state: UserState::NotChecked,
            pending: None,
            os_guess: None,
            open_ports: Vec::new(),
            detect: String::new(),
            last_seen: String::new(),
        }
    }
    pub fn has_rpc(&self) -> bool {
        self.open_ports.contains(&445)
    }
    pub fn has_winrm(&self) -> bool {
        self.open_ports.contains(&5985)
    }
}

#[derive(Clone, Default)]
pub struct Creds {
    pub domain: String,
    pub user: String,
    pub pass: String,
}

#[cfg(test)]
mod credential_tests {
    use super::Creds;

    #[test]
    fn credentials_accept_separate_or_qualified_username() {
        let separate = Creds {
            domain: "DOMAIN".into(),
            user: "akira".into(),
            pass: String::new(),
        };
        assert_eq!(separate.auth_parts(), ("DOMAIN".into(), "akira".into()));
        assert_eq!(separate.qualified(), "DOMAIN\\akira");

        let qualified = Creds {
            domain: "DOMAIN".into(),
            user: "DOMAIN\\akira".into(),
            pass: String::new(),
        };
        assert_eq!(qualified.auth_parts(), ("DOMAIN".into(), "akira".into()));
        assert_eq!(qualified.qualified(), "DOMAIN\\akira");
    }

    #[test]
    fn workgroup_credentials_use_the_target_computer_as_domain() {
        let workgroup = Creds {
            domain: "DEMO-PC".into(),
            user: "admin".into(),
            pass: String::new(),
        };
        assert_eq!(workgroup.qualified(), "DEMO-PC\\admin");
    }
}

impl Creds {
    pub fn is_set(&self) -> bool {
        !self.user.trim().is_empty()
    }

    /// Return the account components Windows expects. Accept either a username by
    /// itself with the Domain/PC field filled, or DOMAIN\\username in the user field.
    pub fn auth_parts(&self) -> (String, String) {
        let input_user = self.user.trim();
        if let Some((domain, user)) = input_user.rsplit_once('\\') {
            if !domain.trim().is_empty() && !user.trim().is_empty() {
                return (domain.trim().to_string(), user.trim().to_string());
            }
        }
        (self.domain.trim().to_string(), input_user.to_string())
    }

    pub fn qualified(&self) -> String {
        let (domain, user) = self.auth_parts();
        if domain.is_empty() {
            user
        } else {
            format!("{}\\{}", domain, user)
        }
    }
}

/// Small updates an action wants applied to the device table.
pub enum Patch {
    User(Option<String>),
    UserState(UserState),
    Hostname(String),
    Pending(Option<String>),
}

pub struct ActionResult {
    pub ip: String,
    pub action: String,
    pub ok: bool,
    pub message: String,
    /// Result is inconclusive: the request was accepted but its effect could not be verified.
    pub warning: bool,
    pub hint: Option<String>,
    pub raw: String,
    pub patches: Vec<Patch>,
    pub panel: bool,
    pub processes: Vec<ProcessInfo>,
    pub installed_apps: Vec<InstalledApp>,
}

#[derive(Clone, Debug)]
pub struct ProcessInfo {
    pub pid: String,
    pub name: String,
    pub mem_kb: String,
    /// Windows tasklist /v status (for example "Running" or "Not Responding").
    /// Other platforms report "Unknown" because that signal is Windows-specific.
    pub status: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct InstalledApp {
    pub name: String,
    pub version: String,
    pub product_code: Option<String>,
    pub launch_path: Option<String>,
}

impl ActionResult {
    pub fn new(ip: &str, action: &str, ok: bool, message: impl Into<String>) -> Self {
        ActionResult {
            ip: ip.to_string(),
            action: action.to_string(),
            ok,
            message: message.into(),
            warning: false,
            hint: None,
            raw: String::new(),
            patches: Vec::new(),
            panel: false,
            processes: Vec::new(),
            installed_apps: Vec::new(),
        }
    }
    pub fn raw(mut self, r: impl Into<String>) -> Self {
        self.raw = r.into();
        self
    }
    pub fn hint(mut self, h: Option<String>) -> Self {
        self.hint = h;
        self
    }
    pub fn warning(mut self) -> Self {
        self.warning = true;
        self
    }
    pub fn patch(mut self, p: Patch) -> Self {
        self.patches.push(p);
        self
    }
    pub fn panel(mut self) -> Self {
        self.panel = true;
        self
    }
    pub fn processes(mut self, rows: Vec<ProcessInfo>) -> Self {
        self.processes = rows;
        self
    }
    pub fn installed_apps(mut self, rows: Vec<InstalledApp>) -> Self {
        self.installed_apps = rows;
        self
    }
}

pub enum Event {
    Device(Device),
    Progress(usize, usize),
    ScanDone,
    Result(ActionResult),
    /// Result associated with a cancellable bulk-action queue.
    BulkResult(u64, ActionResult),
    Log(String),
    /// ARP-cache entries gathered after a scan (finds hosts that ignore ping/ports).
    Arp(Vec<(Ipv4Addr, String)>),
    /// Who this app is running as (shown in the header).
    Identity(String),
    BulkDone(u64),
    Metrics {
        ip: String,
        result: Result<crate::collect::Metrics, String>,
    },
    AuditCollected {
        ip: String,
        rows: Vec<crate::store::StoredEvent>,
        health: Vec<crate::store::Health>,
    },
}

/// Sender that also wakes the UI so events show up immediately.
#[derive(Clone)]
pub struct Tx {
    tx: Sender<Event>,
    ctx: egui::Context,
}

impl Tx {
    pub fn new(tx: Sender<Event>, ctx: egui::Context) -> Self {
        Tx { tx, ctx }
    }
    pub fn send(&self, e: Event) {
        let _ = self.tx.send(e);
        self.ctx.request_repaint();
    }
}

pub fn now_hms() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

pub fn now_stamp() -> String {
    chrono::Local::now().format("%Y%m%d_%H%M%S").to_string()
}
