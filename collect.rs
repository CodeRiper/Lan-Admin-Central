use crate::model::Creds;
use crate::ops;
use serde::{de::DeserializeOwned, Deserialize};
use std::time::Duration;

const BOOTSTRAP: &str = "& ([scriptblock]::Create($env:LAC_SCRIPT))";
const MARK: &str = "##LAC##";

#[derive(Deserialize)]
struct Envelope<T> {
    error: Option<String>,
    data: Option<T>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Volume {
    pub name: String,
    pub size: u64,
    pub free: u64,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Nic {
    pub name: String,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub link_bits: u64,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    pub cpu: Option<f32>,
    pub mem: u64,
    pub io_bps: u64,
}

#[derive(Deserialize, Clone, Debug)]
pub struct UserSession {
    pub user: String,
    pub session_id: u32,
    pub locked: bool,
}

#[derive(Deserialize, Clone, Debug)]
pub struct HostInfo {
    pub os: String,
    pub model: String,
    pub uptime_min: u64,
    pub battery: Option<u8>,
    pub sessions: Vec<UserSession>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Metrics {
    pub cpu: Option<f32>,
    pub mem_total_kb: u64,
    pub mem_free_kb: u64,
    pub disk_active: Option<f32>,
    pub disk_read_bps: Option<u64>,
    pub disk_write_bps: Option<u64>,
    pub volumes: Vec<Volume>,
    pub nics: Vec<Nic>,
    pub processes: Vec<Proc>,
    pub errors: Vec<String>,
    #[serde(default)]
    pub info: Option<HostInfo>,
}

impl Metrics {
    pub fn mem_percent(&self) -> Option<f32> {
        (self.mem_total_kb > 0).then(|| {
            self.mem_total_kb.saturating_sub(self.mem_free_kb) as f32 * 100.0
                / self.mem_total_kb as f32
        })
    }
    pub fn net_bps(&self) -> (u64, u64) {
        self.nics.iter().fold((0, 0), |a, n| {
            (a.0.saturating_add(n.rx_bps), a.1.saturating_add(n.tx_bps))
        })
    }
}

pub fn parse_marked<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    let json = text
        .lines()
        .find_map(|line| line.trim().strip_prefix(MARK))
        .ok_or_else(|| {
            format!(
                "No data returned: {}",
                text.lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("empty output")
            )
        })?;
    let envelope: Envelope<T> =
        serde_json::from_str(json).map_err(|e| format!("Bad collector output: {e}"))?;
    if let Some(error) = envelope.error {
        return Err(error);
    }
    envelope
        .data
        .ok_or_else(|| "Collector returned no data".to_string())
}

pub fn run_ps_json<T: DeserializeOwned>(
    creds: &Creds,
    script: &str,
    envs: &[(&str, String)],
    timeout: Duration,
) -> Result<T, String> {
    let mut cmd = ops::new_cmd("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", BOOTSTRAP]);
    cmd.env("LAC_SCRIPT", script);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let out = ops::with_credentials(creds, || ops::run_cmd(cmd, timeout));
    if out.timed_out {
        return Err("Timed out waiting for the endpoint".into());
    }
    parse_marked(&out.text)
}

pub fn metrics(creds: &Creds, ip: &str, name: &str) -> Result<Metrics, String> {
    if !cfg!(windows) {
        let result = ops::list_processes(creds, ip, name);
        if !result.ok {
            return Err(result.hint.unwrap_or(result.message));
        }
        let processes = result
            .processes
            .into_iter()
            .map(|p| Proc {
                pid: p.pid.parse().unwrap_or(0),
                name: p.name,
                cpu: None,
                mem: p
                    .mem_kb
                    .replace(',', "")
                    .parse::<u64>()
                    .unwrap_or(0)
                    .saturating_mul(1024),
                io_bps: 0,
            })
            .collect();
        return Ok(Metrics { cpu: None, mem_total_kb: 0, mem_free_kb: 0, disk_active: None,
            disk_read_bps: None, disk_write_bps: None, volumes: Vec::new(), nics: Vec::new(),
            processes, errors: vec!["Linux/Unix process snapshot only; CPU, disk, and network metrics are unavailable in the SSH process provider.".into()], info: None });
    }
    const SCRIPT: &str = include_str!("scripts/metrics.ps1");
    let run = |target: &str| {
        run_ps_json::<Metrics>(
            creds,
            SCRIPT,
            &[("LAC_TARGET", target.to_string())],
            Duration::from_secs(30),
        )
    };
    match run(name) {
        Err(_) if name != ip => run(ip),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn marked_collector_json_parses_without_touching_a_host() {
        let body = r#"##LAC##{"data":{"cpu":12.5,"mem_total_kb":1000,"mem_free_kb":250,"disk_active":null,"disk_read_bps":null,"disk_write_bps":null,"volumes":[],"nics":[],"processes":[{"pid":42,"name":"demo","cpu":1.5,"mem":512,"io_bps":0}],"errors":[]}}"#;
        let m: Metrics = parse_marked(body).unwrap();
        assert_eq!(m.cpu, Some(12.5));
        assert_eq!(m.mem_percent(), Some(75.0));
        assert_eq!(m.processes[0].pid, 42);
    }
}
