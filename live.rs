use crate::activity::Sample;
use crate::collect::Metrics;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const MAX_IN_FLIGHT: usize = 8;
const INTERVAL: Duration = Duration::from_secs(5);
const HISTORY: usize = 120;

#[derive(Default)]
pub struct HostLive {
    pub last: Option<Metrics>,
    pub updated: Option<Instant>,
    pub error: Option<String>,
    pub in_flight: bool,
    pub history: VecDeque<Sample>,
    next_due: Option<Instant>,
    failures: u32,
}

#[derive(Default)]
pub struct LiveMonitor {
    pub hosts: HashMap<String, HostLive>,
}

impl LiveMonitor {
    pub fn due(&mut self, selected: &[String], now: Instant) -> Vec<String> {
        let mut free =
            MAX_IN_FLIGHT.saturating_sub(self.hosts.values().filter(|h| h.in_flight).count());
        let mut order: Vec<&String> = selected.iter().collect();
        order.sort_by_key(|ip| self.hosts.get(*ip).and_then(|h| h.next_due));
        let mut start = Vec::new();
        for ip in order {
            if free == 0 {
                break;
            }
            let host = self.hosts.entry(ip.clone()).or_default();
            if host.in_flight || host.next_due.is_some_and(|due| now < due) {
                continue;
            }
            host.in_flight = true;
            free -= 1;
            start.push(ip.clone());
        }
        start
    }
    pub fn complete(&mut self, ip: &str, result: Result<Metrics, String>, now: Instant) {
        let host = self.hosts.entry(ip.to_string()).or_default();
        host.in_flight = false;
        match result {
            Ok(metrics) => {
                host.history.push_back(Sample::of(&metrics));
                if host.history.len() > HISTORY {
                    host.history.pop_front();
                }
                host.last = Some(metrics);
                host.updated = Some(now);
                host.error = None;
                host.failures = 0;
                host.next_due = Some(now + INTERVAL);
            }
            Err(error) => {
                host.failures += 1;
                host.error = Some(error);
                let wait = INTERVAL * 2u32.pow(host.failures.min(4));
                host.next_due = Some(now + wait.min(Duration::from_secs(60)));
            }
        }
    }
    pub fn refresh_now(&mut self, selected: &[String]) {
        for ip in selected {
            if let Some(host) = self.hosts.get_mut(ip) {
                host.next_due = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scheduler_limits_jobs_and_does_not_duplicate_in_flight_hosts() {
        let now = Instant::now();
        let mut monitor = LiveMonitor::default();
        let hosts: Vec<String> = (1..=20).map(|n| format!("192.0.2.{n}")).collect();
        assert_eq!(monitor.due(&hosts, now).len(), 8);
        assert!(monitor.due(&hosts, now).is_empty());
    }
    #[test]
    fn failure_retains_last_good_data_and_retries_later() {
        let now = Instant::now();
        let mut monitor = LiveMonitor::default();
        let sample = Metrics {
            cpu: Some(10.0),
            mem_total_kb: 100,
            mem_free_kb: 50,
            disk_active: None,
            disk_read_bps: None,
            disk_write_bps: None,
            volumes: Vec::new(),
            nics: Vec::new(),
            processes: Vec::new(),
            errors: Vec::new(),
            info: None,
        };
        monitor.complete("x", Ok(sample), now);
        monitor.complete("x", Err("denied".into()), now);
        let host = &monitor.hosts["x"];
        assert_eq!(host.last.as_ref().and_then(|m| m.cpu), Some(10.0));
        assert_eq!(host.error.as_deref(), Some("denied"));
        assert!(host.next_due.unwrap() > now);
    }
}
