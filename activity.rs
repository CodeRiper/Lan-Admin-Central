use crate::collect::{HostInfo, Metrics};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, Default)]
pub struct Sample {
    pub cpu: Option<f32>,
    pub ram: Option<f32>,
    pub disk: Option<f32>,
    pub net_bps: u64,
}

impl Sample {
    pub fn of(metrics: &Metrics) -> Self {
        let (rx, tx) = metrics.net_bps();
        Self {
            cpu: metrics.cpu,
            ram: metrics.mem_percent(),
            disk: metrics.disk_active,
            net_bps: rx.saturating_add(tx),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activity {
    Measuring,
    Idle,
    Working,
    Strained,
}

pub fn activity(history: &VecDeque<Sample>) -> Activity {
    let recent: Vec<Sample> = history.iter().rev().take(12).copied().collect();
    if recent.len() < 3 {
        return Activity::Measuring;
    }
    let average = |pick: fn(&Sample) -> Option<f32>| {
        let values: Vec<f32> = recent.iter().filter_map(pick).collect();
        values.iter().sum::<f32>() / values.len().max(1) as f32
    };
    if average(|s| s.cpu) >= 80.0 || average(|s| s.disk) >= 90.0 || average(|s| s.ram) >= 90.0 {
        return Activity::Strained;
    }
    let busy = recent
        .iter()
        .filter(|s| {
            s.cpu.unwrap_or(0.0) >= 15.0 || s.disk.unwrap_or(0.0) >= 20.0 || s.net_bps >= 200 * 1024
        })
        .count();
    if busy * 3 >= recent.len() {
        Activity::Working
    } else {
        Activity::Idle
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Presence {
    Unknown,
    NoOne,
    Locked(String),
    SignedIn(String),
}

pub fn presence(info: Option<&HostInfo>) -> Presence {
    let Some(info) = info else {
        return Presence::Unknown;
    };
    let name = |user: &str| user.rsplit('\\').next().unwrap_or(user).to_string();
    if let Some(session) = info.sessions.iter().find(|s| !s.locked) {
        Presence::SignedIn(name(&session.user))
    } else if let Some(session) = info.sessions.first() {
        Presence::Locked(name(&session.user))
    } else {
        Presence::NoOne
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::UserSession;

    #[test]
    fn one_spike_does_not_change_quiet_status() {
        let quiet = Sample {
            cpu: Some(3.0),
            ram: Some(50.0),
            disk: Some(1.0),
            net_bps: 0,
        };
        let busy = Sample {
            cpu: Some(40.0),
            ..quiet
        };
        let mut history: VecDeque<Sample> = std::iter::repeat(quiet).take(11).collect();
        history.push_back(busy);
        assert_eq!(activity(&history), Activity::Idle);
        history.extend(std::iter::repeat(busy).take(4));
        assert_eq!(activity(&history), Activity::Working);
    }

    #[test]
    fn presence_prefers_unlocked_session() {
        let mut info = HostInfo {
            os: String::new(),
            model: String::new(),
            uptime_min: 0,
            battery: None,
            sessions: vec![UserSession {
                user: "DOMAIN\\locked".into(),
                session_id: 1,
                locked: true,
            }],
        };
        assert_eq!(presence(Some(&info)), Presence::Locked("locked".into()));
        info.sessions.push(UserSession {
            user: "DOMAIN\\active".into(),
            session_id: 2,
            locked: false,
        });
        assert_eq!(presence(Some(&info)), Presence::SignedIn("active".into()));
    }
}
