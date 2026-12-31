use crate::store::StoredEvent;
use chrono::{DateTime, Duration, Utc};
use std::collections::{BTreeMap, HashMap};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Kind {
    #[default]
    All,
    SignIns,
    FailedPasswords,
    AppProblems,
    Restarts,
    Devices,
    Other,
}

impl Kind {
    pub const EVERY: [Kind; 7] = [
        Kind::All,
        Kind::SignIns,
        Kind::FailedPasswords,
        Kind::AppProblems,
        Kind::Restarts,
        Kind::Devices,
        Kind::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Kind::All => "Everything",
            Kind::SignIns => "Sign-ins and locks",
            Kind::FailedPasswords => "Failed sign-ins",
            Kind::AppProblems => "App crashes and freezes",
            Kind::Restarts => "Restarts and blue screens",
            Kind::Devices => "USB and file sharing",
            Kind::Other => "System and software",
        }
    }

    fn of(category: &str) -> Kind {
        match category {
            "Login" | "Logout" | "Lock" | "Session" => Kind::SignIns,
            "Failed logon" => Kind::FailedPasswords,
            "Crash" | "Hang" | "Error report" => Kind::AppProblems,
            "Restart" | "Bugcheck" => Kind::Restarts,
            "USB" | "Sharing" => Kind::Devices,
            _ => Kind::Other,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Row {
    pub index: usize,
    pub time: DateTime<Utc>,
    pub host: String,
    pub user: String,
    pub user_source: &'static str,
    pub app: String,
    pub what: String,
    pub kind: Kind,
    pub severity: u8,
    pub routine: bool,
}

pub fn short_name(text: &str) -> &str {
    text.rsplit('\\').next().unwrap_or(text)
}

fn user_from_path(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower.find("\\users\\")? + 7;
    let name = text[start..].split(['\\', '<', '"']).next()?.trim();
    let shared = ["public", "default", "all users"];
    (!name.is_empty() && !shared.contains(&name.to_ascii_lowercase().as_str()))
        .then(|| name.to_string())
}

fn crash_reason(detail: &str) -> &'static str {
    let code = detail
        .split("code ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or("")
        .to_ascii_lowercase();
    match code.trim_start_matches("0x") {
        "c0000005" => "it touched memory it was not allowed to (access violation)",
        "c0000374" => "its memory was corrupted (heap corruption)",
        "c0000409" => "it stopped itself after a serious internal error (fast fail)",
        "e0434352" => "an unhandled .NET error",
        "c00000fd" => "it ran out of stack space",
        "" => "no error code recorded",
        _ => "see the error code in the details",
    }
}

pub fn plain_text(e: &StoredEvent) -> String {
    let app = short_name(&e.app);
    match (e.category.as_str(), e.event_id) {
        ("Crash", 1000) => format!("{app} crashed: {}", crash_reason(&e.detail)),
        ("Hang", _) => format!("{app} froze (stopped responding)"),
        ("Error report", _) => format!("Windows filed an error report for {app}"),
        ("Failed logon", _) => format!("Sign-in failed: {}", e.title),
        ("Login", _) => format!("Signed in ({})", crate::events::logon_type(&e.logon_type)),
        ("Logout", _) => "Signed out".into(),
        ("Session", 21) => "Signed in to Windows".into(),
        ("Session", 23) => "Signed out of Windows".into(),
        ("Session", 24) => "Session disconnected".into(),
        ("Session", 25) => "Session reconnected".into(),
        ("Install", 7045) => format!("New service installed: {app}"),
        ("Install", _) => format!("Software installed or changed: {app}"),
        ("USB", _) => format!("Device connected: {}", e.detail),
        ("Sharing", _) => format!("{}: {}", e.title, e.detail),
        _ => e.title.clone(),
    }
}

pub fn build_rows(events: &[StoredEvent]) -> Vec<Row> {
    let mut dated: Vec<(DateTime<Utc>, usize)> = events
        .iter()
        .enumerate()
        .filter_map(|(i, e)| {
            let t = DateTime::parse_from_rfc3339(&e.time_utc).ok()?;
            Some((t.with_timezone(&Utc), i))
        })
        .collect();
    dated.sort();
    let mut signed_in: HashMap<&str, String> = HashMap::new();
    let mut rows = Vec::with_capacity(dated.len());
    for (time, index) in dated {
        let e = &events[index];
        let interactive = (e.category == "Login" && e.logon_type != "3")
            || (e.category == "Session" && matches!(e.event_id, 21 | 25));
        let left = (e.category == "Session" && matches!(e.event_id, 23 | 24))
            || e.event_id == 4647
            || e.category == "Restart";
        let (mut user, mut user_source) = (e.user.clone(), "in the event");
        if user.is_empty() {
            if let Some(u) = user_from_path(&e.detail).or_else(|| user_from_path(&e.raw_xml)) {
                (user, user_source) = (u, "from a file path");
            } else if let Some(u) = signed_in.get(e.host.as_str()) {
                (user, user_source) = (u.clone(), "signed in at that time");
            } else {
                user_source = "not recorded";
            }
        }
        if interactive && !e.user.is_empty() {
            signed_in.insert(&e.host, e.user.clone());
        } else if left {
            signed_in.remove(e.host.as_str());
        }
        rows.push(Row {
            index,
            time,
            host: e.host.clone(),
            user,
            user_source,
            app: short_name(&e.app).to_string(),
            what: plain_text(e),
            kind: Kind::of(&e.category),
            severity: e.severity,
            routine: e.category == "Error report",
        });
    }
    rows.reverse();
    rows
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Filters {
    pub search: String,
    pub host: Option<String>,
    pub user: Option<String>,
    pub app: Option<String>,
    pub hours: Option<i64>,
    pub kind: Kind,
    pub show_routine: bool,
}

pub struct Group {
    pub rows: Vec<usize>,
}

#[derive(Default)]
pub struct View {
    pub groups: Vec<Group>,
    pub counts: HashMap<&'static str, usize>,
    pub hosts: BTreeMap<String, usize>,
    pub users: BTreeMap<String, usize>,
    pub apps: BTreeMap<String, usize>,
    pub hidden_routine: usize,
}

pub fn apply(rows: &[Row], f: &Filters, now: DateTime<Utc>) -> View {
    let mut view = View::default();
    let needle = f.search.trim().to_lowercase();
    let since = f.hours.map(|h| now - Duration::hours(h));
    let mut open: HashMap<(&str, &str, &str), usize> = HashMap::new();
    for (i, r) in rows.iter().enumerate() {
        if since.is_some_and(|s| r.time < s) {
            continue;
        }
        let user = short_name(&r.user).to_lowercase();
        let app = r.app.to_lowercase();
        *view.hosts.entry(r.host.clone()).or_default() += 1;
        if !user.is_empty() {
            *view.users.entry(user.clone()).or_default() += 1;
        }
        if !app.is_empty() {
            *view.apps.entry(app.clone()).or_default() += 1;
        }
        let matches = f.host.as_ref().map_or(true, |h| *h == r.host)
            && f.user.as_ref().map_or(true, |u| *u == user)
            && f.app.as_ref().map_or(true, |a| *a == app)
            && (needle.is_empty()
                || format!("{} {} {} {}", r.host, r.user, r.app, r.what)
                    .to_lowercase()
                    .contains(&needle));
        if !matches {
            continue;
        }
        if r.routine && !f.show_routine {
            view.hidden_routine += 1;
            continue;
        }
        *view.counts.entry(Kind::All.label()).or_default() += 1;
        *view.counts.entry(r.kind.label()).or_default() += 1;
        if f.kind != Kind::All && f.kind != r.kind {
            continue;
        }
        let key = (r.host.as_str(), r.user.as_str(), r.what.as_str());
        match open.get(&key) {
            Some(&g) if rows[view.groups[g].rows[0]].time - r.time <= Duration::minutes(10) => {
                view.groups[g].rows.push(i);
            }
            _ => {
                open.insert(key, view.groups.len());
                view.groups.push(Group { rows: vec![i] });
            }
        }
    }
    view
}

#[derive(Default, Debug)]
pub struct Summary {
    pub events: usize,
    pub problems: usize,
    pub failed_sign_ins: usize,
    pub pcs: std::collections::BTreeSet<String>,
    pub last: Option<DateTime<Utc>>,
    pub last_what: String,
}

pub fn summarize<'a>(
    rows: impl Iterator<Item = &'a Row>,
    pick: fn(&Row) -> String,
) -> Vec<(String, Summary)> {
    let mut map: BTreeMap<String, Summary> = BTreeMap::new();
    for r in rows {
        let name = pick(r);
        if name.is_empty() {
            continue;
        }
        let s = map.entry(name).or_default();
        s.events += 1;
        s.problems += usize::from(r.kind == Kind::AppProblems && !r.routine);
        s.failed_sign_ins += usize::from(r.kind == Kind::FailedPasswords);
        s.pcs.insert(r.host.clone());
        if s.last.map_or(true, |t| r.time > t) {
            s.last = Some(r.time);
            s.last_what = r.what.clone();
        }
    }
    let mut list: Vec<_> = map.into_iter().collect();
    list.sort_by_key(|(_, s)| std::cmp::Reverse((s.problems + s.failed_sign_ins, s.events)));
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(host: &str, category: &str, user: &str, time: &str) -> StoredEvent {
        StoredEvent {
            host: host.into(),
            channel: "Application".into(),
            record_id: 1,
            time_utc: time.into(),
            event_id: 1000,
            provider: "Application Error".into(),
            category: category.into(),
            severity: 2,
            title: "app failed".into(),
            user: user.into(),
            app: "app.exe".into(),
            detail: "code c0000005".into(),
            logon_id: String::new(),
            linked_logon_id: String::new(),
            logon_type: String::new(),
            raw_xml: String::new(),
        }
    }

    #[test]
    fn filters_and_counts_use_the_same_rows() {
        let rows = build_rows(&[
            event("pc", "Crash", "LDTM\\demo", "2026-12-30T10:00:00Z"),
            event("pc", "Crash", "LDTM\\demo", "2026-12-30T10:02:00Z"),
        ]);
        let view = apply(
            &rows,
            &Filters {
                user: Some("demo".into()),
                kind: Kind::AppProblems,
                hours: None,
                ..Default::default()
            },
            chrono::DateTime::parse_from_rfc3339("2026-12-30T10:03:00Z")
                .unwrap()
                .with_timezone(&Utc),
        );
        assert_eq!(view.counts[Kind::AppProblems.label()], 2);
        assert_eq!(view.groups.len(), 1);
        assert_eq!(view.groups[0].rows.len(), 2);
    }
}
