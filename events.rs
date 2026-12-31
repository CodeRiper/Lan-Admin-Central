use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct WinEvent {
    pub channel: String,
    pub record_id: u64,
    pub event_id: u32,
    pub provider: String,
    pub time_utc: String,
    pub data: BTreeMap<String, String>,
    pub raw: String,
}
impl WinEvent {
    pub fn get(&self, key: &str) -> &str {
        self.data.get(key).map(String::as_str).unwrap_or("")
    }
    fn first(&self, keys: &[&str]) -> &str {
        keys.iter()
            .map(|k| self.get(k))
            .find(|v| !v.is_empty())
            .unwrap_or("")
    }
}

pub fn parse_events(output: &str) -> Vec<WinEvent> {
    output
        .split_inclusive("</Event>")
        .filter_map(|chunk| {
            let start = chunk.find("<Event ").or_else(|| chunk.find("<Event>"))?;
            parse_one(&chunk[start..])
        })
        .collect()
}
fn parse_one(xml: &str) -> Option<WinEvent> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let find = |name: &str| doc.descendants().find(|n| n.tag_name().name() == name);
    let text = |name: &str| {
        find(name)
            .and_then(|n| n.text())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let attr = |name: &str, a: &str| {
        find(name)
            .and_then(|n| n.attribute(a))
            .unwrap_or("")
            .to_string()
    };
    let mut data = BTreeMap::new();
    if let Some(body) = find("EventData").or_else(|| find("UserData")) {
        for (index, node) in body
            .descendants()
            .filter(|n| n.is_element() && *n != body && !n.children().any(|c| c.is_element()))
            .enumerate()
        {
            let key = node
                .attribute("Name")
                .map(str::to_string)
                .unwrap_or_else(|| {
                    if node.tag_name().name() == "Data" {
                        index.to_string()
                    } else {
                        node.tag_name().name().to_string()
                    }
                });
            data.insert(key, node.text().unwrap_or("").trim().to_string());
        }
    }
    Some(WinEvent {
        channel: text("Channel"),
        record_id: text("EventRecordID").parse().ok()?,
        event_id: text("EventID").parse().ok()?,
        provider: attr("Provider", "Name"),
        time_utc: attr("TimeCreated", "SystemTime"),
        data,
        raw: xml.to_string(),
    })
}

#[derive(Debug, Clone)]
pub struct Incident {
    pub category: &'static str,
    pub severity: u8,
    pub title: String,
    pub user: String,
    pub app: String,
    pub detail: String,
}
pub fn logon_type(code: &str) -> &'static str {
    match code {
        "2" => "at keyboard",
        "3" => "over network",
        "7" => "unlock",
        "10" => "Remote Desktop",
        "11" => "cached domain",
        _ => "other",
    }
}
pub fn failure_reason(status: &str, sub: &str) -> String {
    let code = if sub.is_empty() || sub == "0x0" {
        status
    } else {
        sub
    };
    match code.to_ascii_lowercase().as_str() {
        "0xc000006a" => "Wrong password".into(),
        "0xc0000064" => "User name does not exist".into(),
        "0xc0000234" => "Account locked out".into(),
        "0xc0000072" => "Account disabled".into(),
        "0xc0000071" => "Password expired".into(),
        "0xc000006f" => "Outside allowed hours".into(),
        "0xc000005e" => "No logon server available".into(),
        other => format!("Failed ({other})"),
    }
}

/// Event IDs are only unique per provider, so classification must check both.
pub fn provider_ok(e: &WinEvent) -> bool {
    let p = e.provider.to_ascii_lowercase();
    let application = e.channel.eq_ignore_ascii_case("application");
    let system = e.channel.eq_ignore_ascii_case("system");
    match e.event_id {
        1000 if application => p == "application error",
        1002 if application => p == "application hang",
        1026 if application => p == ".net runtime",
        1033 | 1034 | 11707 | 11724 if application => p == "msiinstaller",
        7 | 51 | 153 if system => p == "disk",
        55 if system => p.ends_with("ntfs"),
        6008 if system => p == "eventlog",
        1074 if system => p == "user32",
        7031 | 7034 | 7045 if system => p == "service control manager",
        _ => true,
    }
}
fn is_system_account(user: &str) -> bool {
    user.ends_with('$')
        || [
            "SYSTEM",
            "LOCAL SERVICE",
            "NETWORK SERVICE",
            "ANONYMOUS LOGON",
        ]
        .contains(&user)
        || user.starts_with("DWM-")
        || user.starts_with("UMFD-")
}
pub fn classify(e: &WinEvent) -> Option<Incident> {
    if !provider_ok(e) {
        return None;
    }
    let channel = e.channel.to_ascii_lowercase();
    let provider = e.provider.to_ascii_lowercase();
    let target = e.get("TargetUserName").to_string();
    let subject = e.get("SubjectUserName").to_string();
    let make = |category, severity, title: String, user: String, app: &str, detail: String| {
        Some(Incident {
            category,
            severity,
            title,
            user,
            app: app.into(),
            detail,
        })
    };
    match (channel.as_str(), e.event_id) {
        ("security", 4624) => {
            let kind = e.get("LogonType");
            if is_system_account(&target) || !["2", "7", "10", "11"].contains(&kind) {
                return None;
            }
            make(
                "Login",
                0,
                format!("Login ({})", logon_type(kind)),
                target,
                "",
                e.get("IpAddress").into(),
            )
        }
        ("security", 4625) => make(
            "Failed logon",
            2,
            failure_reason(e.get("Status"), e.get("SubStatus")),
            target,
            e.get("ProcessName"),
            format!(
                "{} · from {} {}",
                logon_type(e.get("LogonType")),
                e.get("WorkstationName"),
                e.get("IpAddress")
            ),
        ),
        ("security", 4634 | 4647) if !is_system_account(&target) => {
            make("Logout", 0, "Logout".into(), target, "", "".into())
        }
        ("security", 4800) => make("Lock", 0, "Screen locked".into(), target, "", "".into()),
        ("security", 4801) => make("Lock", 0, "Screen unlocked".into(), target, "", "".into()),
        ("security", 4778 | 4779) => make(
            "Session",
            0,
            if e.event_id == 4778 {
                "Remote session reconnected"
            } else {
                "Remote session disconnected"
            }
            .into(),
            target,
            "",
            e.first(&["SessionName", "ClientName", "ClientAddress"])
                .into(),
        ),
        ("security", 4740) => make(
            "Failed logon",
            2,
            "Account locked out".into(),
            target,
            "".into(),
            "".into(),
        ),
        ("security", 1102) => make(
            "Security",
            2,
            "Security log cleared".into(),
            subject,
            "",
            "".into(),
        ),
        ("security", 5140 | 5142 | 5144 | 5145) => make(
            "Sharing",
            1,
            "Network share activity".into(),
            subject,
            "",
            format!("{} from {}", e.get("ShareName"), e.get("IpAddress")),
        ),
        ("security", 6416) => make(
            "USB",
            1,
            "Device connected".into(),
            subject,
            "",
            e.get("DeviceDescription").into(),
        ),
        ("security", 4663) => make(
            "Sharing",
            1,
            "File access audited".into(),
            subject,
            e.get("ProcessName"),
            e.get("ObjectName").into(),
        ),
        ("security", 4720 | 4722 | 4723 | 4724 | 4725 | 4726 | 4732 | 4733 | 4697) => make(
            "Account",
            1,
            format!("Account or group change · Event {}", e.event_id),
            subject,
            e.get("TargetUserName"),
            format!("{} {}", e.get("TargetDomainName"), e.get("MemberName")),
        ),
        ("application", 1000) => {
            let app = e.first(&["AppName", "0"]);
            make(
                "Crash",
                2,
                format!("{} crashed", app),
                "".into(),
                app,
                format!(
                    "module {} · code {} · {}",
                    e.first(&["ModuleName", "3"]),
                    e.first(&["ExceptionCode", "6"]),
                    e.first(&["AppPath", "10"])
                ),
            )
        }
        ("application", 1002) => {
            let app = e.first(&["AppName", "0"]);
            make(
                "Hang",
                1,
                format!("{} stopped responding", app),
                "".into(),
                app,
                "".into(),
            )
        }
        ("application", 1026) => make(
            "Crash",
            2,
            ".NET application error".into(),
            "".into(),
            e.first(&["Application", "AppName", "0"]),
            e.first(&["ExceptionMessage", "FaultingModule", "2"]).into(),
        ),
        ("application", 1033 | 1034 | 11707 | 11724) => make(
            "Install",
            0,
            format!("Software installation event {}", e.event_id),
            e.get("User").into(),
            e.first(&["ProductName", "Product", "0"]),
            e.first(&["ProductVersion", "PackageName", "1"]).into(),
        ),
        ("application", 1001) if provider == "windows error reporting" => {
            let kind = e.first(&["EventName", "2"]);
            let app = e.first(&["P1", "5"]);
            make(
                "Error report",
                0,
                format!("{}: {}", kind, app),
                "".into(),
                app,
                "WER details".into(),
            )
        }
        ("system", 41) if provider.contains("kernel-power") => make(
            "Restart",
            2,
            "Restarted without clean shutdown".into(),
            "".into(),
            "",
            format!("bugcheck code {}", e.get("BugcheckCode")),
        ),
        ("system", 6008) => make(
            "Restart",
            1,
            "Previous shutdown was unexpected".into(),
            "".into(),
            "",
            "".into(),
        ),
        ("system", 1001) if provider.contains("wer-systemerrorreporting") => make(
            "Bugcheck",
            2,
            "Blue screen".into(),
            "".into(),
            "",
            e.first(&["param1", "0"]).into(),
        ),
        ("system", 1074) => make(
            "Restart",
            0,
            format!("Planned {}", e.get("param5")),
            e.get("param7").into(),
            e.get("param1"),
            e.get("param3").into(),
        ),
        ("system", 7001 | 7002) if provider.contains("winlogon") => make(
            "Session",
            0,
            if e.event_id == 7001 {
                "User logon"
            } else {
                "User logoff"
            }
            .into(),
            e.get("UserSid").into(),
            "",
            "".into(),
        ),
        ("system", 7 | 51 | 55 | 153) => make(
            "Disk",
            1,
            format!("Disk event {}", e.event_id),
            "".into(),
            "",
            e.first(&["DeviceName", "Device", "0"]).into(),
        ),
        ("system", 7031 | 7034) => make(
            "Service",
            1,
            "Service stopped unexpectedly".into(),
            "".into(),
            e.get("param1"),
            e.get("param2").into(),
        ),
        ("system", 7045) => make(
            "Install",
            1,
            "Service installed".into(),
            e.get("SubjectUserName").into(),
            e.get("ServiceName"),
            e.get("ImagePath").into(),
        ),
        (
            "microsoft-windows-terminalservices-localsessionmanager/operational",
            21 | 23 | 24 | 25,
        ) => make(
            "Session",
            0,
            format!("Remote Desktop session event {}", e.event_id),
            e.first(&["User", "UserName", "AccountName"]).into(),
            "",
            e.first(&["Address", "SourceNetworkAddress", "SessionID"])
                .into(),
        ),
        ("microsoft-windows-partition/diagnostic", 1006) => make(
            "USB",
            1,
            "Storage device event".into(),
            "".into(),
            "",
            e.first(&["DiskNumber", "DeviceId", "DeviceInstanceId"])
                .into(),
        ),
        ("microsoft-windows-windows defender/operational", 1116 | 1117 | 5001) => make(
            "Defender",
            1,
            format!("Defender event {}", e.event_id),
            "".into(),
            "",
            e.get("Path").into(),
        ),
        _ => None,
    }
}

pub struct Source {
    pub channel: &'static str,
    pub ids: &'static [u32],
    pub extra: &'static str,
}
const fn source(channel: &'static str, ids: &'static [u32]) -> Source {
    Source {
        channel,
        ids,
        extra: "",
    }
}
pub const SOURCES:&[Source]=&[
    Source{channel:"Security",ids:&[4624],extra:" and EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']"},
    source("Security",&[4625,4634,4647,4648,4778,4779,4800,4801,4740]),
    source("Security",&[1102,4720,4722,4723,4724,4725,4726,4732,4733,4697]),
    source("Security",&[5140,5142,5144,5145,6416,4663]),
    source("Application",&[1000,1001,1002,1026,1033,1034,11707,11724]),
    source("System",&[41,1001,1074,6005,6006,6008,7001,7002,7031,7034]),
    source("System",&[7045,104,7,51,55,153]),
    source("Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",&[21,23,24,25]),
    source("Microsoft-Windows-Windows Defender/Operational",&[1116,1117,5001]),
    source("Microsoft-Windows-Partition/Diagnostic",&[1006]),
];
pub fn wevtutil_args(
    target: &str,
    source: &Source,
    after: Option<u64>,
    days: u64,
    limit: u32,
) -> Vec<String> {
    let ids: Vec<String> = source
        .ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect();
    let bound = match after {
        Some(record) => format!("EventRecordID > {record}"),
        None => format!(
            "TimeCreated[timediff(@SystemTime) <= {}]",
            days * 86_400_000
        ),
    };
    let query = format!(
        "*[System[({}) and {bound}]{}]",
        ids.join(" or "),
        source.extra
    );
    vec![
        "qe".into(),
        source.channel.into(),
        format!("/r:{target}"),
        format!("/q:{query}"),
        format!("/c:{limit}"),
        format!("/rd:{}", after.is_none()),
        "/f:xml".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    const XML: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><EventRecordID>91</EventRecordID><TimeCreated SystemTime='2026-01-01T12:00:00.000Z'/><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>test.user</Data><Data Name='Status'>0xc000006d</Data><Data Name='SubStatus'>0xc000006a</Data><Data Name='LogonType'>3</Data><Data Name='IpAddress'>192.0.2.10</Data></EventData></Event>"#;
    #[test]
    fn parses_single_quoted_wevtutil_xml_and_classifies_failed_logon() {
        let parsed = parse_events(XML);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].record_id, 91);
        let incident = classify(&parsed[0]).unwrap();
        assert_eq!(incident.category, "Failed logon");
        assert!(incident.title.contains("Wrong password"));
        assert_eq!(incident.user, "test.user");
    }
    #[test]
    fn security_query_is_bounded_and_keeps_event_ids() {
        let args = wevtutil_args("host", &SOURCES[1], Some(123), 30, 200);
        assert!(args[3].contains("EventRecordID > 123"));
        assert!(args[3].contains("EventID=4625"));
        assert!(args.iter().any(|a| a == "/f:xml"));
        assert!(args.iter().all(|a| a.len() < 1024));
    }

    #[test]
    fn provider_specific_ids_do_not_create_wrong_incidents() {
        let xml = |channel: &str, provider: &str, id: u32| {
            format!(
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/><EventID>{id}</EventID><EventRecordID>1</EventRecordID><TimeCreated SystemTime='2026-01-01T12:00:00.000Z'/><Channel>{channel}</Channel></System></Event>"
            )
        };
        for (channel, provider, id) in [
            ("Application", "Microsoft-Windows-Security-SPP", 1033),
            ("System", "Microsoft-Windows-Kernel-Processor-Power", 55),
            ("System", "Microsoft-Windows-Kernel-Boot", 153),
        ] {
            assert!(classify(&parse_events(&xml(channel, provider, id))[0]).is_none());
        }
        assert!(classify(&parse_events(&xml("System", "Microsoft-Windows-Ntfs", 55))[0]).is_some());
    }

    #[test]
    fn successful_network_logon_is_not_a_user_login() {
        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4624</EventID><EventRecordID>1</EventRecordID><TimeCreated SystemTime='2026-01-01T12:00:00.000Z'/><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='LogonType'>3</Data></EventData></Event>"#;
        assert!(classify(&parse_events(xml)[0]).is_none());
    }
}
