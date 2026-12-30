use crate::events::{parse_events, wevtutil_args, Source, WinEvent};
use crate::model::Creds;
use crate::ops;
use std::time::Duration;

pub const PAGE: u32 = 200;
const MAX_PAGES: usize = 10;

#[derive(Debug, Clone)]
pub enum SourceError {
    AccessDenied,
    Unreachable,
    ChannelMissing,
    TimedOut,
    ParseError,
    Failed(String),
}
impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AccessDenied => write!(f, "Access denied"),
            Self::Unreachable => write!(f, "RPC server unavailable"),
            Self::ChannelMissing => write!(f, "Event channel missing or disabled"),
            Self::TimedOut => write!(f, "Query timed out"),
            Self::ParseError => write!(f, "Event XML could not be parsed"),
            Self::Failed(s) => write!(f, "{s}"),
        }
    }
}
fn source_error(text: &str, timed_out: bool) -> SourceError {
    let low = text.to_lowercase();
    if timed_out {
        SourceError::TimedOut
    } else if low.contains("access is denied") {
        SourceError::AccessDenied
    } else if low.contains("rpc server is unavailable") || low.contains("rpc server is too busy") {
        SourceError::Unreachable
    } else if low.contains("channel") && low.contains("not") {
        SourceError::ChannelMissing
    } else {
        SourceError::Failed(text.lines().next().unwrap_or("unknown error").to_string())
    }
}
fn query(
    creds: &Creds,
    target: &str,
    source: &Source,
    query: &str,
    reverse: bool,
    limit: u32,
) -> Result<Vec<WinEvent>, SourceError> {
    let mut cmd = ops::new_cmd("wevtutil.exe");
    cmd.args(["qe", source.channel])
        .arg(format!("/r:{target}"))
        .arg(format!("/q:{query}"))
        .arg(format!("/c:{limit}"))
        .arg(format!("/rd:{reverse}"))
        .arg("/f:xml");
    let out = ops::with_credentials(creds, || ops::run_cmd(cmd, Duration::from_secs(12)));
    if !out.ok {
        return Err(source_error(&out.text, out.timed_out));
    }
    let events = parse_events(&out.text);
    if events.is_empty()
        && !out.text.trim().is_empty()
        && !out.text.to_ascii_lowercase().contains("no events found")
        && !out
            .text
            .to_ascii_lowercase()
            .contains("no events were found")
    {
        return Err(SourceError::ParseError);
    }
    Ok(events)
}
pub fn fetch(
    creds: &Creds,
    target: &str,
    source: &Source,
    mut cursor: Option<u64>,
    days: u64,
) -> Result<(Vec<WinEvent>, Option<u64>, bool), SourceError> {
    let mut all = Vec::new();
    let mut reached_limit = false;
    for page in 0..MAX_PAGES {
        let args = wevtutil_args(target, source, cursor, days, PAGE);
        let q = args[3].trim_start_matches("/q:");
        let batch = query(creds, target, source, q, cursor.is_none(), PAGE)?;
        let first = cursor.is_none();
        let full = batch.len() == PAGE as usize;
        cursor = batch.iter().map(|e| e.record_id).max().or(cursor);
        all.extend(batch);
        if first || !full {
            reached_limit = first && full;
            break;
        }
        if page + 1 == MAX_PAGES {
            reached_limit = true;
        }
    }
    Ok((all, cursor, reached_limit))
}
pub fn fetch_older(
    creds: &Creds,
    target: &str,
    source: &Source,
    before: u64,
) -> Result<Vec<WinEvent>, SourceError> {
    let ids: Vec<String> = source
        .ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect();
    let q = format!(
        "*[System[({}) and EventRecordID < {}]{}]",
        ids.join(" or "),
        before,
        source.extra
    );
    // Return the oldest rows before the saved boundary so repeated requests
    // advance toward the beginning of retained history.
    query(creds, target, source, &q, false, PAGE)
}
pub fn newest_id(creds: &Creds, target: &str, source: &Source) -> Result<Option<u64>, SourceError> {
    let ids: Vec<String> = source
        .ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect();
    let q = format!("*[System[({})]]", ids.join(" or "));
    Ok(query(creds, target, source, &q, true, 1)?
        .iter()
        .map(|e| e.record_id)
        .max())
}
