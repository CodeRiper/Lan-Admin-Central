use crate::events::{classify, WinEvent};
use rusqlite::{params, Connection, Result};

#[derive(Debug, Clone)]
pub struct StoredEvent {
    pub host: String,
    pub channel: String,
    pub record_id: u64,
    pub time_utc: String,
    pub event_id: u32,
    pub provider: String,
    pub category: String,
    pub severity: u8,
    pub title: String,
    pub user: String,
    pub app: String,
    pub detail: String,
    pub logon_id: String,
    pub linked_logon_id: String,
    pub logon_type: String,
    pub raw_xml: String,
}
#[derive(Debug, Clone)]
pub struct Health {
    pub host: String,
    pub ip: String,
    pub source: usize,
    pub channel: String,
    pub status: String,
    pub count: usize,
    pub last_success: String,
    pub error: String,
    pub limited: bool,
}

pub fn migrate(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS events(host TEXT NOT NULL,channel TEXT NOT NULL,record_id INTEGER NOT NULL,time_utc TEXT NOT NULL,event_id INTEGER NOT NULL,provider TEXT NOT NULL,category TEXT NOT NULL,severity INTEGER NOT NULL,title TEXT NOT NULL,user TEXT NOT NULL,app TEXT NOT NULL,detail TEXT NOT NULL,logon_id TEXT NOT NULL,linked_logon_id TEXT NOT NULL DEFAULT '',logon_type TEXT NOT NULL,raw_xml TEXT NOT NULL,PRIMARY KEY(host,channel,record_id,time_utc)); CREATE INDEX IF NOT EXISTS events_time ON events(time_utc DESC); CREATE INDEX IF NOT EXISTS events_host ON events(host,category,time_utc DESC); CREATE TABLE IF NOT EXISTS event_cursors(host TEXT NOT NULL,source INTEGER NOT NULL,record_id INTEGER NOT NULL,PRIMARY KEY(host,source)); CREATE TABLE IF NOT EXISTS event_health(host TEXT NOT NULL,ip TEXT NOT NULL,source INTEGER NOT NULL,channel TEXT NOT NULL,status TEXT NOT NULL,count INTEGER NOT NULL,last_success TEXT NOT NULL,error TEXT NOT NULL,limited INTEGER NOT NULL,PRIMARY KEY(host,source));")?;
    let mut stmt = db.prepare("PRAGMA table_info(events)")?;
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<_, _>>()?;
    if !cols.iter().any(|x| x == "linked_logon_id") {
        db.execute(
            "ALTER TABLE events ADD COLUMN linked_logon_id TEXT NOT NULL DEFAULT ''",
            [],
        )?;
    }
    Ok(())
}
pub fn insert(db: &mut Connection, host: &str, events: &[WinEvent]) -> Result<usize> {
    let tx = db.transaction()?;
    let mut added = 0;
    for e in events {
        let Some(i) = classify(e) else { continue };
        added+=tx.execute("INSERT OR IGNORE INTO events(host,channel,record_id,time_utc,event_id,provider,category,severity,title,user,app,detail,logon_id,linked_logon_id,logon_type,raw_xml) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",params![host,e.channel,e.record_id.min(i64::MAX as u64) as i64,e.time_utc,e.event_id,e.provider,i.category,i.severity,i.title,i.user,i.app,i.detail,e.get("TargetLogonId"),e.get("TargetLinkedLogonId"),e.get("LogonType"),e.raw])?;
    }
    tx.commit()?;
    Ok(added)
}
pub fn cursor(db: &Connection, host: &str, source: usize) -> Result<Option<u64>> {
    let mut s = db.prepare("SELECT record_id FROM event_cursors WHERE host=?1 AND source=?2")?;
    let mut rows = s.query(params![host, source as i64])?;
    Ok(rows
        .next()?
        .map(|r| r.get::<_, i64>(0))
        .transpose()?
        .map(|x| x.max(0) as u64))
}
pub fn save_cursor(db: &Connection, host: &str, source: usize, id: u64) -> Result<()> {
    db.execute("INSERT INTO event_cursors VALUES(?1,?2,?3) ON CONFLICT(host,source) DO UPDATE SET record_id=excluded.record_id",params![host,source as i64,id.min(i64::MAX as u64) as i64])?;
    Ok(())
}
pub fn reset_cursor(db: &Connection, host: &str, source: usize) -> Result<()> {
    db.execute(
        "DELETE FROM event_cursors WHERE host=?1 AND source=?2",
        params![host, source as i64],
    )?;
    Ok(())
}
pub fn set_health(db: &Connection, h: &Health) -> Result<()> {
    db.execute("INSERT INTO event_health VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(host,source) DO UPDATE SET ip=excluded.ip,channel=excluded.channel,status=excluded.status,count=excluded.count,last_success=CASE WHEN excluded.status='OK' THEN excluded.last_success ELSE event_health.last_success END,error=excluded.error,limited=excluded.limited",params![h.host,h.ip,h.source as i64,h.channel,h.status,h.count as i64,h.last_success,h.error,h.limited as i64])?;
    Ok(())
}
pub fn events(db: &Connection) -> Result<Vec<StoredEvent>> {
    let mut s=db.prepare("SELECT host,channel,record_id,time_utc,event_id,provider,category,severity,title,user,app,detail,logon_id,linked_logon_id,logon_type,raw_xml FROM events ORDER BY time_utc DESC,record_id DESC LIMIT 20000")?;
    let rows = s.query_map([], |r| {
        Ok(StoredEvent {
            host: r.get(0)?,
            channel: r.get(1)?,
            record_id: r.get::<_, i64>(2)?.max(0) as u64,
            time_utc: r.get(3)?,
            event_id: r.get::<_, i64>(4)? as u32,
            provider: r.get(5)?,
            category: r.get(6)?,
            severity: r.get::<_, i64>(7)? as u8,
            title: r.get(8)?,
            user: r.get(9)?,
            app: r.get(10)?,
            detail: r.get(11)?,
            logon_id: r.get(12)?,
            linked_logon_id: r.get(13)?,
            logon_type: r.get(14)?,
            raw_xml: r.get(15)?,
        })
    })?;
    rows.collect()
}
pub fn health(db: &Connection) -> Result<Vec<Health>> {
    let mut s=db.prepare("SELECT host,ip,source,channel,status,count,last_success,error,limited FROM event_health ORDER BY host,source")?;
    let rows = s.query_map([], |r| {
        Ok(Health {
            host: r.get(0)?,
            ip: r.get(1)?,
            source: r.get::<_, i64>(2)?.max(0) as usize,
            channel: r.get(3)?,
            status: r.get(4)?,
            count: r.get::<_, i64>(5)?.max(0) as usize,
            last_success: r.get(6)?,
            error: r.get(7)?,
            limited: r.get::<_, i64>(8)? != 0,
        })
    })?;
    rows.collect()
}
pub fn oldest_for_source(
    db: &Connection,
    host: &str,
    source: &crate::events::Source,
) -> Result<Option<u64>> {
    let marks = std::iter::repeat("?")
        .take(source.ids.len())
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT MIN(record_id) FROM events WHERE host=? AND channel=? AND event_id IN ({marks})"
    );
    let mut s = db.prepare(&sql)?;
    let mut args: Vec<rusqlite::types::Value> = vec![
        rusqlite::types::Value::Text(host.to_string()),
        rusqlite::types::Value::Text(source.channel.to_string()),
    ];
    args.extend(source.ids.iter().map(|id| (*id as i64).into()));
    let v: Option<i64> = s.query_row(rusqlite::params_from_iter(args), |r| r.get(0))?;
    Ok(v.map(|x| x.max(0) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn event_insert_is_idempotent_and_cursor_is_persisted() {
        let mut db = Connection::open_in_memory().unwrap();
        migrate(&db).unwrap();
        let event = crate::events::parse_events(
            r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><EventRecordID>8</EventRecordID><TimeCreated SystemTime='2026-01-01T12:00:00.000Z'/><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>user</Data><Data Name='Status'>0xc000006d</Data><Data Name='SubStatus'>0xc000006a</Data></EventData></Event>"#,
        );
        assert_eq!(insert(&mut db, "host", &event).unwrap(), 1);
        assert_eq!(insert(&mut db, "host", &event).unwrap(), 0);
        save_cursor(&db, "host", 0, 8).unwrap();
        assert_eq!(cursor(&db, "host", 0).unwrap(), Some(8));
        assert_eq!(
            oldest_for_source(&db, "host", &crate::events::SOURCES[1]).unwrap(),
            Some(8)
        );
        assert_eq!(events(&db).unwrap().len(), 1);
    }
}
