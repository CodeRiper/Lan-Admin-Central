use crate::events::{classify, parse_events};
use rusqlite::{params, Connection, Result};

/// Re-applies the current event classifier to records saved by older builds.
/// This runs once at startup and only updates fields derived from the raw XML.
pub fn reclassify_once(db: &mut Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS event_meta(key TEXT PRIMARY KEY)")?;
    let done: i64 = db.query_row(
        "SELECT COUNT(*) FROM event_meta WHERE key='classifier-2'",
        [],
        |r| r.get(0),
    )?;
    if done > 0 {
        return Ok(());
    }
    let tx = db.transaction()?;
    let saved: Vec<(i64, String)> = tx
        .prepare("SELECT rowid, raw_xml FROM events")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_>>()?;
    for (rowid, raw_xml) in saved {
        let Some(event) = parse_events(&raw_xml).into_iter().next() else {
            continue;
        };
        match classify(&event) {
            None => {
                tx.execute("DELETE FROM events WHERE rowid=?1", [rowid])?;
            }
            Some(i) => {
                tx.execute(
                    "UPDATE events SET category=?2, severity=?3, title=?4, user=?5, app=?6, detail=?7, logon_id=?8, linked_logon_id=?9, logon_type=?10 WHERE rowid=?1",
                    params![rowid, i.category, i.severity, i.title, i.user, i.app, i.detail, event.get("TargetLogonId"), event.get("TargetLinkedLogonId"), event.get("LogonType")],
                )?;
            }
        }
    }
    tx.execute("INSERT INTO event_meta(key) VALUES('classifier-2')", [])?;
    tx.commit()
}
