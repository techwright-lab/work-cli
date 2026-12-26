//! The archive of the store. The history of a checkout that is retired, complete
//! and older than `AGE` leaves the store, a few checkouts after each `start`,
//! `finish` and `remove`, and is then in a file beside it, so the store does not
//! grow with the number of checkouts that it ever had.
//!
//! The file has one line of JSON for each checkout: its rows, column by column,
//! from each table that has one. A line is written and synced before the
//! transaction that deletes the rows, so a stop between any two steps leaves the
//! rows in the store. It can also leave lines whose rows did not leave, always at
//! the end of the file: the next step cuts them off before it writes.
//!
//! A checkout stays in the store when it is not retired, when a table of a run,
//! a capture or a historical retirement has a row of it, when its records do not
//! prove a complete removal or release, when its folder is on disk again (`remove`
//! needs the record to delete it), when another command works on it, or when the
//! store has a consumer that acknowledges events and did not acknowledge each of
//! its events.
use crate::{
    allocate::lifecycle_lock,
    checkout_guard::CheckoutGuard,
    config::Config,
    store::{commit, initialization_boundary, sync_dir, Result, Store, StoreError},
};
use rusqlite::{types::Value, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime},
};
use uuid::Uuid;

pub(crate) const FILE: &str = "store.archive.jsonl";
/// The history of a checkout stays in the store for this time after its end.
const AGE: Duration = Duration::from_secs(3 * 24 * 60 * 60);
/// One step takes at most this many checkouts, and selects no more after this
/// time. A checkout has three or more commands, so the store shrinks also when
/// a step takes only one.
const STEP_CHECKOUTS: usize = 16;
const STEP_TIME: Duration = Duration::from_millis(100);

/// The tables with rows of an archived checkout, and how a row names it. A row
/// is deleted before the row that it refers to.
const TABLES: [(&str, &str); 4] = [
    ("outbox", "json_extract(payload,'$.checkout')"),
    ("task_finishes", "checkout"),
    ("allocations", "checkout"),
    ("checkouts", "id"),
];
/// A row in one of these keeps the checkout in the store.
const KEEPS: [&str; 10] = [
    "writers",
    "run_groups",
    "adopted_groups",
    "capture_runs",
    "capture_requirements",
    "attribution_gaps",
    "gap_qualifications",
    "gap_eligibility",
    "retirement_intents",
    "quarantine_actions",
];

type Row = serde_json::Map<String, serde_json::Value>;
/// The rows of one checkout, by table.
type Rows = BTreeMap<String, Vec<Row>>;

#[derive(Serialize)]
struct Line<'a> {
    version: u32,
    checkout: Uuid,
    archived_at: String,
    rows: &'a Rows,
}

/// Archives one step of old history; the number of checkouts that left. It does
/// nothing while another command has the store: a later command does it.
pub(crate) fn trim(config: &Config) -> Result<usize> {
    trim_at(config, SystemTime::now())
}

pub(crate) fn trim_at(config: &Config, now: SystemTime) -> Result<usize> {
    match step(config, now) {
        Err(StoreError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
        other => other,
    }
}

fn step(config: &Config, now: SystemTime) -> Result<usize> {
    let mut store = Store::open_existing_registered_mut(
        config
            .trusted_registry
            .as_deref()
            .ok_or(StoreError::Invalid)?,
        config.store_dir.as_deref().ok_or(StoreError::Invalid)?,
        &config.roots,
    )?;
    let selected = select(&store, now.checked_sub(AGE).ok_or(StoreError::Invalid)?)?;
    // The deletes go through the log. While another process holds it, they would
    // make the files larger.
    if selected.is_empty() || !store.move_log()? {
        return Ok(0);
    }
    let mut guards = Vec::new();
    let mut free = Vec::new();
    for (checkout, rows) in selected {
        match CheckoutGuard::exclusive(&store, checkout) {
            Ok(guard) => guards.push(guard),
            Err(StoreError::OperationsInFlight) => continue,
            Err(error) => return Err(error),
        }
        free.push((checkout, rows));
    }
    let lease = lifecycle_lock(&store)?;
    for guard in &guards {
        guard.revalidate_under_lease(&store, &lease)?;
    }
    // Each writer of the store holds the lease, so these rows stay as they are
    // until the delete. A step of another command can have taken some.
    let mut unchanged = Vec::new();
    for (checkout, rows) in free {
        let _phase = store.sql_phase();
        if self::rows(&store.conn, checkout)? == rows {
            unchanged.push((checkout, rows));
        }
    }
    if unchanged.is_empty() {
        return Ok(0);
    }
    append(&store, &unchanged)?;
    initialization_boundary("archive_synced");
    {
        let _phase = store.sql_phase();
        let tx = store
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (checkout, rows) in &unchanged {
            delete(&tx, *checkout, rows)?;
        }
        initialization_boundary("archive_deleted");
        commit(tx)?;
    }
    initialization_boundary("archive_committed");
    // The rows are gone. A log that another process holds moves later.
    store.move_log()?;
    drop((lease, guards));
    crate::store::release_free_pages(store)?;
    Ok(unchanged.len())
}

/// The oldest checkouts that can leave, with their rows.
fn select(store: &Store, cutoff: SystemTime) -> Result<Vec<(Uuid, Rows)>> {
    let started = Instant::now();
    let old = {
        let _phase = store.sql_phase();
        retired(&store.conn, cutoff)?
    };
    let mut acknowledged = None;
    let mut selected = Vec::new();
    for (checkout, destination) in old {
        if selected.len() == STEP_CHECKOUTS
            || (!selected.is_empty() && started.elapsed() >= STEP_TIME)
        {
            break;
        }
        match std::fs::symlink_metadata(destination) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => continue,
        }
        let acknowledged = match acknowledged {
            Some(last) => last,
            None => {
                let _phase = store.sql_phase();
                *acknowledged.insert(last_acknowledged(&store.conn)?)
            }
        };
        let _phase = store.sql_phase();
        if !complete(&store.conn, checkout)? {
            continue;
        }
        let rows = rows(&store.conn, checkout)?;
        if ended_before(&store.conn, &rows, cutoff)? && delivered(&rows, acknowledged) {
            selected.push((checkout, rows));
        }
    }
    Ok(selected)
}

/// The retired checkouts that were made before `cutoff`, oldest first, with the
/// path of each. A UUIDv7 begins with its time, so its text sorts by time. The
/// operation is older than the end too, which `refuse_archived` relies on.
fn retired(conn: &Connection, cutoff: SystemTime) -> Result<Vec<(Uuid, PathBuf)>> {
    let time = cutoff
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| StoreError::Invalid)?;
    let first = uuid::Builder::from_unix_timestamp_millis(time.as_millis() as u64, &[0; 10])
        .into_uuid()
        .to_string();
    let keeps = KEEPS
        .map(|table| format!("SELECT checkout FROM {table}"))
        .join(" UNION ALL ");
    let mut query = conn.prepare(&format!(
        "SELECT c.id,json_extract(a.record,'$.destination') FROM checkouts c JOIN allocations a ON a.checkout=c.id
         WHERE c.id<?1 AND c.operation<?1 AND c.state='retired' AND c.id NOT IN ({keeps}) ORDER BY c.id"
    ))?;
    let rows = query.query_map([first], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
    })?;
    let mut old = Vec::new();
    for row in rows {
        let (id, destination) = row?;
        if let (Ok(id), Some(destination)) = (Uuid::parse_str(&id), destination) {
            old.push((id, PathBuf::from(destination)));
        }
    }
    Ok(old)
}

/// The records prove that the removal, or the release of a held start, is
/// complete. A record that does not parse proves nothing, and stays. No record is
/// there when a step of another command took the checkout after `retired`.
fn complete(conn: &Connection, checkout: Uuid) -> Result<bool> {
    match crate::finish::outcome(conn, checkout) {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(crate::inspection::removal::released_history(conn, checkout)),
        Err(
            StoreError::Invalid
            | StoreError::Conflict
            | StoreError::Database(rusqlite::Error::QueryReturnedNoRows),
        ) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The last event is older than `cutoff`. An event of an older Work has no time;
/// it is older than the next event that has one.
fn ended_before(conn: &Connection, rows: &Rows, cutoff: SystemTime) -> Result<bool> {
    let Some(last) = sequences(rows).max() else {
        return Ok(false);
    };
    let at: Option<String> = conn
        .query_row(
            "SELECT json_extract(payload,'$.at') FROM outbox WHERE sequence>=?1 AND json_type(payload,'$.at')='text' ORDER BY sequence LIMIT 1",
            [last],
            |r| r.get(0),
        )
        .optional()?;
    Ok(at
        .and_then(|at| chrono::DateTime::parse_from_rfc3339(&at).ok())
        .is_some_and(|at| SystemTime::from(at) < cutoff))
}

/// The last event that a consumer acknowledged. No command of Work acknowledges
/// an event, so a store without a consumer of the library has none.
fn last_acknowledged(conn: &Connection) -> Result<Option<i64>> {
    Ok(conn.query_row(
        "SELECT max(sequence) FROM outbox WHERE acknowledged=1",
        [],
        |r| r.get(0),
    )?)
}

/// The consumer has each event. Its last one stays, because it is what shows that
/// the store has a consumer. Without a consumer, `work events` is the only
/// reader, and it reads the archive too.
fn delivered(rows: &Rows, acknowledged: Option<i64>) -> bool {
    let Some(last) = acknowledged else {
        return true;
    };
    sequences(rows).all(|sequence| sequence != last)
        && rows["outbox"].iter().all(|row| row["acknowledged"] == 1)
}

fn sequences(rows: &Rows) -> impl Iterator<Item = i64> + '_ {
    rows["outbox"]
        .iter()
        .filter_map(|row| row["sequence"].as_i64())
}

/// Each row of the checkout with each column. A BLOB is its bytes in hex.
fn rows(conn: &Connection, checkout: Uuid) -> Result<Rows> {
    let mut all = Rows::new();
    for (table, key) in TABLES {
        let mut query = conn.prepare(&format!(
            "SELECT * FROM {table} WHERE {key}=?1 ORDER BY rowid"
        ))?;
        let columns: Vec<String> = query.column_names().into_iter().map(Into::into).collect();
        let rows = query.query_map([checkout.to_string()], |row| {
            columns
                .iter()
                .enumerate()
                .map(|(i, column)| {
                    let value = match row.get(i)? {
                        Value::Null => serde_json::Value::Null,
                        Value::Integer(value) => value.into(),
                        Value::Real(value) => value.into(),
                        Value::Text(value) => value.into(),
                        Value::Blob(value) => crate::retirement_journal::hex(&value).into(),
                    };
                    Ok((column.clone(), value))
                })
                .collect::<rusqlite::Result<Row>>()
        })?;
        all.insert(table.into(), rows.collect::<rusqlite::Result<_>>()?);
    }
    Ok(all)
}

fn delete(conn: &Connection, checkout: Uuid, rows: &Rows) -> Result<()> {
    let mut deleted = 0;
    for sequence in sequences(rows) {
        deleted += conn
            .prepare_cached("DELETE FROM outbox WHERE sequence=?1")?
            .execute([sequence])?;
    }
    for (table, key) in &TABLES[1..] {
        deleted += conn
            .prepare_cached(&format!("DELETE FROM {table} WHERE {key}=?1"))?
            .execute([checkout.to_string()])?;
    }
    if deleted != rows.values().map(Vec::len).sum::<usize>() {
        return Err(StoreError::Conflict);
    }
    Ok(())
}

/// Opens the archive with a lock that a reader shares; none when it is absent.
fn open(directory: &Path, write: bool) -> Result<Option<File>> {
    let path = directory.join(FILE);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(write)
        .create(write)
        .mode(0o600)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(&path);
    let file = match file {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    crate::store::check_file(&path)?;
    rustix::fs::flock(
        &file,
        if write {
            rustix::fs::FlockOperation::NonBlockingLockExclusive
        } else {
            rustix::fs::FlockOperation::LockShared
        },
    )
    .map_err(std::io::Error::from)?;
    Ok(Some(file))
}

/// Writes one line for each checkout, and returns when they are on disk.
fn append(store: &Store, checkouts: &[(Uuid, Rows)]) -> Result<()> {
    let directory = &store.authority_identity().directory;
    let mut file = open(directory, true)?.ok_or(StoreError::Unsafe)?;
    let end = committed(store, &mut file)?;
    file.set_len(end)?;
    file.seek(SeekFrom::Start(end))?;
    let mut text = Vec::new();
    for (checkout, rows) in checkouts {
        let line = Line {
            version: 1,
            checkout: *checkout,
            archived_at: crate::events::now(),
            rows,
        };
        serde_json::to_writer(&mut text, &line).map_err(|_| StoreError::Invalid)?;
        text.push(b'\n');
    }
    #[cfg(test)]
    if std::env::var("WORK_INIT_TEST_BOUNDARY").as_deref() == Ok("archive_torn") {
        file.write_all(&text[..text.len() / 2])?;
        initialization_boundary("archive_torn");
    }
    file.write_all(&text)?;
    initialization_boundary("archive_written");
    file.sync_all()?;
    if end == 0 {
        sync_dir(directory)?;
    }
    Ok(())
}

/// Where the lines end whose rows left the store. After it are only lines of a
/// step that stopped: a part of a line, or checkouts that the store still has.
fn committed(store: &Store, file: &mut File) -> Result<u64> {
    let mut end = file.metadata()?.len();
    end = line_start(file, end)?;
    while end > 0 {
        let start = line_start(file, end - 1)?;
        #[derive(Deserialize)]
        struct Head {
            checkout: Uuid,
        }
        let mut line = vec![0; (end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(&mut line)?;
        let head: Head = serde_json::from_slice(&line).map_err(|_| StoreError::Invalid)?;
        let _phase = store.sql_phase();
        let kept: bool = store.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM checkouts WHERE id=?1)",
            [head.checkout.to_string()],
            |r| r.get(0),
        )?;
        if !kept {
            break;
        }
        end = start;
    }
    Ok(end)
}

/// The offset after the last line feed before `end`.
fn line_start(file: &mut File, mut end: u64) -> Result<u64> {
    let mut block = [0; 64 * 1024];
    while end > 0 {
        let start = end.saturating_sub(block.len() as u64);
        let part = &mut block[..(end - start) as usize];
        file.seek(SeekFrom::Start(start))?;
        file.read_exact(part)?;
        if let Some(i) = part.iter().rposition(|byte| *byte == b'\n') {
            return Ok(start + i as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

/// Runs `line` for each whole line of the archive.
fn each_line(directory: &Path, mut line: impl FnMut(&str) -> Result<()>) -> Result<()> {
    let Some(file) = open(directory, false)? else {
        return Ok(());
    };
    let mut reader = BufReader::new(file);
    let mut text = String::new();
    while reader.read_line(&mut text)? > 0 && text.ends_with('\n') {
        line(&text)?;
        text.clear();
    }
    Ok(())
}

/// The payloads of the first `limit` archived events after `after`, by sequence.
pub(crate) fn events(directory: &Path, after: i64, limit: usize) -> Result<BTreeMap<i64, String>> {
    #[derive(Deserialize)]
    struct Archived {
        rows: Tables,
    }
    #[derive(Deserialize)]
    struct Tables {
        outbox: Vec<Payload>,
    }
    #[derive(Deserialize)]
    struct Payload {
        sequence: i64,
        payload: String,
    }
    let mut events = BTreeMap::new();
    each_line(directory, |line| {
        let archived: Archived = serde_json::from_str(line).map_err(|_| StoreError::Invalid)?;
        for event in archived.rows.outbox {
            if event.sequence > after {
                events.insert(event.sequence, event.payload);
                if events.len() > limit {
                    events.pop_last();
                }
            }
        }
        Ok(())
    })?;
    Ok(events)
}

/// Refuses the operation of an archived checkout, as `start` refuses that of a
/// retired one that is in the store. An archived operation is older than `AGE`,
/// so a start with a new one does not read the archive.
pub(crate) fn refuse_archived(directory: &Path, operation: Uuid) -> std::io::Result<()> {
    let recent = operation.get_timestamp().is_some_and(|time| {
        let (seconds, nanos) = time.to_unix();
        SystemTime::now()
            .checked_sub(AGE)
            .is_some_and(|cutoff| SystemTime::UNIX_EPOCH + Duration::new(seconds, nanos) >= cutoff)
    });
    if recent {
        return Ok(());
    }
    let operation = operation.to_string();
    let mut archived = false;
    crate::allocate::db(each_line(directory, |line| {
        archived |= line.contains(&operation);
        Ok(())
    }))?;
    if archived {
        return Err(crate::allocate::err(
            "the operation is in the archive of the store: its checkout was removed; use a new operation",
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "archive_tests.rs"]
mod tests;
