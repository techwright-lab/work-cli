//! Small interactive interface over the existing lifecycle authority.
use crate::{
    config::Config,
    store::{Result, Store, StoreError},
};
use serde::Serialize;
use uuid::Uuid;

/// Version of the `status --json` format. A new field keeps the version; a
/// removed or changed field raises it.
pub(crate) const STATUS_SCHEMA_VERSION: u32 = 1;
#[derive(Serialize)]
pub(crate) struct Status {
    pub schema_version: u32,
    /// The host name, as `uname -n` gives it.
    pub host: String,
    /// The configured store folder; null when none is configured.
    pub store: Option<std::path::PathBuf>,
    pub initialized: bool,
    pub charged: usize,
    pub checkouts: Vec<Checkout>,
}
impl Status {
    pub(crate) fn empty(config: &Config) -> Self {
        Self {
            schema_version: STATUS_SCHEMA_VERSION,
            host: rustix::system::uname()
                .nodename()
                .to_string_lossy()
                .into_owned(),
            store: config.store_dir.clone(),
            initialized: false,
            charged: 0,
            checkouts: vec![],
        }
    }
}
/// The times of a checkout, from the `at` of its events. Null when the store
/// has no timed event for it, for example a checkout from an older Work.
#[derive(Serialize, Default)]
pub(crate) struct Times {
    pub created_at: Option<String>,
    pub finished_at: Option<String>,
    pub removed_at: Option<String>,
}
#[derive(Serialize)]
pub(crate) struct Checkout {
    pub checkout: Uuid,
    pub task: String,
    pub owner: String,
    pub actor: Option<String>,
    pub operation: Option<Uuid>,
    pub repository: Option<std::path::PathBuf>,
    pub branch: Option<String>,
    pub base: Option<String>,
    pub base_commit: Option<String>,
    pub path: std::path::PathBuf,
    #[serde(flatten)]
    pub times: Times,
    pub state: String,
    pub task_finished: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<crate::finish::Outcome>,
    pub charged: bool,
    pub reason: Option<String>,
    pub next_action: &'static str,
    /// The caller references of `start --ref`, as given.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
}
pub(crate) fn open(config: &Config) -> Result<Store> {
    Store::open_existing_registered_readonly(
        config
            .trusted_registry
            .as_deref()
            .ok_or(StoreError::Invalid)?,
        config.store_dir.as_deref().ok_or(StoreError::Invalid)?,
        &config.roots,
    )
}
pub(crate) fn resolve(config: &Config, selector: &str) -> Result<Uuid> {
    let store = open(config)?;
    resolve_in_store(&store, selector)
}

pub(crate) fn resolve_finish(config: &Config, selector: &str) -> Result<Uuid> {
    // Finish already permits migration of validated established v8..=17
    // authority. Use that admission path before resolving either namespace;
    // status and removal previews keep their strictly read-only admission.
    let store = match open(config) {
        Ok(store) => store,
        Err(StoreError::UpgradeRequired) => Store::open_finish_authority(
            config
                .trusted_registry
                .as_deref()
                .ok_or(StoreError::Invalid)?,
            config.store_dir.as_deref().ok_or(StoreError::Invalid)?,
            &config.roots,
        )?,
        Err(error) => return Err(error),
    };
    resolve_in_store(&store, selector)
}

fn resolve_in_store(store: &Store, selector: &str) -> Result<Uuid> {
    let _phase = store.sql_phase();
    // A UUID-shaped task is legal. Match both namespaces against existing rows
    // and refuse a selector naming distinct checkouts instead of guessing.
    let id = Uuid::parse_str(selector).ok().map(|id| id.to_string());
    let mut query = store.conn.prepare("SELECT id FROM checkouts WHERE id=?2 OR (task=?1 AND (state!='retired' OR NOT EXISTS(SELECT 1 FROM checkouts WHERE task=?1 AND state!='retired'))) LIMIT 2")?;
    let mut rows = query.query(rusqlite::params![selector, id])?;
    let row = rows.next()?.ok_or(StoreError::Invalid)?;
    let id = match row.get_ref(0)? {
        rusqlite::types::ValueRef::Text(bytes) if bytes.len() == 36 => {
            Uuid::try_parse_ascii(bytes).map_err(|_| StoreError::Invalid)?
        }
        _ => return Err(StoreError::Invalid),
    };
    if id.get_version_num() != 7 || rows.next()?.is_some() {
        return Err(StoreError::Invalid);
    }
    Ok(id)
}

/// The events that one SQL phase reads, a tenth of its budget.
const PHASE_EVENTS: i64 = 1000;

/// Read the times of each checkout from the `at` of its timed events. Each part
/// of the outbox has its own SQL phase, so its length does not reach the budget.
fn times(store: &Store) -> Result<std::collections::HashMap<String, Times>> {
    let (first, last): (Option<i64>, Option<i64>) = {
        let _phase = store.sql_phase();
        let end = |end: &str| {
            let end = format!("SELECT {end}(sequence) FROM outbox");
            store.conn.query_row(&end, [], |r| r.get(0))
        };
        (end("min")?, end("max")?)
    };
    let mut times = std::collections::HashMap::new();
    if let (Some(first), Some(last)) = (first, last) {
        for from in (first..=last).step_by(PHASE_EVENTS as usize) {
            let _phase = store.sql_phase();
            add_times(store, from, &mut times)?;
        }
    }
    Ok(times)
}
/// Read the times of `PHASE_EVENTS` events from the sequence `from`.
fn add_times(
    store: &Store,
    from: i64,
    times: &mut std::collections::HashMap<String, Times>,
) -> Result<()> {
    let mut query = store.conn.prepare(
        "SELECT json_extract(payload,'$.checkout'),json_extract(payload,'$.type'),json_extract(payload,'$.phase'),json_extract(payload,'$.at') FROM outbox WHERE sequence BETWEEN ?1 AND ?2 AND json_valid(payload) AND json_type(payload,'$.at')='text' AND json_extract(payload,'$.type') IN ('reserved','task_finished','interactive_removal') ORDER BY sequence",
    )?;
    let mut rows = query.query([from, from.saturating_add(PHASE_EVENTS - 1)])?;
    while let Some(row) = rows.next()? {
        let (checkout, kind, phase, at): (Option<String>, String, Option<String>, String) =
            (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?);
        let Some(checkout) = checkout else { continue };
        if times.len() > 65536 || at.len() > 64 {
            return Err(StoreError::Invalid);
        }
        let entry = times.entry(checkout).or_default();
        let slot = match (kind.as_str(), phase.as_deref()) {
            ("reserved", _) => &mut entry.created_at,
            ("task_finished", _) => &mut entry.finished_at,
            ("interactive_removal", Some("removed")) => &mut entry.removed_at,
            _ => continue,
        };
        slot.get_or_insert(at);
    }
    Ok(())
}

/// A checkout: its id, task, owner and state, and the record of its allocation.
type Row = (String, String, String, String, Option<String>);

/// The row of each checkout, ordered by id.
fn rows(store: &Store) -> Result<Vec<Row>> {
    let count: i64 = store
        .conn
        .query_row("SELECT count(*) FROM checkouts", [], |r| r.get(0))?;
    if count > 4096 {
        return Err(StoreError::Invalid);
    }
    let mut query = store.conn.prepare("SELECT c.id,c.task,c.owner,c.state,a.record FROM checkouts c LEFT JOIN allocations a ON a.checkout=c.id ORDER BY c.id")?;
    let mut rows = query.query([])?;
    let mut all = Vec::new();
    let mut bytes = 0usize;
    while let Some(row) = rows.next()? {
        // Validate all borrowed columns before allocating any of this row.
        for column in 0..5 {
            match row.get_ref(column)? {
                rusqlite::types::ValueRef::Text(value) if value.len() <= 1024 * 1024 => {
                    bytes += value.len();
                }
                rusqlite::types::ValueRef::Null if column == 4 => {}
                _ => return Err(StoreError::Invalid),
            }
        }
        if bytes > 2 * 1024 * 1024 || all.len() >= 4096 {
            return Err(StoreError::Invalid);
        }
        all.push((
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
        ));
    }
    Ok(all)
}

/// Status of each checkout. With `live`, only the checkouts that are not retired.
pub(crate) fn status(config: &Config, live: bool) -> Result<Status> {
    let missing = |path: &std::path::Path| matches!(std::fs::symlink_metadata(path), Err(e) if e.kind()==std::io::ErrorKind::NotFound);
    let mut report = Status::empty(config);
    if config.store_dir.as_deref().is_some_and(missing)
        && config.trusted_registry.as_deref().is_some_and(missing)
    {
        return Ok(report);
    }
    let store = open(config)?;
    // The read-only store keeps one snapshot. The times and the rows take their
    // own SQL phases, and
    // the reads of each checkout take their own, as finish and remove take for
    // one checkout: those reads scan the outbox, so one phase for every
    // checkout grows with checkouts times events and exceeds its budget.
    let mut times = times(&store)?;
    let rows = {
        let _phase = store.sql_phase();
        rows(&store)?
    };
    let mut checkouts = Vec::new();
    for (id, task, owner, state, record) in rows {
        let _phase = store.sql_phase();
        let checkout = Uuid::parse_str(&id).map_err(|_| StoreError::Invalid)?;
        let allocation: Option<crate::allocate::Allocation> = record
            .as_deref()
            .map(|body| {
                if body.len() > 1024 * 1024 {
                    return Err(StoreError::Invalid);
                }
                serde_json::from_str(body).map_err(|_| StoreError::Invalid)
            })
            .transpose()?;
        if allocation
            .as_ref()
            .is_some_and(|a| a.checkout != checkout || a.request.task != task)
        {
            return Err(StoreError::Invalid);
        }
        let outcome = crate::finish::outcome(&store.conn, checkout)?;
        let task_finished = outcome.is_some();
        let charged = state != "retired";
        let removal = crate::removal_journal::history(&store.conn, checkout)?;
        let mut reason = allocation.as_ref().and_then(|a| a.reason.clone());
        let next_action = match removal.as_ref().map(|h| h.phase.as_str()) {
            Some("intent") => {
                reason = Some("removal outcome unknown; charge retained".into());
                if cfg!(target_os = "macos")
                    || removal
                        .as_ref()
                        .is_some_and(|h| h.record.discarded.is_some())
                {
                    "fix the cause, then run work remove TASK_OR_ID --confirm-stopped again"
                } else {
                    "preview work remove TASK_OR_ID: it says what is left and what to do"
                }
            }
            Some("native_succeeded") => {
                reason = Some("native removal recorded; charge reconciliation pending".into());
                "work remove TASK_OR_ID --confirm-stopped to reconcile capacity"
            }
            _ if !charged => "removed",
            _ if task_finished => {
                if crate::finish::interactive_completion(&store.conn, checkout).is_ok() {
                    "stop agents; preview work remove"
                } else {
                    reason = Some(
                        "historical run or capture state; interactive removal unavailable".into(),
                    );
                    "inspect historical state"
                }
            }
            _ if state == "active" => "work in checkout; then work finish",
            _ => "inspect held allocation",
        };
        if live && !charged {
            continue;
        }
        let times = times.remove(&id).unwrap_or_default();
        let (path, refs) = allocation
            .as_ref()
            .map(|a| (a.destination.clone(), a.request.refs.clone()))
            .unwrap_or_default();
        let request = allocation.as_ref().map(|a| &a.request);
        checkouts.push(Checkout {
            checkout,
            task,
            owner,
            actor: request.and_then(|r| r.actor.clone()),
            operation: request.map(|r| r.operation),
            repository: request.and_then(|r| r.repository.clone()),
            branch: request.and_then(|r| r.branch.clone()),
            base: request.map(|r| r.base.clone()),
            base_commit: allocation.as_ref().map(|a| a.base_commit.clone()),
            path,
            times,
            state,
            task_finished,
            outcome,
            charged,
            reason,
            next_action,
            refs,
        });
    }
    report.initialized = true;
    report.charged = checkouts.iter().filter(|r| r.charged).count();
    report.checkouts = checkouts;
    Ok(report)
}

/// A page of `work events`: the outbox events after one sequence number.
#[derive(Serialize)]
pub(crate) struct Events {
    pub schema_version: u32,
    pub events: Vec<serde_json::Map<String, serde_json::Value>>,
    /// The sequence of the last event here, or the requested one when there is
    /// none. Give it as the next `--after`.
    pub last: i64,
}
const MAX_EVENT_BYTES: i64 = 1024 * 1024;

/// Read the outbox events after `after`, oldest first, also those that are in the
/// archive. Reading does not
/// acknowledge or delete an event. Each event has `sequence`, `at` (null when
/// the event is older than the time field) and the fields of its type.
pub(crate) fn events(config: &Config, after: i64, limit: usize) -> Result<Events> {
    let missing = |path: &std::path::Path| matches!(std::fs::symlink_metadata(path), Err(e) if e.kind()==std::io::ErrorKind::NotFound);
    let mut page = Events {
        schema_version: 1,
        events: Vec::new(),
        last: after,
    };
    if config.store_dir.as_deref().is_some_and(missing)
        && config.trusted_registry.as_deref().is_some_and(missing)
    {
        return Ok(page);
    }
    let store = open(config)?;
    let limit = limit.min(1000);
    let mut payloads = std::collections::BTreeMap::new();
    let recorded: i64;
    {
        let _phase = store.sql_phase();
        recorded = store.conn.query_row(
            "SELECT coalesce(max(seq),0) FROM sqlite_sequence WHERE name='outbox'",
            [],
            |r| r.get(0),
        )?;
        let mut query = store.conn.prepare(
        "SELECT sequence,length(CAST(payload AS BLOB)),payload FROM outbox WHERE sequence>?1 ORDER BY sequence LIMIT ?2",
    )?;
        let mut rows = query.query(rusqlite::params![after, limit as i64])?;
        while let Some(row) = rows.next()? {
            let (sequence, length): (i64, i64) = (row.get(0)?, row.get(1)?);
            if length > MAX_EVENT_BYTES {
                return Err(StoreError::Invalid);
            }
            payloads.insert(sequence, row.get::<_, String>(2)?);
        }
    }
    // The store numbers its events without a gap, so a missing number is an event
    // in the archive. A step that archives now can leave it in both.
    let next = after.saturating_add(payloads.len() as i64);
    let whole = payloads.keys().copied().eq(after + 1..=next)
        && (payloads.len() == limit || next >= recorded);
    if !whole {
        for (sequence, payload) in
            crate::archive::events(&store.authority_identity().directory, after, limit)?
        {
            payloads.entry(sequence).or_insert(payload);
        }
    }
    for (sequence, payload) in payloads.into_iter().take(limit) {
        let serde_json::Value::Object(fields) =
            serde_json::from_str(&payload).map_err(|_| StoreError::Invalid)?
        else {
            return Err(StoreError::Invalid);
        };
        if !fields.get("type").is_some_and(serde_json::Value::is_string) {
            return Err(StoreError::Invalid);
        }
        let mut event = serde_json::Map::new();
        event.insert("sequence".into(), sequence.into());
        event.insert(
            "at".into(),
            fields.get("at").cloned().unwrap_or(serde_json::Value::Null),
        );
        event.extend(fields.into_iter().filter(|(key, _)| key != "at"));
        page.last = sequence;
        page.events.push(event);
    }
    Ok(page)
}
