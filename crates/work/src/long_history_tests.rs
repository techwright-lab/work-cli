//! A store with a long history: many removed checkouts, with the rows and the
//! events that `start`, `finish` and `remove` really wrote for one of them.
use crate::{
    allocate::{start, Allocation, Start},
    config::Config,
    finish::finish,
    inspection::removal::{self, Options},
    store::phase_steps,
};
use rusqlite::{types::Value, Connection};
use sha2::Digest;
use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use uuid::Uuid;

/// The checkouts of the store that refused each start, one of them live.
const CHECKOUTS: usize = 634;
const REPOSITORIES: usize = 10;

const TABLES: [(&str, &str); 4] = [
    (
        "checkouts",
        "id,operation,digest,repository,actor,task,owner,state,ready",
    ),
    ("allocations", "checkout,request,record"),
    ("task_finishes", "checkout,operation,record"),
    ("outbox", "version,payload,acknowledged"),
];

fn git(path: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .current_dir(path)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

/// The receipt of a finish with the digest of another allocation record.
fn receipt(receipt: &Value, digest: &[u8; 32]) -> String {
    let Value::Text(receipt) = receipt else {
        panic!("{receipt:?}")
    };
    let mut receipt: serde_json::Value = serde_json::from_str(receipt).unwrap();
    receipt["allocation_digest"] = serde_json::to_value(digest).unwrap();
    receipt.to_string()
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Rows {
    /// The size that Work wrote.
    Whole,
    /// The same, and each copy passes the checks of Work: it keeps the task and
    /// the repository of its record, and its events have the time of its end.
    Valid,
    /// The same number of checkouts and events with short records, and no
    /// allocation or receipt. Whole rows of this many checkouts pass the 16 MiB
    /// that Work reads.
    Short,
}

pub(crate) struct LongHistory {
    pub(crate) temp: tempfile::TempDir,
    repositories: Vec<PathBuf>,
}

/// A UUIDv7 of `time`.
pub(crate) fn uuid_of(time: SystemTime) -> Uuid {
    let millis = time.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    let random = Uuid::now_v7().into_bytes()[6..].try_into().unwrap();
    uuid::Builder::from_unix_timestamp_millis(millis.as_millis() as u64, &random).into_uuid()
}

impl LongHistory {
    /// One checkout is started, finished and removed by Work. Its rows are then
    /// copied, with new IDs, until the store has `checkouts` of them.
    fn new(checkouts: usize, rows: Rows) -> Self {
        let (history, first) = Self::one();
        history.copy(&first, &vec![SystemTime::now(); checkouts - 1], rows);
        history
    }

    /// One checkout that Work started, finished and removed.
    pub(crate) fn one() -> (Self, Allocation) {
        let mut history = Self {
            temp: tempfile::tempdir().unwrap(),
            repositories: Vec::new(),
        };
        std::fs::create_dir(history.temp.path().join("root")).unwrap();
        for _ in 0..REPOSITORIES {
            history.add_repository();
        }
        let first = history.start(0, "first").unwrap();
        history.finish(&first);
        history.remove(&first);
        (history, first)
    }

    fn add_repository(&mut self) {
        let n = self.repositories.len();
        let repository = self.temp.path().join(format!("repository-{n}"));
        std::fs::create_dir(&repository).unwrap();
        git(&repository, &["init", "-b", "main"]);
        git(&repository, &["config", "user.name", "Test"]);
        git(
            &repository,
            &["config", "user.email", "test@example.invalid"],
        );
        git(&repository, &["commit", "--allow-empty", "-m", "initial"]);
        self.repositories.push(repository);
    }

    pub(crate) fn config(&self) -> Config {
        let path = |name| self.temp.path().join(name);
        Config::from_text(&format!(
            "store_dir = {:?}\ntrusted_registry = {:?}\nroots = [{:?}]\nrepositories = {:?}\n[allocation]\nrepository_limit = 10\nowner_limit = 10\nfloor_bytes = 0\nwarn_bytes = 0\n",
            path("private"), path("registry"), path("root"), self.repositories
        ))
        .unwrap()
    }

    pub(crate) fn start(&self, repository: usize, task: &str) -> std::io::Result<Allocation> {
        start(
            &self.config(),
            Start {
                operation: Uuid::now_v7(),
                repository: Some(self.repositories[repository].clone()),
                root: Some(self.temp.path().join("root")),
                actor: Some("actor".into()),
                owner: None,
                task: task.into(),
                branch: Some(task.into()),
                base: "main".into(),
                reuse_branch: false,
                reset_branch: false,
                destination: None,
                refs: vec![],
            },
        )
    }

    pub(crate) fn finish(&self, allocation: &Allocation) {
        finish(&self.config(), allocation.checkout).unwrap();
    }

    fn try_remove(&self, allocation: &Allocation) -> Result<removal::Report, String> {
        removal::command(
            &crate::git::GitInvocation::new(None, None),
            &self.config(),
            allocation.checkout,
            Options {
                confirmed: true,
                ..Options::default()
            },
        )
    }

    pub(crate) fn remove(&self, allocation: &Allocation) {
        assert_eq!(self.try_remove(allocation).unwrap().outcome, "removed");
    }

    /// The store file. The log and its index stay: a read-only open needs them.
    pub(crate) fn sql(&self) -> Connection {
        let conn = Connection::open(self.temp.path().join("private/store.sqlite")).unwrap();
        conn.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )
        .unwrap();
        conn
    }

    /// Copies the rows of `of` for a checkout that ended at each time of `ends`,
    /// half an hour after its start.
    pub(crate) fn copy(&self, of: &Allocation, ends: &[SystemTime], shape: Rows) {
        let mut conn = self.sql();
        let tx = conn.transaction().unwrap();
        let only = |table: &str| {
            let key = match table {
                "checkouts" => "id",
                "allocations" | "task_finishes" => "checkout",
                "outbox" => "json_extract(payload,'$.checkout')",
                _ => return String::new(),
            };
            format!(" WHERE {key}='{}'", of.checkout)
        };
        let rows = |table: &str, columns: &str| -> Vec<Vec<Value>> {
            let mut statement = tx
                .prepare(&format!(
                    "SELECT {columns} FROM {table}{} ORDER BY rowid",
                    only(table)
                ))
                .unwrap();
            let columns = statement.column_count();
            let rows = statement
                .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
                .unwrap();
            rows.collect::<rusqlite::Result<_>>().unwrap()
        };
        let commons: Vec<String> = rows("repository_aliases", "DISTINCT common")
            .into_iter()
            .map(|row| match &row[0] {
                Value::Text(text) => text.clone(),
                other => panic!("{other:?}"),
            })
            .collect();
        if shape == Rows::Short {
            tx.execute_batch("UPDATE outbox SET payload=json_remove(payload,'$.record','$.at')")
                .unwrap();
        }
        let tables = TABLES
            .into_iter()
            .filter(|(table, _)| shape != Rows::Short || matches!(*table, "checkouts" | "outbox"))
            .map(|(table, columns)| (table, columns, rows(table, columns)))
            .collect::<Vec<_>>();
        let id = |sql: &str| tx.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
        let ids = [
            of.checkout.to_string(),
            of.request.operation.to_string(),
            id(&format!("SELECT operation FROM task_finishes{}", only("task_finishes"))),
            id(&format!("SELECT json_extract(payload,'$.operation') FROM outbox{} AND json_extract(payload,'$.type')='interactive_removal'", only("outbox"))),
        ];
        let record = id(&format!(
            "SELECT record FROM allocations{}",
            only("allocations")
        ));
        for (copy, end) in ends.iter().enumerate() {
            let start = *end - Duration::from_secs(30 * 60);
            let new = ids.each_ref().map(|_| uuid_of(start).to_string());
            let at = chrono::DateTime::<chrono::Utc>::from(*end)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            let renamed = |text: &str| {
                ids.iter()
                    .zip(&new)
                    .fold(text.to_owned(), |text, (old, new)| text.replace(old, new))
            };
            let digest = <[u8; 32]>::from(sha2::Sha256::digest(renamed(&record)));
            for (table, columns, rows) in &tables {
                let marks = vec!["?"; columns.split(',').count()].join(",");
                let mut insert = tx
                    .prepare_cached(&format!("INSERT INTO {table}({columns}) VALUES({marks})"))
                    .unwrap();
                for row in rows {
                    let mut row: Vec<Value> = row
                        .iter()
                        .map(|value| match value {
                            Value::Text(text) => Value::Text(renamed(text)),
                            other => other.clone(),
                        })
                        .collect();
                    if shape == Rows::Valid {
                        if *table == "outbox" {
                            let Value::Text(payload) = &mut row[1] else {
                                panic!("{row:?}")
                            };
                            let untimed = crate::events::untimed(payload);
                            *payload =
                                format!("{},\"at\":\"{at}\"}}", untimed.strip_suffix('}').unwrap());
                        }
                        if *table == "task_finishes" {
                            row[2] = Value::Text(receipt(&row[2], &digest));
                        }
                    } else if *table == "checkouts" {
                        row[3] = Value::Text(commons[copy % commons.len()].clone());
                        row[5] = Value::Text(format!("task-{copy}"));
                    }
                    insert.execute(rusqlite::params_from_iter(row)).unwrap();
                }
            }
        }
        tx.commit().unwrap();
        // As the automatic checkpoints of the many commands would have left it.
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }

    /// The store as an older Work left it.
    fn drop_indexes(&self) {
        self.sql()
            .execute_batch("DROP INDEX outbox_checkout; DROP INDEX outbox_removal_operation; DROP INDEX checkouts_repository; DROP INDEX checkouts_live;")
            .unwrap();
    }

    fn indexes(&self) -> i64 {
        self.sql()
            .query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='index' AND sql IS NOT NULL AND tbl_name IN ('outbox','checkouts')",
                [],
                |r| r.get(0),
            )
            .unwrap()
    }

    fn rows(&self) -> Vec<Vec<Vec<Value>>> {
        let sql = self.sql();
        [
            "checkouts",
            "allocations",
            "task_finishes",
            "repository_aliases",
            "outbox",
        ]
        .map(|table| {
            let mut statement = sql
                .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
                .unwrap();
            let columns = statement.column_count();
            let rows = statement
                .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())
                .unwrap();
            rows.collect::<rusqlite::Result<_>>().unwrap()
        })
        .into()
    }
}

/// Runs one command and shows its largest phases. No budgeted phase may come
/// near the 200,000 steps of the budget, whatever the length of the history.
pub(crate) fn cheap<T>(checkouts: usize, name: &str, run: impl FnOnce() -> T) -> T {
    let (result, mut phases) = phase_steps::record(run);
    phases.sort_by_key(|phase| std::cmp::Reverse(phase.steps));
    for phase in phases.iter().take(5) {
        println!(
            "{checkouts} checkouts, {name}: {:>7} steps {}{}:{}",
            phase.steps,
            if phase.file_pass { "(file pass) " } else { "" },
            phase.file,
            phase.line
        );
    }
    let most = phases
        .iter()
        .filter(|phase| !phase.file_pass)
        .map(|phase| phase.steps)
        .max();
    assert!(
        most.is_some_and(|steps| steps <= 50_000),
        "{name}: {phases:?}"
    );
    result
}

fn a_task_and_a_new_repository(checkouts: usize, rows: Rows) {
    let mut history = LongHistory::new(checkouts, rows);
    let known = cheap(checkouts, "start", || history.start(0, "known")).unwrap();
    history.add_repository();
    // Each start stages the aliases of all repositories of the configuration.
    let new = cheap(checkouts, "start with a new repository", || {
        history.start(REPOSITORIES, "new")
    })
    .unwrap();
    for allocation in [&known, &new] {
        let id = allocation.checkout;
        let config = history.config();
        let resolved = cheap(checkouts, "select", || {
            crate::interactive::resolve_finish(&config, &allocation.request.task)
        });
        assert_eq!(resolved.unwrap(), id);
        cheap(checkouts, "finish", || history.finish(allocation));
        cheap(checkouts, "remove", || history.remove(allocation));
    }
}

#[test]
fn commands_do_not_reach_the_sql_budget_on_a_store_with_a_long_history() {
    a_task_and_a_new_repository(CHECKOUTS, Rows::Whole);
}

#[test]
fn commands_do_not_reach_the_sql_budget_on_a_history_ten_times_as_long() {
    a_task_and_a_new_repository(10 * CHECKOUTS, Rows::Short);
}

#[test]
fn a_start_adds_the_indexes_to_a_store_of_an_older_work_and_keeps_each_row() {
    let history = LongHistory::new(CHECKOUTS, Rows::Whole);
    history.drop_indexes();
    let before = history.rows();
    let store = crate::allocate::locked(&history.config()).unwrap();
    drop(store);
    assert_eq!(history.indexes(), 4);
    assert!(history.rows() == before, "the upgrade changed a row");
    let version = "PRAGMA user_version";
    let version: i64 = history.sql().query_row(version, [], |r| r.get(0)).unwrap();
    assert_eq!(version, 17, "an older Work still reads the store");
}

#[test]
fn a_store_with_no_room_for_the_indexes_stays_within_the_limit() {
    let history = LongHistory::new(10 * CHECKOUTS, Rows::Short);
    history.drop_indexes();
    drop(crate::allocate::locked(&history.config()).unwrap());
    assert_eq!(history.indexes(), 0);
}

#[test]
fn a_command_that_the_budget_stops_says_so_and_passes_when_the_store_is_free() {
    const STOPPED: &str = "store SQL budget reached: Work stopped a read or write of the store that passed 200000 SQL steps or 500 ms";
    let mut history = LongHistory::new(3 * CHECKOUTS, Rows::Short);
    let known = history.start(0, "known").unwrap();
    history.drop_indexes();
    history.add_repository();
    // Another command has the store open, so the indexes must wait.
    let other = crate::interactive::open(&history.config()).unwrap();
    let error = history.start(REPOSITORIES, "new").unwrap_err();
    assert_eq!(error.to_string(), STOPPED);
    let error = finish(&history.config(), known.checkout).unwrap_err();
    assert_eq!(error.to_string(), STOPPED);
    assert_eq!(history.indexes(), 0);
    drop(other);
    history.start(REPOSITORIES, "new").unwrap();
    assert_eq!(history.indexes(), 4);
    history.finish(&known);
    // A removal adds no index.
    history.drop_indexes();
    assert_eq!(history.try_remove(&known).err().unwrap(), STOPPED);
    drop(crate::allocate::locked(&history.config()).unwrap());
    history.remove(&known);
}
