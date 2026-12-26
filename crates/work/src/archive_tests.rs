use super::*;
use crate::long_history_tests::{cheap, uuid_of, LongHistory, Rows as Shape};
use std::{collections::BTreeSet, os::unix::process::ExitStatusExt};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

fn ago(days: u32) -> SystemTime {
    SystemTime::now() - DAY * days
}
fn archive_of(history: &LongHistory) -> PathBuf {
    history.temp.path().join("private").join(FILE)
}
/// `old` checkouts that ended ten days ago, a second apart so that their IDs sort
/// as their events, beside one that ended now.
fn history(old: usize) -> LongHistory {
    let (history, first) = LongHistory::one();
    let ends: Vec<_> = (0..old as u64)
        .map(|n| ago(10) + Duration::from_secs(n))
        .collect();
    history.copy(&first, &ends, Shape::Valid);
    history
}
/// Trims until nothing leaves; how many left.
fn drain(history: &LongHistory) -> usize {
    std::iter::repeat_with(|| trim(&history.config()).unwrap())
        .take_while(|left| *left > 0)
        .sum()
}
fn checkouts(history: &LongHistory) -> Vec<Uuid> {
    let sql = history.sql();
    let mut query = sql.prepare("SELECT id FROM checkouts ORDER BY id").unwrap();
    let ids = query.query_map([], |r| r.get::<_, String>(0)).unwrap();
    ids.map(|id| Uuid::parse_str(&id.unwrap()).unwrap())
        .collect()
}
/// Each row of the store and of the archive, as text, in order.
fn everything(history: &LongHistory) -> Vec<String> {
    let sql = history.sql();
    let mut all = Vec::new();
    let mut add = |rows: Rows| {
        for (table, rows) in rows {
            all.extend(
                rows.into_iter()
                    .map(|row| format!("{table} {}", serde_json::Value::Object(row))),
            );
        }
    };
    for checkout in checkouts(history) {
        add(rows(&sql, checkout).unwrap());
    }
    each_line(&history.temp.path().join("private"), |line| {
        let line: serde_json::Value = serde_json::from_str(line).unwrap();
        add(serde_json::from_value(line["rows"].clone()).unwrap());
        Ok(())
    })
    .unwrap();
    all.sort();
    all
}
fn feed(history: &LongHistory) -> Vec<i64> {
    let mut sequences = Vec::new();
    loop {
        let after = sequences.last().copied().unwrap_or(0);
        let page = crate::interactive::events(&history.config(), after, 7).unwrap();
        if page.events.is_empty() {
            return sequences;
        }
        sequences.extend(page.events.iter().map(|e| e["sequence"].as_i64().unwrap()));
    }
}

#[test]
fn old_history_moves_to_the_archive_and_each_row_and_event_stays_readable() {
    let history = history(40);
    let (before, events) = (everything(&history), feed(&history));
    assert_eq!(drain(&history), 40);
    assert_eq!(checkouts(&history).len(), 1);
    assert_eq!(everything(&history), before);
    assert_eq!(feed(&history), events);
    assert_eq!(
        crate::interactive::status(&history.config(), false)
            .unwrap()
            .checkouts
            .len(),
        1
    );
}

#[test]
fn a_checkout_that_a_command_can_still_need_stays() {
    let (history, first) = LongHistory::one();
    history.copy(&first, &[ago(10); 9], Shape::Valid);
    history.copy(&first, &[ago(2)], Shape::Valid);
    let ids = checkouts(&history);
    let sql = history.sql();
    let change = |id: Uuid, sql_text: &str| {
        assert!(sql.execute(sql_text, [id.to_string()]).unwrap() > 0);
    };
    let leaves = &ids[..9];
    let stays = |n: usize| leaves[n];
    for (n, state) in ["active", "held", "quarantined"].into_iter().enumerate() {
        change(
            stays(n),
            &format!("UPDATE checkouts SET state='{state}' WHERE id=?1"),
        );
    }
    // The removal has no end, or no record that can be read.
    change(stays(3), "DELETE FROM outbox WHERE json_extract(payload,'$.checkout')=?1 AND json_extract(payload,'$.phase')='removed'");
    change(
        stays(4),
        "UPDATE task_finishes SET record='{}' WHERE checkout=?1",
    );
    change(stays(5), "INSERT INTO run_groups VALUES('00000000-0000-7000-8000-000000000001',?1,'supervised',1,0,1,0)");
    // Its folder is on disk again.
    let folder = history.temp.path().join("again");
    std::fs::create_dir(&folder).unwrap();
    change(
        stays(6),
        &format!(
            "UPDATE allocations SET record=json_set(record,'$.destination','{}') WHERE checkout=?1",
            folder.display()
        ),
    );
    // Another command works on it.
    let store = crate::interactive::open(&history.config()).unwrap();
    store.conn.execute_batch("ROLLBACK").unwrap();
    let guard = CheckoutGuard::exclusive(&store, stays(7)).unwrap();
    assert_eq!(drain(&history), 1);
    let kept = checkouts(&history);
    assert!(!kept.contains(&leaves[8]));
    assert_eq!(kept.len(), ids.len() - 1);
    drop((guard, store));
    assert_eq!(drain(&history), 1);
}

#[test]
fn the_history_of_a_released_start_leaves_too() {
    let history = history(1);
    let id = checkouts(&history)[0].to_string();
    let sql = history.sql();
    sql.execute("DELETE FROM task_finishes WHERE checkout=?1", [&id])
        .unwrap();
    sql.execute("DELETE FROM outbox WHERE json_extract(payload,'$.checkout')=?1 AND json_extract(payload,'$.type') IN ('task_finished','interactive_removal')", [&id]).unwrap();
    assert_eq!(drain(&history), 0, "no release is recorded");
    for stage in ["held", "released"] {
        sql.execute(
            "INSERT INTO outbox(version,payload) VALUES(1,json_object('type','allocation_stage','checkout',?1,'stage',?2,'at','2026-01-01T00:00:00.000Z'))",
            [&id, stage],
        )
        .unwrap();
    }
    assert_eq!(drain(&history), 1);
}

#[test]
fn events_of_an_older_work_without_a_time_are_as_old_as_the_next_that_has_one() {
    let (history, first) = LongHistory::one();
    history.copy(&first, &[ago(10), ago(9)], Shape::Valid);
    let ids = checkouts(&history);
    let untime = |id: Uuid| {
        history.sql().execute("UPDATE outbox SET payload=json_remove(payload,'$.at') WHERE json_extract(payload,'$.checkout')=?1", [id.to_string()]).unwrap()
    };
    untime(ids[1]);
    assert_eq!(
        drain(&history),
        1,
        "no later event shows that the last is old"
    );
    assert_eq!(checkouts(&history)[0], ids[1]);
    let rows = everything(&history).len();
    history
        .sql()
        .execute("INSERT INTO outbox(version,payload) VALUES(1,json_object('type','reserved','at','2026-01-01T00:00:00.000Z'))", [])
        .unwrap();
    assert_eq!(drain(&history), 1);
    assert_eq!(everything(&history).len(), rows);
}

#[test]
fn a_consumer_that_acknowledges_gets_each_event_before_it_leaves() {
    let history = history(3);
    let ids = checkouts(&history);
    let acknowledge = |id: Uuid| {
        history
            .sql()
            .execute(
                "UPDATE outbox SET acknowledged=1 WHERE json_extract(payload,'$.checkout')=?1",
                [id.to_string()],
            )
            .unwrap()
    };
    acknowledge(ids[0]);
    acknowledge(ids[1]);
    // The third is not delivered; the second has the last acknowledged event.
    assert_eq!(drain(&history), 1);
    assert_eq!(checkouts(&history), ids[1..]);
    acknowledge(ids[2]);
    assert_eq!(drain(&history), 1);
    assert_eq!(checkouts(&history), ids[2..]);
}

#[test]
fn an_archive_that_cannot_be_written_stops_the_step_and_keeps_the_history() {
    let history = history(3);
    let before = everything(&history);
    std::fs::create_dir(archive_of(&history)).unwrap();
    assert!(trim(&history.config()).is_err());
    std::fs::remove_dir(archive_of(&history)).unwrap();
    // A line that Work did not write: nothing is cut off and nothing leaves.
    drop(open(&history.temp.path().join("private"), true).unwrap());
    std::fs::write(archive_of(&history), "not a line of Work\n").unwrap();
    assert!(trim(&history.config()).is_err());
    assert_eq!(
        std::fs::read_to_string(archive_of(&history)).unwrap(),
        "not a line of Work\n"
    );
    std::fs::remove_file(archive_of(&history)).unwrap();
    assert_eq!(everything(&history), before);
    let new = history.start(0, "new").unwrap();
    history.finish(&new);
    assert_eq!(drain(&history), 3);
}

#[test]
fn the_operation_of_an_archived_checkout_starts_nothing() {
    let history = history(2);
    let operation = |history: &LongHistory| -> String {
        history
            .sql()
            .query_row("SELECT operation FROM checkouts ORDER BY id", [], |r| {
                r.get(0)
            })
            .unwrap()
    };
    let old = Uuid::parse_str(&operation(&history)).unwrap();
    assert_eq!(drain(&history), 2);
    let directory = history.temp.path().join("private");
    assert!(refuse_archived(&directory, old).is_err());
    refuse_archived(&directory, uuid_of(ago(20))).unwrap();
    refuse_archived(&directory, Uuid::now_v7()).unwrap();
    let mut request = history.start(0, "again").unwrap().request;
    request.operation = old;
    request.task = "archived".into();
    request.branch = Some("archived".into());
    let error = crate::allocate::start(&history.config(), request).unwrap_err();
    assert!(error.to_string().contains("in the archive"), "{error}");
}

#[test]
fn steps_at_the_same_time_archive_each_checkout_once() {
    let history = history(60);
    let before = everything(&history);
    let config = history.config();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..12 {
                    trim(&config).unwrap();
                }
            });
        }
    });
    drain(&history);
    assert_eq!(checkouts(&history).len(), 1);
    assert_eq!(everything(&history), before);
}

#[test]
fn archive_worker() {
    if let Ok(base) = std::env::var("WORK_ARCHIVE_TEST_BASE") {
        let path = |name| Path::new(&base).join(name);
        let config = Config::from_text(&format!(
            "store_dir = {:?}\ntrusted_registry = {:?}\nroots = [{:?}]\nrepositories = []\n[allocation]\nrepository_limit = 10\nowner_limit = 10\nfloor_bytes = 0\nwarn_bytes = 0\n",
            path("private"), path("registry"), path("root")
        ))
        .unwrap();
        trim(&config).unwrap();
    }
}

#[test]
fn a_stop_between_any_two_steps_loses_and_doubles_nothing() {
    let history = history(6 * STEP_CHECKOUTS);
    let before = everything(&history);
    for boundary in [
        "archive_torn",
        "archive_written",
        "archive_synced",
        "archive_deleted",
        "archive_committed",
    ] {
        let held = checkouts(&history).len();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "archive::tests::archive_worker"])
            .env("WORK_ARCHIVE_TEST_BASE", history.temp.path())
            .env("WORK_INIT_TEST_BOUNDARY", boundary)
            .current_dir(history.temp.path())
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(6), "{boundary}");
        // Before the commit the store has each row; after it the archive has.
        let left = held - checkouts(&history).len();
        assert_eq!(left > 0, boundary == "archive_committed", "{boundary}");
        let stored: BTreeSet<_> = everything(&history).into_iter().collect();
        assert!(before.iter().all(|row| stored.contains(row)), "{boundary}");
        assert_eq!(feed(&history).len(), 1 + feed_last(&before), "{boundary}");
        assert!(trim(&history.config()).unwrap() > 0, "{boundary}");
        assert_eq!(everything(&history), before, "{boundary}");
    }
}
/// The number of events in `rows`, less one.
fn feed_last(rows: &[String]) -> usize {
    rows.iter().filter(|row| row.starts_with("outbox")).count() - 1
}

/// The checkouts that end each day at 950 events each day.
const EACH_DAY: usize = 950 / 8;

#[test]
fn a_month_of_checkouts_keeps_the_store_and_the_steps_of_each_command_small() {
    let (history, first) = LongHistory::one();
    let size = || {
        crate::store::StoreSize::measure(&history.temp.path().join("private"), "store.sqlite")
            .unwrap()
    };
    let mut before = 0;
    for day in 1..=35_u32 {
        let now = ago(35 - day);
        let ends: Vec<_> = (0..EACH_DAY as u32)
            .map(|n| now - DAY / EACH_DAY as u32 * (EACH_DAY as u32 - n))
            .collect();
        history.copy(&first, &ends, Shape::Valid);
        // The commands of these checkouts take 350 steps or more.
        for _ in 0..12 {
            trim_at(&history.config(), now).unwrap();
        }
        if day % 7 != 0 {
            continue;
        }
        let stored = checkouts(&history).len();
        let size = size();
        println!(
            "day {day}: {} checkouts ever, {stored} in the store, database {} log {} together {}% of the limit",
            day as usize * EACH_DAY, size.database_bytes, size.log_bytes, size.used_percent
        );
        assert!(stored <= 4 * EACH_DAY, "{stored}");
        assert!(size.used_percent <= 65, "{size:?}");
        assert!(before == 0 || size.database_bytes <= before + before / 10);
        before = size.database_bytes;
        let task = format!("week-{}", day / 7);
        let new = cheap(stored, "start", || history.start(0, &task)).unwrap();
        cheap(stored, "status", || {
            crate::interactive::status(&history.config(), false).unwrap()
        });
        cheap(stored, "finish", || history.finish(&new));
        cheap(stored, "remove", || history.remove(&new));
        cheap(stored, "archive", || trim_at(&history.config(), now)).unwrap();
    }
}

#[test]
fn status_and_the_first_step_do_not_reach_the_budget_on_a_store_near_the_limit() {
    let (history, first) = LongHistory::one();
    history.copy(&first, &vec![ago(10); 1000], Shape::Valid);
    cheap(1001, "status", || {
        crate::interactive::status(&history.config(), false).unwrap()
    });
    let left = cheap(1001, "archive", || trim(&history.config()).unwrap());
    assert!(left > 0);
}
