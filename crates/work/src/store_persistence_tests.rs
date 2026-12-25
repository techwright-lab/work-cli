use super::{commit, database, inspect_database_readonly, StoreError, REPORT_DATABASE_BYTES};
use rusqlite::Connection;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

const NAME: &str = "store.sqlite";

fn private_directory() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let dir = std::fs::canonicalize(temp.path()).unwrap().join("private");
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    (temp, dir)
}
fn bootstrap(dir: &Path) -> Connection {
    let conn = database(dir, NAME, true, true).unwrap();
    conn.execute_batch("CREATE TABLE entries(value INTEGER); PRAGMA user_version=1;")
        .unwrap();
    conn
}
fn reopen(dir: &Path) -> Connection {
    database(dir, NAME, false, false).unwrap()
}

#[test]
fn every_mutable_open_carries_the_platform_durability_settings() {
    let (_temp, dir) = private_directory();
    let expected = if cfg!(target_os = "macos") {
        [2, 1, 1, 0]
    } else {
        [2, 0, 0, 1000]
    };
    for conn in [bootstrap(&dir), reopen(&dir)] {
        let actual = [
            "synchronous",
            "fullfsync",
            "checkpoint_fullfsync",
            "wal_autocheckpoint",
        ]
        .map(|pragma| {
            conn.query_row(&format!("PRAGMA {pragma}"), [], |r| r.get::<_, i64>(0))
                .unwrap()
        });
        assert_eq!(actual, expected);
    }
}

#[test]
fn failed_commit_is_uncertain_not_an_ordinary_database_error() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE parents(id INTEGER PRIMARY KEY);
         CREATE TABLE children(parent REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED);",
    )
    .unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute("INSERT INTO children VALUES(1)", []).unwrap();
    assert!(matches!(
        commit(tx),
        Err(StoreError::CommitUncertain(rusqlite::Error::SqliteFailure(
            ..
        )))
    ));
    let tx = conn.transaction().unwrap();
    tx.execute("INSERT INTO parents VALUES(1)", []).unwrap();
    commit(tx).unwrap();
}

#[test]
fn failed_commit_on_the_allocation_paths_keeps_the_sqlite_text() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE parents(id INTEGER PRIMARY KEY);
         CREATE TABLE children(parent REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED);",
    )
    .unwrap();
    let tx = conn.transaction().unwrap();
    tx.execute("INSERT INTO children VALUES(1)", []).unwrap();
    let error = crate::allocate::commit(tx).unwrap_err();
    assert_eq!(error.to_string(), "FOREIGN KEY constraint failed");
    assert!(error
        .get_ref()
        .is_some_and(|inner| !inner.is::<StoreError>()));
}

#[test]
fn a_database_above_the_limit_is_refused_for_its_size_with_what_to_do() {
    let (_temp, dir) = private_directory();
    drop(bootstrap(&dir));
    std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join(NAME))
        .unwrap()
        .set_len(REPORT_DATABASE_BYTES + 1)
        .unwrap();
    let Err(error) = inspect_database_readonly(&dir, NAME) else {
        panic!("a database above the limit was read");
    };
    let StoreError::TooLarge(size) = &error else {
        panic!("{error:?}");
    };
    assert_eq!(size.database_bytes, REPORT_DATABASE_BYTES + 1);
    let text = error.to_string();
    for part in [
        "store too large",
        "16777217",
        &size.log_bytes.to_string(),
        &size.index_bytes.to_string(),
        "the limit is 16777216",
        "keep the store files as they are",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert_eq!(crate::refusal::classify(&text), ("store_too_large", false));
}

#[cfg(target_os = "macos")]
mod darwin {
    use super::super::{
        checkpoint_checked, require_darwin_full_sync, sync_dir, verify_darwin_connection,
        Checkpoint, DARWIN_LOG_BYTES,
    };
    use super::*;
    use std::{
        os::unix::fs::OpenOptionsExt,
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };

    fn insert(conn: &Connection) {
        conn.execute("INSERT INTO entries VALUES(1)", []).unwrap();
    }
    fn wal_bytes(dir: &Path) -> u64 {
        std::fs::metadata(dir.join(format!("{NAME}-wal")))
            .unwrap()
            .len()
    }

    fn rows(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM entries", [], |r| r.get(0))
            .unwrap()
    }
    fn hold_reader(dir: &Path) -> Connection {
        // Not a mutable open of Work: that would move the log.
        let reader = Connection::open(dir.join(NAME)).unwrap();
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM entries;")
            .unwrap();
        reader
    }
    /// Adds one row and writes it again until the log is above `bytes`.
    fn fill_log(conn: &Connection, bytes: u64) {
        conn.execute("INSERT INTO entries VALUES(zeroblob(1000000))", [])
            .unwrap();
        for _ in 0..=bytes / 1_000_000 {
            conn.execute(
                "UPDATE entries SET value=randomblob(1000000) WHERE length(value)=1000000",
                [],
            )
            .unwrap();
        }
    }

    #[test]
    fn connection_without_the_darwin_settings_is_refused() {
        let (_temp, dir) = private_directory();
        drop(bootstrap(&dir));
        let plain = Connection::open(dir.join(NAME)).unwrap();
        assert!(matches!(
            verify_darwin_connection(&plain),
            Err(StoreError::Unsafe)
        ));
    }

    // A journal copied from under its live writer has no lock holder: hot.
    // Without sync the writer stamps the journal header valid at once.
    fn hot_journal(dir: &Path) -> PathBuf {
        let (_source, source) = private_directory();
        let writer = Connection::open(source.join(NAME)).unwrap();
        writer
            .execute_batch(
                "PRAGMA synchronous=OFF;
                 CREATE TABLE entries(value INTEGER); INSERT INTO entries VALUES(1);
                 BEGIN; UPDATE entries SET value=2;",
            )
            .unwrap();
        let journal = format!("{NAME}-journal");
        for name in [NAME, journal.as_str()] {
            std::fs::copy(source.join(name), dir.join(name)).unwrap();
            std::fs::set_permissions(
                dir.join(name),
                std::os::unix::fs::PermissionsExt::from_mode(0o600),
            )
            .unwrap();
        }
        dir.join(journal)
    }

    #[test]
    fn full_sync_is_in_force_before_a_hot_journal_is_played_back() {
        let (_temp, dir) = private_directory();
        let journal = hot_journal(&dir);
        let conn = Connection::open(dir.join(NAME)).unwrap();
        require_darwin_full_sync(&conn).unwrap();
        assert!(journal.exists(), "configuration must not read the database");
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 0);
        assert!(!journal.exists(), "the first read plays the journal back");
    }

    #[test]
    fn interrupted_bootstrap_with_a_hot_journal_resumes_under_the_darwin_settings() {
        let (_temp, dir) = private_directory();
        let journal = hot_journal(&dir);
        let conn = database(&dir, NAME, true, true).unwrap();
        assert!(!journal.exists());
        verify_darwin_connection(&conn).unwrap();
    }

    #[test]
    fn interrupted_bootstrap_file_is_acknowledged_and_initialized() {
        let (_temp, dir) = private_directory();
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(NAME))
            .unwrap();
        let conn = bootstrap(&dir);
        insert(&conn);
    }

    #[test]
    fn directory_accepts_the_full_sync_acknowledgement() {
        let (_temp, dir) = private_directory();
        sync_dir(&dir).unwrap();
    }

    #[test]
    fn unobstructed_checkpoint_moves_every_frame_and_truncates_the_wal() {
        let (_temp, dir) = private_directory();
        let conn = bootstrap(&dir);
        insert(&conn);
        assert!(wal_bytes(&dir) > 0);
        let truncated = checkpoint_checked(&conn).unwrap();
        assert_eq!(
            truncated,
            Checkpoint {
                busy: false,
                log: 0,
                checkpointed: 0
            }
        );
        assert!(truncated.complete());
        assert_eq!(wal_bytes(&dir), 0);
        assert_eq!(rows(&reopen(&dir)), 1);
    }

    #[test]
    fn checkpoint_behind_a_held_reader_is_reported_as_incomplete() {
        let (_temp, dir) = private_directory();
        let writer = bootstrap(&dir);
        insert(&writer);
        let reader = hold_reader(&dir);
        insert(&writer);

        let held = checkpoint_checked(&writer).unwrap();
        assert!(held.busy && held.checkpointed < held.log && !held.complete());
        assert!(wal_bytes(&dir) > 0);

        reader.execute_batch("ROLLBACK;").unwrap();
        assert!(checkpoint_checked(&writer).unwrap().complete());
        assert_eq!(wal_bytes(&dir), 0);
    }

    // SQLite gives (1, -1, -1) then: it must not read as an unsafe store.
    #[test]
    fn checkpoint_beside_the_checkpoint_of_another_connection_is_incomplete() {
        let (_temp, dir) = private_directory();
        let writer = bootstrap(&dir);
        let reader = hold_reader(&dir);
        insert(&writer);
        let path = dir.join(NAME);
        // The busy handler runs while it waits for the reader, and then this
        // connection has the checkpoint lock.
        static WAITS: AtomicBool = AtomicBool::new(false);
        let other = std::thread::spawn(move || {
            let conn = Connection::open(path).unwrap();
            conn.busy_handler(Some(|tries| {
                WAITS.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(5));
                tries < 2000
            }))
            .unwrap();
            checkpoint_checked(&conn).unwrap()
        });
        for _ in 0..2000 {
            if WAITS.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let beside = checkpoint_checked(&writer).unwrap();
        assert_eq!((beside.busy, beside.log, beside.checkpointed), (true, 0, 0));
        assert!(!beside.complete());
        reader.execute_batch("ROLLBACK;").unwrap();
        assert!(other.join().unwrap().complete());
    }

    #[test]
    fn checkpoint_outside_wal_mode_is_refused() {
        let conn = Connection::open_in_memory().unwrap();
        assert!(matches!(checkpoint_checked(&conn), Err(StoreError::Unsafe)));
    }

    #[test]
    fn a_mutable_open_moves_a_log_above_the_bound_and_leaves_a_smaller_one() {
        let (_temp, dir) = private_directory();
        let conn = bootstrap(&dir);
        insert(&conn);
        let small = wal_bytes(&dir);
        drop(reopen(&dir));
        assert_eq!(wal_bytes(&dir), small);
        fill_log(&conn, DARWIN_LOG_BYTES);
        drop(conn);
        assert!(wal_bytes(&dir) > DARWIN_LOG_BYTES);
        let conn = reopen(&dir);
        assert_eq!(wal_bytes(&dir), 0);
        assert_eq!(rows(&conn), 2);
        verify_darwin_connection(&conn).unwrap();
    }

    #[test]
    fn a_held_reader_delays_the_move_and_fails_no_open_or_write() {
        let (_temp, dir) = private_directory();
        let writer = bootstrap(&dir);
        fill_log(&writer, DARWIN_LOG_BYTES);
        let reader = hold_reader(&dir);
        insert(&writer);
        let conn = reopen(&dir);
        insert(&conn);
        assert!(wal_bytes(&dir) > DARWIN_LOG_BYTES);
        assert_eq!(rows(&reader), 1);
        reader.execute_batch("ROLLBACK;").unwrap();
        assert_eq!(rows(&reopen(&dir)), 3);
        assert_eq!(wal_bytes(&dir), 0);
    }

    #[test]
    fn a_store_above_the_limit_for_its_log_opens_again_when_no_reader_holds_it() {
        let (_temp, dir) = private_directory();
        let writer = bootstrap(&dir);
        fill_log(&writer, REPORT_DATABASE_BYTES);
        drop(writer);
        let reader = hold_reader(&dir);
        let Err(error) = inspect_database_readonly(&dir, NAME) else {
            panic!("a log above the limit was read");
        };
        assert!(matches!(error, StoreError::TooLarge(_)), "{error:?}");
        let text = error.to_string();
        assert!(text.contains("run the command again"), "{text}");
        assert_eq!(crate::refusal::classify(&text), ("store_in_use", true));

        reader.execute_batch("ROLLBACK;").unwrap();
        let (conn, _budget, version) = inspect_database_readonly(&dir, NAME).unwrap();
        assert_eq!((rows(&conn), version), (1, 1));
        assert_eq!(wal_bytes(&dir), 0);
    }
}
