mod support;

use serde_json::Value;
use std::process::{Command, Output};
use support::Fixture;

fn command(f: &Fixture, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_work"))
        .args(args)
        .current_dir(&f.repo)
        .env("WORK_CONFIG", f.temp.path().join("config.toml"))
        .output()
        .unwrap()
}

#[track_caller]
fn json(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn configured_interactive_task_can_start_reuse_list_and_finish() {
    let f = Fixture::new();
    let path = f.temp.path().join("config.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("actor = 'alice'\n{config}")).unwrap();
    let first = json(command(&f, &["start", "--task", "interactive"]));
    let again = json(command(&f, &["start", "--task", "interactive"]));
    assert_eq!(first["checkout"], again["checkout"]);
    let status = json(command(&f, &["status", "--json"]));
    assert_eq!(status["charged"], 1);
    assert_eq!(status["checkouts"].as_array().unwrap().len(), 1);
    assert_eq!(status["checkouts"][0]["task"], "interactive");
    assert_eq!(status["checkouts"][0]["owner"], "alice");
    assert_eq!(status["checkouts"][0]["task_finished"], false);
    let finished = json(command(&f, &["finish", "interactive"]));
    assert_eq!(finished["task_finished"], true);
    let status = json(command(&f, &["status", "--json"]));
    assert_eq!(status["charged"], 1);
    assert_eq!(status["checkouts"][0]["task_finished"], true);
    assert!(std::path::Path::new(first["destination"].as_str().unwrap()).is_dir());
    let human = command(&f, &["status"]);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains("interactive") && human.contains("alice"));
    assert!(!human.contains("placeholder"));
}

#[test]
fn explicit_removal_retains_commits_and_releases_one_capacity_slot() {
    let mut f = Fixture::new();
    // A real clone creates native pack/reverse-index metadata, unlike the
    // loose-object fixture which previously hid the host-pilot refusal.
    let cloned = f.temp.path().join("cloned");
    support::git(
        f.temp.path(),
        &[
            "-c",
            "pack.writeReverseIndex=true",
            "clone",
            "--no-local",
            "--no-hardlinks",
            f.repo.to_str().unwrap(),
            cloned.to_str().unwrap(),
        ],
    );
    f.repo = cloned;
    // Match the isolated host pilot: no remote HEAD symref or remote routing.
    support::git(&f.repo, &["remote", "remove", "origin"]);
    support::git(&f.repo, &["config", "user.name", "Test"]);
    support::git(&f.repo, &["config", "user.email", "test@example.invalid"]);
    assert!(std::fs::read_dir(f.repo.join(".git/objects/pack"))
        .unwrap()
        .any(|entry| entry
            .unwrap()
            .path()
            .extension()
            .is_some_and(|e| e == "rev")));
    support::git(
        &f.repo,
        &["commit-graph", "write", "--reachable", "--split=no-merge"],
    );
    f.config(1, false);
    let first = json(f.start(&uuid::Uuid::now_v7().to_string(), "first", "first", &[]));
    let id = first["checkout"].as_str().unwrap();
    let path = std::path::Path::new(first["destination"].as_str().unwrap());
    support::git(path, &["commit", "--allow-empty", "-m", "local work"]);
    let local = support::git(path, &["rev-parse", "HEAD"]);
    support::git(path, &["reset", "--hard", "HEAD~1"]);
    assert!(!command(&f, &["remove", id, "--confirm-stopped"])
        .status
        .success());
    json(command(&f, &["finish", "first"]));
    let preview = json(command(&f, &["remove", "first"]));
    assert_eq!(preview["outcome"], "preview");
    assert!(path.exists());
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 1);
    let blocked = f.start(&uuid::Uuid::now_v7().to_string(), "second", "second", &[]);
    assert!(!blocked.status.success());
    let explanation = String::from_utf8(blocked.stderr).unwrap();
    assert!(explanation.contains(id) && explanation.contains("owner=alice"));
    let removed = json(command(&f, &["remove", "first", "--confirm-stopped"]));
    assert_eq!(removed["outcome"], "removed");
    assert!(!path.exists());
    let refs = support::git(
        &f.repo,
        &[
            "for-each-ref",
            "--format=%(objectname)",
            "refs/work-preserved/",
        ],
    );
    assert!(refs.lines().any(|oid| oid == local));
    assert_eq!(
        support::git(&f.repo, &["rev-parse", "refs/heads/first"]),
        support::git(&f.repo, &["rev-parse", "main"])
    );
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 0);
    let repeated = json(command(&f, &["remove", id, "--confirm-stopped"]));
    assert_eq!(repeated["outcome"], "removed");
    json(f.start(&uuid::Uuid::now_v7().to_string(), "second", "second", &[]));
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 1);
}

#[test]
fn removal_refuses_payload_changes_and_preserves_capacity() {
    for kind in ["dirty", "untracked", "ignored", "draft", "foreign"] {
        let f = Fixture::new();
        std::fs::write(f.repo.join("tracked"), "committed\n").unwrap();
        std::fs::write(f.repo.join(".gitignore"), "cache\n").unwrap();
        support::git(&f.repo, &["add", "."]);
        support::git(&f.repo, &["commit", "-m", "tracked files"]);
        let a = json(f.start(&uuid::Uuid::now_v7().to_string(), "task", "task", &[]));
        let path = std::path::Path::new(a["destination"].as_str().unwrap());
        json(command(&f, &["finish", "task"]));
        let file = match kind {
            "dirty" => path.join("tracked"),
            "untracked" => path.join("notes"),
            "ignored" => path.join("cache"),
            "draft" => f.repo.join(".git/worktrees/task/COMMIT_EDITMSG"),
            "foreign" => f.repo.join(".git/worktrees/task/unknown-artifact"),
            _ => unreachable!(),
        };
        std::fs::write(&file, "keep this work\n").unwrap();
        let result = command(&f, &["remove", "task", "--confirm-stopped"]);
        assert!(!result.status.success(), "{kind}: {result:?}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep this work\n");
        assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 1);
        assert!(path.is_dir());
        assert!(!f
            .store()
            .pending_events(100)
            .unwrap()
            .iter()
            .any(|e| matches!(e.event, work_cli::events::Event::InteractiveRemoval { .. })));
    }
}

#[test]
fn defaults_do_not_share_owners_and_missing_status_does_not_initialize() {
    let f = Fixture::new();
    let status = json(command(&f, &["status", "--json"]));
    assert_eq!(status["initialized"], false);
    assert!(!f.temp.path().join("private").exists());
    assert!(!f.temp.path().join("registry").exists());
    json(command(
        &f,
        &["start", "--task", "shared", "--actor", "alice"],
    ));
    assert!(
        !command(&f, &["start", "--task", "shared", "--actor", "bob"])
            .status
            .success()
    );
    let status = json(command(&f, &["status", "--json"]));
    assert_eq!(status["checkouts"][0]["owner"], "alice");
}

#[test]
fn uuid_shaped_task_names_resolve_and_conflicting_ids_refuse() {
    for task in [
        "9b3de7f4-5ae4-4f23-a00d-dce2bacb52c0".to_string(),
        uuid::Uuid::now_v7().to_string(),
    ] {
        let f = Fixture::new();
        json(f.start(&uuid::Uuid::now_v7().to_string(), &task, "topic", &[]));
        json(command(&f, &["finish", &task]));
        assert_eq!(json(command(&f, &["remove", &task]))["outcome"], "preview");
    }
    let f = Fixture::new();
    let a = json(f.start(&uuid::Uuid::now_v7().to_string(), "first", "first", &[]));
    let id = a["checkout"].as_str().unwrap();
    json(f.start(&uuid::Uuid::now_v7().to_string(), id, "second", &[]));
    assert!(!command(&f, &["finish", id]).status.success());
    assert!(json(command(&f, &["status", "--json"]))["checkouts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["task_finished"] == false));
}

/// The reads of each finished checkout scan the outbox. Status gave all of its
/// checkouts one SQL budget, which a store with history exceeded: "store
/// database failure". Each checkout takes the budget that finish and remove take.
#[test]
fn status_reads_finished_checkouts_of_a_store_with_history() {
    let f = Fixture::new();
    f.config(12, false);
    for i in 0..12 {
        let task = format!("task-{i}");
        json(f.start(&uuid::Uuid::now_v7().to_string(), &task, &task, &[]));
        json(command(&f, &["finish", &task]));
    }
    // The events of earlier checkouts. Keep the WAL files: a read-only open
    // requires them.
    let conn = rusqlite::Connection::open(f.temp.path().join("private/store.sqlite")).unwrap();
    conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )
    .unwrap();
    conn.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1500)
        INSERT INTO outbox(version,payload) SELECT 1,json_object('type','head_advanced','checkout',?1,'old',printf('%040d',i),'new',printf('%040d',i+1)) FROM n",
        [uuid::Uuid::now_v7().to_string()],
    )
    .unwrap();
    drop(conn);
    let status = json(command(&f, &["status", "--json"]));
    assert_eq!(status["charged"], 12);
    assert!(status["checkouts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|c| c["task_finished"] == true));
}

#[test]
fn human_status_explains_allocation_holds() {
    let f = Fixture::new();
    let op = uuid::Uuid::now_v7().to_string();
    let a = json(f.start(&op, "task", "topic", &[]));
    support::git(
        std::path::Path::new(a["destination"].as_str().unwrap()),
        &["checkout", "-b", "changed"],
    );
    assert!(!f.start(&op, "task", "topic", &[]).status.success());
    let status = json(command(&f, &["status", "--json"]));
    let reason = status["checkouts"][0]["reason"].as_str().unwrap();
    let human = command(&f, &["status"]);
    assert!(human.status.success());
    assert!(String::from_utf8(human.stdout).unwrap().contains(reason));
}

#[test]
fn removal_requires_persistent_common_storage() {
    let mut f = Fixture::new();
    let volatile = tempfile::tempdir_in("/dev/shm").unwrap();
    let repo = volatile.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    support::git(&repo, &["init", "-b", "main"]);
    support::git(&repo, &["config", "user.name", "Test"]);
    support::git(&repo, &["config", "user.email", "test@example.invalid"]);
    support::git(&repo, &["commit", "--allow-empty", "-m", "initial"]);
    f.repo = repo;
    f.config(10, false);
    let a = json(f.start(&uuid::Uuid::now_v7().to_string(), "task", "topic", &[]));
    json(command(&f, &["finish", "task"]));
    let result = command(&f, &["remove", "task", "--confirm-stopped"]);
    assert!(!result.status.success(), "{result:?}");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("nonpersistent_filesystem"),
        "{result:?}"
    );
    assert!(std::path::Path::new(a["destination"].as_str().unwrap()).is_dir());
    assert!(support::git(&f.repo, &["for-each-ref", "refs/work-preserved/"]).is_empty());
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 1);
}

#[test]
fn detached_checkout_is_explicitly_unsupported_and_retained() {
    let f = Fixture::new();
    let a = json(f.start(&uuid::Uuid::now_v7().to_string(), "task", "topic", &[]));
    let path = std::path::Path::new(a["destination"].as_str().unwrap());
    support::git(path, &["checkout", "--detach"]);
    support::git(path, &["commit", "--allow-empty", "-m", "detached work"]);
    let head = support::git(path, &["rev-parse", "HEAD"]);
    assert!(!command(&f, &["finish", "task"]).status.success());
    let refused = command(&f, &["remove", "task", "--confirm-stopped"]);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("is not on its branch topic"),
        "{refused:?}"
    );
    assert_eq!(support::git(path, &["rev-parse", "HEAD"]), head);
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 1);
}

// A start that fails after it charged its checkout leaves it held. When it
// never became ready and its folder and Git registration are gone, or its
// folder is empty and Git does not list it, the operator's confirmation ends
// the charge; Work deletes nothing else of it.
#[test]
fn a_held_start_ends_its_charge_only_when_gone_and_confirmed() {
    let f = Fixture::new();
    f.config(1, false);
    // Git cannot create the branch while its lock exists, so the add fails.
    let lock = f.repo.join(".git/refs/heads/held.lock");
    std::fs::write(&lock, b"").unwrap();
    let failed = f.start(&uuid::Uuid::now_v7().to_string(), "held", "held", &[]);
    assert!(!failed.status.success(), "{failed:?}");
    std::fs::remove_file(&lock).unwrap();
    let status = json(command(&f, &["status", "--json"]));
    assert_eq!(status["charged"], 1);
    assert_eq!(status["checkouts"][0]["state"], "held");
    let id = status["checkouts"][0]["checkout"]
        .as_str()
        .unwrap()
        .to_owned();
    let path = f.checkout("held");
    assert!(!path.exists());
    assert!(!f
        .start(&uuid::Uuid::now_v7().to_string(), "other", "other", &[])
        .status
        .success());

    let preview = json(command(&f, &["remove", "held"]));
    assert_eq!(preview["outcome"], "preview");
    assert_eq!(preview["charge_retained"], true);
    for refused in [&["--discard"][..], &["--no-preserve"]] {
        let mut args = vec!["remove", "held", "--confirm-stopped"];
        args.extend(refused);
        assert!(!command(&f, &args).status.success(), "{refused:?}");
    }
    // A folder with a file at the path is the operator's to dispose of: it is
    // not the checkout of the store, so removal deletes nothing in it.
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("notes"), b"work\n").unwrap();
    let left = command(&f, &["remove", "held", "--confirm-stopped"]);
    assert!(!left.status.success());
    assert!(String::from_utf8(left.stderr)
        .unwrap()
        .contains("is not the checkout of this store"));
    assert!(String::from_utf8(left.stdout)
        .unwrap()
        .contains(r#""reason_code":"not_checkout""#));
    assert_eq!(std::fs::read(path.join("notes")).unwrap(), b"work\n");
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 1);
    // Empty, it is the folder that the start left before Git wrote in it.
    std::fs::remove_file(path.join("notes")).unwrap();

    let released = json(command(&f, &["remove", "held", "--confirm-stopped"]));
    assert_eq!(released["outcome"], "released");
    assert_eq!(released["charge_retained"], false);
    assert!(!path.exists());
    let status = json(command(&f, &["status", "--json"]));
    assert_eq!(status["charged"], 0);
    assert_eq!(status["checkouts"][0]["state"], "retired");
    let again = json(command(&f, &["remove", &id, "--confirm-stopped"]));
    assert_eq!(again["outcome"], "released");
    let events = json(command(&f, &["events", "--json"]));
    assert!(events["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["checkout"] == id.as_str() && e["stage"] == "released"));
    json(f.start(&uuid::Uuid::now_v7().to_string(), "held", "held", &[]));
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 1);
}

/// A later start that cannot observe the checkout of `task` holds it: here its
/// folder is away during that start.
fn hold_ready(f: &Fixture, task: &str, path: &std::path::Path) {
    let away = f.temp.path().join("away");
    std::fs::rename(path, &away).unwrap();
    assert!(!f
        .start(&uuid::Uuid::now_v7().to_string(), task, task, &[])
        .status
        .success());
    std::fs::rename(&away, path).unwrap();
    let status = json(command(f, &["status", "--json"]));
    assert_eq!(status["checkouts"][0]["state"], "held");
}

// A checkout that was ready once can have had a caller or a writer. When its
// folder and its Git registration are gone, nothing of it is left to lose:
// the preview says so, and the confirmation ends the charge.
#[test]
fn a_held_checkout_that_was_ready_and_is_gone_is_released_after_a_preview() {
    let f = Fixture::new();
    let ready = json(f.start(&uuid::Uuid::now_v7().to_string(), "ready", "ready", &[]));
    let path = std::path::PathBuf::from(ready["destination"].as_str().unwrap());
    std::fs::remove_dir_all(&path).unwrap();
    assert!(!f
        .start(&uuid::Uuid::now_v7().to_string(), "ready", "ready", &[])
        .status
        .success());
    let status = json(command(&f, &["status", "--json"]));
    assert_eq!(status["checkouts"][0]["state"], "held");
    support::git(&f.repo, &["worktree", "prune"]);
    let preview = json(command(&f, &["remove", "ready"]));
    assert_eq!(preview["outcome"], "preview");
    assert!(preview["next_action"]
        .as_str()
        .unwrap()
        .contains("was ready once"));
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 1);
    let released = json(command(&f, &["remove", "ready", "--confirm-stopped"]));
    assert_eq!(released["outcome"], "released");
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 0);
}

// When its folder is there, the preview shows what the release keeps and what
// it loses: HEAD gets a preserved ref, Git deletes the ignored files, and a
// commit that only the private reflog names is lost. A modified or untracked
// file holds the release.
#[test]
fn a_held_checkout_that_was_ready_is_released_after_a_preview_of_what_is_lost() {
    let f = Fixture::new();
    let ready = json(f.start(&uuid::Uuid::now_v7().to_string(), "ready", "ready", &[]));
    let id = ready["checkout"].as_str().unwrap().to_owned();
    let path = std::path::PathBuf::from(ready["destination"].as_str().unwrap());
    support::git(&path, &["commit", "--allow-empty", "-m", "kept"]);
    let kept = support::git(&path, &["rev-parse", "HEAD"]);
    support::git(&path, &["commit", "--allow-empty", "-m", "lost"]);
    let lost = support::git(&path, &["rev-parse", "HEAD"]);
    support::git(&path, &["reset", "--hard", "HEAD~1"]);
    support::git(&path, &["fetch", f.repo.to_str().unwrap(), "main"]);
    hold_ready(&f, "ready", &path);

    std::fs::write(path.join("notes"), "notes\n").unwrap();
    let held = command(&f, &["remove", "ready", "--confirm-stopped"]);
    assert!(!held.status.success(), "{held:?}");
    assert!(
        String::from_utf8_lossy(&held.stderr).contains("modified or untracked files: notes"),
        "{held:?}"
    );
    std::fs::remove_file(path.join("notes")).unwrap();
    std::fs::write(f.repo.join(".git/info/exclude"), "cache/\n").unwrap();
    std::fs::create_dir(path.join("cache")).unwrap();
    std::fs::write(path.join("cache/build"), "build\n").unwrap();

    let preview = json(command(&f, &["remove", "ready"]));
    assert_eq!(preview["outcome"], "preview");
    assert_eq!(preview["charge_retained"], true);
    let reference = format!("refs/work-preserved/{id}/{kept}");
    assert_eq!(preview["preserved_refs"], serde_json::json!([reference]));
    assert_eq!(preview["ignored_files"], serde_json::json!(["cache/"]));
    assert_eq!(preview["unpreserved_commits"], serde_json::json!([lost]));
    assert!(preview["next_action"]
        .as_str()
        .unwrap()
        .contains("was ready once"));
    assert!(path.join("cache/build").is_file());
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 1);

    let released = json(command(&f, &["remove", "ready", "--confirm-stopped"]));
    assert_eq!(released["outcome"], "released");
    assert_eq!(released["charge_retained"], false);
    assert_eq!(released["preserved_refs"], serde_json::json!([reference]));
    assert!(!path.exists());
    assert_eq!(support::git(&f.repo, &["rev-parse", &reference]), kept);
    assert_eq!(
        support::git(&f.repo, &["rev-parse", "refs/heads/ready"]),
        kept
    );
    assert_eq!(json(command(&f, &["status", "--json"]))["charged"], 0);
    let again = json(command(&f, &["remove", &id, "--confirm-stopped"]));
    assert_eq!(again["outcome"], "released");
}
