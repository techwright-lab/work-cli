//! Lifecycle of a caller with no person present, on Linux and macOS. The macOS
//! CI job runs this file through `macos_removal.rs`.
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn git(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("/usr/bin/git")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
        ])
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

struct Fixture {
    _owned: tempfile::TempDir,
    base: PathBuf,
    repo: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::make(false)
    }

    /// The repository is a `git clone` of a URL, as each real repository is.
    fn cloned() -> Self {
        Self::make(true)
    }

    fn make(cloned: bool) -> Self {
        let owned = tempfile::tempdir().unwrap();
        let base = owned.path().canonicalize().unwrap();
        let (repo, root) = (base.join("repo"), base.join("root"));
        let source = if cloned {
            base.join("origin")
        } else {
            repo.clone()
        };
        fs::create_dir_all(base.join("home")).unwrap();
        fs::create_dir(&source).unwrap();
        fs::create_dir(&root).unwrap();
        git(&source, &["init", "-q", "-b", "main"]);
        fs::write(source.join(".gitignore"), "*.log\nvendor/\n").unwrap();
        fs::write(source.join("tracked.txt"), "tracked\n").unwrap();
        git(&source, &["add", "."]);
        git(&source, &["commit", "-q", "-m", "initial"]);
        if cloned {
            let url = format!("file://{}", source.display());
            git(&base, &["clone", "-q", &url, repo.to_str().unwrap()]);
        }
        fs::write(
            base.join("config.toml"),
            format!(
                "store_dir = {:?}\ntrusted_registry = {:?}\nroots = [{root:?}]\nrepositories = [{repo:?}]\n[allocation]\nrepository_limit = 8\nowner_limit = 8\nfloor_bytes = 0\nwarn_bytes = 0\n",
                base.join("store"),
                base.join("registry"),
            ),
        )
        .unwrap();
        Self {
            _owned: owned,
            base,
            repo,
            root,
        }
    }

    fn work(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_work"))
            .args(args)
            .current_dir(&self.base)
            .stdin(std::process::Stdio::null())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.base.join("home"))
            .env("WORK_CONFIG", self.base.join("config.toml"))
            .output()
            .unwrap()
    }

    #[track_caller]
    fn json(&self, args: &[&str]) -> Value {
        let output = self.work(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    #[track_caller]
    fn refused(&self, args: &[&str]) -> String {
        let output = self.work(args);
        assert!(!output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stderr).unwrap()
    }

    fn start(&self, task: &str, extra: &[&str]) -> PathBuf {
        let mut args = vec![
            "start", "--actor", "fixer", "--task", task, "--base", "main",
        ];
        args.extend(extra);
        PathBuf::from(self.json(&args)["destination"].as_str().unwrap())
    }

    fn charged(&self) -> u64 {
        self.json(&["status", "--json"])["charged"]
            .as_u64()
            .unwrap()
    }
}

#[test]
fn a_branch_with_slashes_starts_finishes_and_is_removed() {
    let f = Fixture::new();
    let checkout = f.start("fixer-123", &["--branch", "foreman/fixer/123"]);
    assert_eq!(checkout, f.root.join("repo/fixer-123"));
    assert_eq!(
        git(&checkout, &["symbolic-ref", "HEAD"]),
        "refs/heads/foreman/fixer/123"
    );
    f.json(&["finish", "fixer-123"]);
    let removed = f.json(&["remove", "fixer-123", "--confirm-stopped"]);
    assert_eq!(removed["outcome"], "removed");
    assert!(!checkout.exists());
    assert_eq!(f.charged(), 0);
    git(
        &f.repo,
        &["rev-parse", "--verify", "refs/heads/foreman/fixer/123"],
    );
}

#[test]
fn a_branch_name_that_git_refuses_is_refused_before_a_charge() {
    let f = Fixture::new();
    for branch in [
        "foreman//fixer",
        "foreman/fixer/",
        "foreman/.fixer",
        "foreman/fixer.lock",
        "foreman/a..b",
        "foreman/a b",
        "foreman/a~1",
        "foreman/a@{1}",
        "-foreman",
        "HEAD",
    ] {
        let branch = format!("--branch={branch}");
        let stderr = f.refused(&[
            "start", "--actor", "fixer", "--task", "t", "--base", "main", &branch,
        ]);
        assert!(
            stderr.contains("unsafe branch/base ref"),
            "{branch}: {stderr}"
        );
    }
    assert_eq!(f.charged(), 0);
}

#[test]
fn a_requested_destination_holds_the_checkout_through_its_life() {
    let f = Fixture::new();
    let workspace = f.root.join("runs/1/workspace");
    fs::create_dir_all(&workspace).unwrap();
    let path = workspace.to_str().unwrap();
    let checkout = f.start("fixer-1", &["--destination", path]);
    assert_eq!(checkout, workspace);
    assert!(workspace.join("tracked.txt").is_file());
    let status = f.json(&["status", "--json"]);
    assert_eq!(status["checkouts"][0]["path"], path);
    assert_eq!(
        f.json(&[
            "start",
            "--actor",
            "fixer",
            "--task",
            "fixer-1",
            "--base",
            "main",
            "--destination",
            path
        ])["destination"],
        path
    );
    let other = f.root.join("runs/2/workspace");
    let stderr = f.refused(&[
        "start",
        "--actor",
        "fixer",
        "--task",
        "fixer-1",
        "--base",
        "main",
        "--destination",
        other.to_str().unwrap(),
    ]);
    assert!(stderr.contains("at another destination"), "{stderr}");
    f.json(&["finish", "fixer-1"]);
    assert_eq!(
        f.json(&["remove", "fixer-1", "--confirm-stopped"])["outcome"],
        "removed"
    );
    assert!(!workspace.exists());
    assert_eq!(f.charged(), 0);
}

#[test]
fn an_absent_requested_destination_is_created() {
    let f = Fixture::new();
    let workspace = f.root.join("runs/3/workspace");
    let checkout = f.start("fixer-3", &["--destination", workspace.to_str().unwrap()]);
    assert_eq!(checkout, workspace);
    assert!(workspace.join("tracked.txt").is_file());
}

#[test]
fn an_unsafe_requested_destination_is_refused_before_a_charge() {
    let f = Fixture::new();
    let full = f.root.join("full");
    fs::create_dir(&full).unwrap();
    fs::write(full.join("keep.txt"), "keep\n").unwrap();
    let link = f.root.join("link");
    std::os::unix::fs::symlink(f.base.join("home"), &link).unwrap();
    let live = f.start("live", &[]);
    for (destination, reason) in [
        (f.base.join("outside"), "inside the root"),
        (f.root.clone(), "inside the root"),
        (link.join("workspace"), "no symbolic link"),
        (full.clone(), "not empty"),
        (live.join("nested"), "inside another checkout"),
    ] {
        let stderr = f.refused(&[
            "start",
            "--actor",
            "fixer",
            "--task",
            "t",
            "--base",
            "main",
            "--destination",
            destination.to_str().unwrap(),
        ]);
        assert!(stderr.contains(reason), "{destination:?}: {stderr}");
    }
    assert!(full.join("keep.txt").is_file());
    assert_eq!(f.charged(), 1);
}

/// A run that failed: a commit, then changed, staged, untracked and ignored
/// files, and a file of the caller in the private Git folder.
fn leave_local_content(checkout: &Path) -> String {
    fs::write(checkout.join("done.txt"), "done\n").unwrap();
    git(checkout, &["add", "done.txt"]);
    git(checkout, &["commit", "-q", "-m", "done"]);
    let head = git(checkout, &["rev-parse", "HEAD"]);
    fs::write(checkout.join("tracked.txt"), "changed\n").unwrap();
    fs::write(checkout.join("staged.txt"), "staged\n").unwrap();
    git(checkout, &["add", "staged.txt"]);
    fs::write(checkout.join("half.txt"), "half\n").unwrap();
    fs::create_dir_all(checkout.join("vendor/bundle")).unwrap();
    fs::write(checkout.join("vendor/bundle/gem.rb"), "gem\n").unwrap();
    fs::write(checkout.join("run.log"), "log\n").unwrap();
    let private = git(checkout, &["rev-parse", "--absolute-git-dir"]);
    fs::write(Path::new(&private).join("fixer-trailers"), "Agent-Run: x\n").unwrap();
    head
}

#[test]
fn discard_removes_local_content_and_records_what_it_deleted() {
    let f = Fixture::new();
    let checkout = f.start("fixer-7", &["--branch", "foreman/fixer/7"]);
    let head = leave_local_content(&checkout);
    f.json(&["finish", "fixer-7"]);

    let preview = f.json(&["remove", "fixer-7", "--discard"]);
    assert_eq!(preview["outcome"], "preview");
    assert!(checkout.join("half.txt").is_file());
    let expected = serde_json::json!({
        "tracked": {"count": 2, "paths": ["staged.txt", "tracked.txt"]},
        "untracked": {"count": 1, "paths": ["half.txt"]},
        "ignored": {"count": 2, "paths": ["run.log", "vendor/"]},
        "private_git": {"count": 1, "paths": ["fixer-trailers"]},
    });
    assert_eq!(preview["discarded"], expected);

    let removed = f.json(&["remove", "fixer-7", "--confirm-stopped", "--discard"]);
    assert_eq!(removed["outcome"], "removed");
    assert_eq!(removed["discarded"], expected);
    assert!(!checkout.exists());
    assert_eq!(f.charged(), 0);
    let preserved = removed["preserved_refs"][0].as_str().unwrap();
    assert_eq!(git(&f.repo, &["rev-parse", preserved]), head);
    assert_eq!(git(&f.repo, &["rev-parse", "foreman/fixer/7"]), head);

    // The stored removal record answers a repeated command.
    let again = f.json(&["remove", "fixer-7", "--confirm-stopped"]);
    assert_eq!(again["outcome"], "removed");
    assert_eq!(again["discarded"], expected);
}

#[test]
fn without_discard_local_content_still_holds_the_removal() {
    let f = Fixture::new();
    let checkout = f.start("fixer-8", &[]);
    leave_local_content(&checkout);
    f.json(&["finish", "fixer-8"]);
    f.refused(&["remove", "fixer-8", "--confirm-stopped"]);
    assert!(checkout.join("half.txt").is_file());
    assert_eq!(f.charged(), 1);
}

#[test]
fn each_outcome_is_recorded_and_lets_the_checkout_go() {
    let f = Fixture::new();
    for outcome in ["succeeded", "failed", "abandoned"] {
        let task = format!("run-{outcome}");
        let checkout = f.start(&task, &[]);
        fs::write(checkout.join("half.txt"), "half\n").unwrap();
        let finished = f.json(&["finish", &task, "--outcome", outcome]);
        assert_eq!(finished["outcome"], outcome);
        assert_eq!(finished["task_finished"], true);
        let status = f.json(&["status", "--json"]);
        let row = status["checkouts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["task"] == task.as_str())
            .unwrap()
            .clone();
        assert_eq!(row["outcome"], outcome);
        let removed = f.json(&["remove", &task, "--confirm-stopped", "--discard"]);
        assert_eq!(removed["outcome"], "removed");
        assert!(!checkout.exists());
    }
    assert_eq!(f.charged(), 0);
}

#[test]
fn a_plain_finish_records_success() {
    let f = Fixture::new();
    f.start("plain", &[]);
    assert_eq!(f.json(&["finish", "plain"])["outcome"], "succeeded");
}

#[test]
fn removal_before_finish_names_the_command_to_run() {
    let f = Fixture::new();
    let checkout = f.start("open", &[]);
    let stderr = f.refused(&["remove", "open", "--confirm-stopped", "--discard"]);
    assert!(stderr.contains("task not finished"), "{stderr}");
    assert!(stderr.contains("work finish"), "{stderr}");
    assert!(checkout.exists());
    assert_eq!(f.charged(), 1);
    let status = f.json(&["status", "--json"]);
    assert!(status["checkouts"][0].get("outcome").is_none());
}

#[test]
fn the_first_outcome_stays() {
    let f = Fixture::new();
    f.start("t", &[]);
    f.json(&["finish", "t", "--outcome", "failed"]);
    let stderr = f.refused(&["finish", "t", "--outcome", "succeeded"]);
    assert!(
        stderr.contains("finished earlier with outcome failed"),
        "{stderr}"
    );
    assert_eq!(f.json(&["finish", "t"])["outcome"], "failed");
    assert_eq!(
        f.json(&["finish", "t", "--outcome", "failed"])["outcome"],
        "failed"
    );
}

#[test]
fn commands_at_the_same_time_wait_for_each_other() {
    let f = Fixture::new();
    let tasks = ["p1", "p2", "p3", "p4"];
    let parallel = |args: &dyn Fn(&str) -> Vec<String>| {
        std::thread::scope(|scope| {
            let runs: Vec<_> = tasks
                .iter()
                .map(|task| {
                    let args = args(task);
                    let f = &f;
                    scope
                        .spawn(move || f.work(&args.iter().map(String::as_str).collect::<Vec<_>>()))
                })
                .collect();
            for run in runs {
                let output = run.join().unwrap();
                assert!(output.status.success(), "{output:?}");
            }
        })
    };
    parallel(&|task| {
        [
            "start", "--actor", "fixer", "--task", task, "--base", "main",
        ]
        .map(String::from)
        .to_vec()
    });
    assert_eq!(f.charged(), 4);
    for task in tasks {
        f.json(&["finish", task]);
    }
    parallel(&|task| {
        ["remove", task, "--confirm-stopped"]
            .map(String::from)
            .to_vec()
    });
    assert_eq!(f.charged(), 0);
}

#[test]
fn a_checkout_of_a_cloned_repository_is_removed() {
    let f = Fixture::cloned();
    let remote_head = fs::read_to_string(f.repo.join(".git/refs/remotes/origin/HEAD")).unwrap();
    assert_eq!(remote_head, "ref: refs/remotes/origin/main\n");
    let checkout = f.start("cloned-1", &["--branch", "foreman/fixer/1"]);
    f.json(&["finish", "cloned-1"]);
    let preview = f.json(&["remove", "cloned-1"]);
    assert_eq!(preview["outcome"], "preview");
    let removed = f.json(&["remove", "cloned-1", "--confirm-stopped"]);
    assert_eq!(removed["outcome"], "removed");
    assert!(!checkout.exists());
    assert_eq!(f.charged(), 0);
}

#[test]
fn caller_references_are_stored_and_returned_as_given() {
    let f = Fixture::new();
    let refs = ["urn:foreman:run:42", "session/0193-abc_d.e+f=g#h@i"];
    f.start("ref-1", &["--ref", refs[0], "--ref", refs[1]]);
    f.start("ref-2", &[]);
    let status = f.json(&["status", "--json"]);
    let rows = status["checkouts"].as_array().unwrap();
    let row = |task: &str| rows.iter().find(|r| r["task"] == task).unwrap().clone();
    assert_eq!(row("ref-1")["refs"], serde_json::json!(refs));
    assert!(row("ref-2").get("refs").is_none());

    // A repeated start reuses the checkout with the same references or with none.
    f.start("ref-1", &["--ref", refs[0], "--ref", refs[1]]);
    f.start("ref-1", &[]);
    let refused = f.refused(&[
        "start",
        "--actor",
        "fixer",
        "--task",
        "ref-1",
        "--base",
        "main",
        "--ref",
        "urn:other",
    ]);
    assert!(refused.contains("has other --ref values"), "{refused}");
    assert_eq!(f.charged(), 2);
}

#[test]
fn a_caller_reference_that_is_not_plain_text_is_refused_before_a_charge() {
    let f = Fixture::new();
    let long = "a".repeat(257);
    for value in ["", "a b", "a\nb", "é", "a;b", long.as_str()] {
        let refused = f.refused(&[
            "start", "--actor", "fixer", "--task", "bad-ref", "--base", "main", "--ref", value,
        ]);
        assert!(
            refused.contains("--ref must be 1 to 256 characters"),
            "{value:?}: {refused}"
        );
    }
    let refused = f.refused(&[
        "start", "--actor", "fixer", "--task", "bad-ref", "--base", "main", "--ref", "x", "--ref",
        "x",
    ]);
    assert!(
        refused.contains("--ref must not repeat a value"),
        "{refused}"
    );
    let mut many = vec![
        "start", "--actor", "fixer", "--task", "bad-ref", "--base", "main",
    ];
    for _ in 0..17 {
        many.extend(["--ref", "x"]);
    }
    assert!(f.refused(&many).contains("at most 16 times"));
    assert_eq!(f.charged(), 0);
}

#[test]
fn events_are_a_feed_with_a_time_that_reading_does_not_change() {
    let f = Fixture::new();
    let empty = f.json(&["events", "--json"]);
    assert_eq!(
        empty,
        serde_json::json!({"schema_version": 1, "events": [], "last": 0})
    );

    f.start("feed-1", &[]);
    f.json(&["finish", "feed-1"]);
    f.start("feed-2", &[]);
    let page = f.json(&["events", "--json"]);
    let events = page["events"].as_array().unwrap();
    let sequences: Vec<i64> = events
        .iter()
        .map(|e| e["sequence"].as_i64().unwrap())
        .collect();
    assert!(sequences.windows(2).all(|w| w[0] < w[1]), "{sequences:?}");
    assert_eq!(page["last"], *sequences.last().unwrap());
    for event in events {
        let at = event["at"].as_str().unwrap();
        assert!(
            at.len() == 24 && at.ends_with('Z') && at.as_bytes()[10] == b'T',
            "{at}"
        );
    }
    let types: Vec<&str> = events.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert!(
        types.contains(&"reserved") && types.contains(&"task_finished"),
        "{types:?}"
    );

    // Reading does not acknowledge or delete: the same read gives the same page.
    assert_eq!(f.json(&["events", "--json"]), page);
    let last = page["last"].as_i64().unwrap().to_string();
    let after = f.json(&["events", "--json", "--after", &last]);
    assert_eq!(after["events"], serde_json::json!([]));
    assert_eq!(after["last"], page["last"]);
    let first = sequences[0].to_string();
    let one = f.json(&["events", "--json", "--after", &first, "--limit", "1"]);
    assert_eq!(one["events"].as_array().unwrap().len(), 1);
    assert_eq!(one["events"][0], events[1]);
    assert_eq!(one["last"], sequences[1]);
    assert!(f.refused(&["events", "--limit", "0"]).contains("--limit"));
}

#[test]
fn status_json_gives_another_program_what_it_needs() {
    let f = Fixture::new();
    let empty = f.json(&["status", "--json"]);
    assert_eq!(empty["schema_version"], 1);
    assert_eq!(empty["checkouts"], serde_json::json!([]));
    let host = Command::new("uname").arg("-n").output().unwrap();
    let host = String::from_utf8(host.stdout).unwrap().trim().to_owned();
    assert_eq!(empty["host"], host);
    assert_eq!(empty["store"], f.base.join("store").to_str().unwrap());

    f.start(
        "st-1",
        &["--branch", "foreman/fixer/1", "--ref", "urn:foreman:run:1"],
    );
    f.json(&["finish", "st-1", "--outcome", "failed"]);
    f.start("st-2", &[]);
    let removed = f.json(&["remove", "st-1", "--confirm-stopped"]);
    assert_eq!(removed["outcome"], "removed");

    let status = f.json(&["status", "--json"]);
    let rows = status["checkouts"].as_array().unwrap();
    let row = |task: &str| rows.iter().find(|r| r["task"] == task).unwrap().clone();
    let first = row("st-1");
    assert_eq!(first["repository"], f.repo.to_str().unwrap());
    assert_eq!(first["branch"], "foreman/fixer/1");
    assert_eq!(first["base"], "main");
    assert_eq!(first["base_commit"], git(&f.repo, &["rev-parse", "main"]));
    assert_eq!(first["actor"], "fixer");
    assert!(uuid_like(first["operation"].as_str().unwrap()));
    assert_eq!(first["outcome"], "failed");
    assert_eq!(first["refs"], serde_json::json!(["urn:foreman:run:1"]));
    assert_eq!(first["state"], "retired");
    let at = |row: &Value, key: &str| row[key].as_str().unwrap().to_owned();
    let (created, finished, gone) = (
        at(&first, "created_at"),
        at(&first, "finished_at"),
        at(&first, "removed_at"),
    );
    assert!(
        created <= finished && finished <= gone,
        "{created} {finished} {gone}"
    );
    let second = row("st-2");
    assert!(second["created_at"].is_string());
    assert!(second["finished_at"].is_null() && second["removed_at"].is_null());

    let live = f.json(&["status", "--json", "--live"]);
    let tasks: Vec<&str> = live["checkouts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["task"].as_str().unwrap())
        .collect();
    assert_eq!(tasks, ["st-2"]);
    assert_eq!(live["charged"], 1);
}

fn uuid_like(value: &str) -> bool {
    value.len() == 36 && value.bytes().filter(|c| *c == b'-').count() == 4
}

/// A refusal: exit 1, the text on stderr, and one JSON line on stdout.
#[track_caller]
fn refusal(f: &Fixture, args: &[&str]) -> Value {
    let output = f.work(args);
    assert!(!output.status.success(), "{args:?}: {output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let json: Value = serde_json::from_str(&stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains(json["reason"].as_str().unwrap()),
        "{stderr}"
    );
    assert_eq!(json["outcome"], "refused");
    json
}

#[test]
fn each_refusal_prints_json_with_a_reason_code() {
    let f = Fixture::new();
    let checkout = f.start("r-1", &[]);

    let unfinished = refusal(&f, &["remove", "r-1"]);
    assert_eq!(unfinished["command"], "remove");
    assert_eq!(unfinished["reason_code"], "unfinished");
    assert_eq!(unfinished["retry"], false);
    assert!(unfinished.get("selector").is_none());

    let unknown = refusal(&f, &["remove", "no-such-task"]);
    assert_eq!(unknown["reason_code"], "not_found");
    assert!(!unknown.to_string().contains("no-such-task"), "{unknown}");
    let unknown = refusal(&f, &["finish", "no-such-task"]);
    assert_eq!(
        (unknown["command"].as_str(), unknown["reason_code"].as_str()),
        (Some("finish"), Some("not_found"))
    );

    let operation = "01937a00-0000-7000-8000-000000000001";
    let invalid = refusal(
        &f,
        &[
            "start",
            "--actor",
            "fixer",
            "--task",
            "r-2",
            "--base",
            "main",
            "--branch",
            "a..b",
            "--operation",
            operation,
        ],
    );
    assert_eq!(invalid["command"], "start");
    assert_eq!(invalid["reason_code"], "invalid_request");
    assert_eq!(invalid["operation"], operation);

    f.json(&["finish", "r-1", "--outcome", "failed"]);
    let conflict = refusal(&f, &["finish", "r-1", "--outcome", "succeeded"]);
    assert_eq!(conflict["reason_code"], "outcome_conflict");

    fs::write(checkout.join("tracked.txt"), "changed\n").unwrap();
    let dirty = refusal(&f, &["remove", "r-1"]);
    assert_eq!(dirty["reason_code"], "dirty");
    assert_eq!(dirty["retry"], false);
    assert_eq!(f.charged(), 1);
}

#[test]
fn delete_branch_removes_the_branch_and_the_preserved_ref_keeps_its_commit() {
    let f = Fixture::new();
    let checkout = f.start("db-1", &["--branch", "foreman/fixer/9"]);
    fs::write(checkout.join("work.txt"), "work\n").unwrap();
    git(&checkout, &["add", "work.txt"]);
    git(&checkout, &["commit", "-q", "-m", "work"]);
    let tip = git(&checkout, &["rev-parse", "HEAD"]);
    f.json(&["finish", "db-1"]);

    let preview = f.json(&["remove", "db-1", "--delete-branch"]);
    assert_eq!(preview["outcome"], "preview");
    assert!(preview.get("branch").is_none());
    git(
        &f.repo,
        &["rev-parse", "--verify", "refs/heads/foreman/fixer/9"],
    );

    let removed = f.json(&["remove", "db-1", "--confirm-stopped", "--delete-branch"]);
    assert_eq!(removed["outcome"], "removed");
    assert_eq!(
        removed["branch"],
        serde_json::json!({"name": "foreman/fixer/9", "deleted": true})
    );
    let branches = git(
        &f.repo,
        &["for-each-ref", "--format=%(refname)", "refs/heads"],
    );
    assert!(!branches.contains("foreman/fixer/9"), "{branches}");
    let preserved: Vec<String> = removed["preserved_refs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| git(&f.repo, &["rev-parse", r.as_str().unwrap()]))
        .collect();
    assert!(preserved.contains(&tip), "{preserved:?}");
    assert_eq!(f.charged(), 0);

    // The stored record answers a repeated command.
    let again = f.json(&["remove", "db-1", "--confirm-stopped"]);
    assert_eq!(again["branch"], removed["branch"]);
}

#[test]
fn no_preserve_adds_no_ref_only_when_each_commit_is_on_a_remote_tracking_ref() {
    let f = Fixture::new();
    let checkout = f.start("np-1", &["--branch", "foreman/fixer/5"]);
    fs::write(checkout.join("work.txt"), "work\n").unwrap();
    git(&checkout, &["add", "work.txt"]);
    git(&checkout, &["commit", "-q", "-m", "work"]);
    let tip = git(&checkout, &["rev-parse", "HEAD"]);
    f.json(&["finish", "np-1"]);

    let refused = f.refused(&["remove", "np-1", "--confirm-stopped", "--no-preserve"]);
    assert!(
        refused.contains("commits on no remote-tracking ref"),
        "{refused}"
    );
    assert!(refused.contains(&tip), "{refused}");
    assert!(checkout.exists());
    assert_eq!(f.charged(), 1);

    // As after a push: the remote-tracking refs hold the base and the tip.
    git(&f.repo, &["update-ref", "refs/remotes/origin/main", "main"]);
    git(
        &f.repo,
        &["update-ref", "refs/remotes/origin/foreman/fixer/5", &tip],
    );
    let preview = f.json(&["remove", "np-1", "--no-preserve"]);
    assert_eq!(preview["preserved_refs"], serde_json::json!([]));
    let removed = f.json(&[
        "remove",
        "np-1",
        "--confirm-stopped",
        "--no-preserve",
        "--delete-branch",
    ]);
    assert_eq!(removed["outcome"], "removed");
    assert_eq!(removed["preserved_refs"], serde_json::json!([]));
    assert_eq!(removed["branch"]["deleted"], true);
    let preserved = git(
        &f.repo,
        &["for-each-ref", "--format=%(refname)", "refs/work-preserved"],
    );
    assert_eq!(preserved, "");
    assert!(!checkout.exists());
    assert_eq!(f.charged(), 0);
    assert_eq!(
        f.json(&["remove", "np-1"])["preserved_refs"],
        serde_json::json!([])
    );
}

/// Leave branch `b` at a commit of its own, with the checkout removed.
fn branch_with_a_commit(f: &Fixture, task: &str, branch: &str) -> String {
    let checkout = f.start(task, &["--branch", branch]);
    fs::write(checkout.join("work.txt"), "work\n").unwrap();
    git(&checkout, &["add", "work.txt"]);
    git(&checkout, &["commit", "-q", "-m", "work"]);
    let tip = git(&checkout, &["rev-parse", "HEAD"]);
    f.json(&["finish", task]);
    f.json(&["remove", task, "--confirm-stopped"]);
    tip
}

#[test]
fn reset_branch_sets_an_existing_branch_to_the_base() {
    let f = Fixture::new();
    let old = branch_with_a_commit(&f, "fix-1", "foreman/fixer/1");

    // The commit is only on the local branch: a reset would drop it.
    let refused = f.refused(&[
        "start",
        "--actor",
        "fixer",
        "--task",
        "fix-1b",
        "--base",
        "main",
        "--branch",
        "foreman/fixer/1",
        "--reset-branch",
    ]);
    assert!(
        refused.contains("--reset-branch would drop commits"),
        "{refused}"
    );
    assert!(refused.contains(&old), "{refused}");
    assert_eq!(f.charged(), 0);

    // A newer pushed tip holds the old one, as for a fixer's second attempt.
    git(
        &f.repo,
        &["update-ref", "refs/remotes/origin/foreman/fixer/1", &old],
    );
    git(&f.repo, &["switch", "-q", "--detach", &old]);
    git(&f.repo, &["commit", "-q", "--allow-empty", "-m", "pushed"]);
    let pushed = git(&f.repo, &["rev-parse", "HEAD"]);
    git(&f.repo, &["switch", "-q", "main"]);
    git(
        &f.repo,
        &["update-ref", "refs/remotes/origin/foreman/fixer/1", &pushed],
    );
    let started = f.json(&[
        "start",
        "--actor",
        "fixer",
        "--task",
        "fix-1b",
        "--branch",
        "foreman/fixer/1",
        "--reset-branch",
        "--base",
        "refs/remotes/origin/foreman/fixer/1",
    ]);
    let checkout = PathBuf::from(started["destination"].as_str().unwrap());
    assert_eq!(git(&checkout, &["rev-parse", "HEAD"]), pushed);
    assert_eq!(git(&f.repo, &["rev-parse", "foreman/fixer/1"]), pushed);
}

#[test]
fn reset_branch_creates_a_missing_branch_and_excludes_reuse_branch() {
    let f = Fixture::new();
    let checkout = f.start("fix-2", &["--branch", "foreman/fixer/2", "--reset-branch"]);
    assert_eq!(
        git(&checkout, &["rev-parse", "HEAD"]),
        git(&f.repo, &["rev-parse", "main"])
    );
    let refused = f.refused(&[
        "start",
        "--actor",
        "fixer",
        "--task",
        "fix-3",
        "--base",
        "main",
        "--reset-branch",
        "--reuse-branch",
    ]);
    assert!(refused.contains("cannot be used with"), "{refused}");
}
