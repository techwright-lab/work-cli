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
        let owned = tempfile::tempdir().unwrap();
        let base = owned.path().canonicalize().unwrap();
        let (repo, root) = (base.join("repo"), base.join("root"));
        fs::create_dir_all(base.join("home")).unwrap();
        fs::create_dir(&repo).unwrap();
        fs::create_dir(&root).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        fs::write(repo.join(".gitignore"), "*.log\nvendor/\n").unwrap();
        fs::write(repo.join("tracked.txt"), "tracked\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "initial"]);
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
