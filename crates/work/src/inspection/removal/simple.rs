//! Removal on macOS. `git worktree remove` without force refuses modified and
//! untracked files, so Git's own check replaces the retained inspection. Git
//! deletes ignored files silently, so the preview lists them first. With
//! `--discard` (on Linux and macOS) the caller accepts the loss of local
//! content: Work records what it deletes, then Git removes with `--force`.
//! With `--delete-ignored` on Linux the caller says that ignored files are not
//! work: removal takes this path, checks the private Git folder as the Linux
//! inspection does, and lists the commits that only the private reflog names.
//! A removal that Git stopped half way, and a removed checkout whose folder is
//! on disk again, go to `leftover`.
use super::*;
use crate::removal_journal::{Discarded, Listed};

const SHOWN_PATHS: usize = 10;
// A removal killed part way leaves a half-deleted checkout, so allow a large tree.
const GIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
const GIT_OUTPUT: usize = 16 * 1024 * 1024;

use crate::{allocate::Allocation, git::GitInvocation as Invocation};

// The inspection runner cannot reap on Darwin: killpg on a group whose leader
// has exited fails with EPERM. Use the bounded runner that start and finish use.
// A run in a folder gets the parent of the folder in GIT_CEILING_DIRECTORIES:
// Git then fails in a folder with no `.git` of its own, and never answers for
// a repository above it.
fn run_with(
    invocation: &Invocation,
    cwd: Option<&Path>,
    name: &str,
    args: &[&str],
    environment: impl FnOnce(&mut std::process::Command),
) -> Result<std::process::Output> {
    let binding = invocation
        .binding()
        .map_err(|_| "selected Git unavailable; capacity held")?;
    let command = binding
        .command(std::iter::empty::<&str>(), |command| {
            git_profile(command, cwd);
            if let Some(ceiling) = cwd.and_then(Path::parent) {
                command.env("GIT_CEILING_DIRECTORIES", ceiling);
            }
            environment(command);
            command.args(args);
        })
        .map_err(|_| "selected Git changed; capacity held")?;
    let unknown = "Git outcome unknown; capacity held";
    command
        .dispatch(|command| crate::bounded_process::output(command, GIT_TIMEOUT, GIT_OUTPUT))
        .map_err(|_| unknown)?
        .map_err(|reason| {
            if reason.starts_with("Git runtime limit") {
                format!("{name} timed out; capacity held")
            } else if reason.starts_with("Git capture limit") {
                format!("{name} output exceeds the limit; capacity held")
            } else {
                unknown.into()
            }
        })
}
pub(super) fn run(
    invocation: &Invocation,
    cwd: Option<&Path>,
    name: &str,
    args: &[&str],
) -> Result<std::process::Output> {
    run_with(invocation, cwd, name, args, |_| {})
}
pub(super) fn success(
    invocation: &Invocation,
    cwd: Option<&Path>,
    name: &str,
    args: &[&str],
) -> Result<Vec<u8>> {
    let output = run(invocation, cwd, name, args)?;
    if !output.status.success() {
        return Err(crate::git::failure_reason(
            &format!("{name} failed"),
            &output.stderr,
        ));
    }
    Ok(output.stdout)
}
// Work runs Git without the user's global config, but files that the user's
// global excludes name (such as Finder's .DS_Store) are ignored files to the
// user. Both the dirty check and the removal treat them as ignored.
pub(super) fn excludes(invocation: &Invocation) -> Result<Vec<String>> {
    let variable = |name| std::env::var_os(name).filter(|v| !v.is_empty());
    let (Some(home), xdg) = (variable("HOME"), variable("XDG_CONFIG_HOME")) else {
        return Ok(Vec::new());
    };
    let output = run_with(
        invocation,
        None,
        "git config",
        &["config", "--global", "--get", "--path", "core.excludesFile"],
        |command| {
            command.env_remove("GIT_CONFIG_GLOBAL").env("HOME", &home);
            if let Some(xdg) = &xdg {
                command.env("XDG_CONFIG_HOME", xdg);
            }
        },
    )?;
    let path = match output.status.code() {
        Some(0) => PathBuf::from(std::ffi::OsStr::from_bytes(
            output.stdout.strip_suffix(b"\n").unwrap_or(&output.stdout),
        )),
        Some(1) => xdg
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(home).join(".config"))
            .join("git/ignore"),
        _ => {
            return Err(crate::git::failure_reason(
                "git config core.excludesFile failed",
                &output.stderr,
            ));
        }
    };
    let usable = path.is_absolute() && std::fs::metadata(&path).is_ok_and(|m| m.is_file());
    Ok(match path.to_str() {
        Some(path) if usable => vec!["-c".into(), format!("core.excludesFile={path}")],
        _ => Vec::new(),
    })
}
fn with<'a>(config: &'a [String], args: &[&'a str]) -> Vec<&'a str> {
    config
        .iter()
        .map(String::as_str)
        .chain(args.iter().copied())
        .collect()
}

fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}
pub(super) fn listed(paths: &[String]) -> String {
    let mut text = paths[..paths.len().min(SHOWN_PATHS)].join(", ");
    if paths.len() > SHOWN_PATHS {
        text.push_str(&format!(" and {} more", paths.len() - SHOWN_PATHS));
    }
    text
}
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Tracked,
    Untracked,
    Ignored,
}
/// Local content in `git status` order. A wholly untracked or ignored directory
/// is one entry that ends in `/`.
pub(super) fn content(
    invocation: &Invocation,
    a: &Allocation,
    excludes: &[String],
) -> Result<Vec<(Kind, String)>> {
    let output = success(
        invocation,
        Some(&a.destination),
        "git status",
        &with(
            excludes,
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=normal",
                "--ignored=traditional",
            ],
        ),
    )?;
    let mut entries = Vec::new();
    let mut fields = output.split(|c| *c == 0).filter(|f| !f.is_empty());
    while let Some(field) = fields.next() {
        if field.len() < 4 || field[2] != b' ' {
            return Err("unexpected git status output".into());
        }
        let (code, path) = (&field[..2], printable(&field[3..]));
        let kind = match code {
            b"!!" => Kind::Ignored,
            b"??" => Kind::Untracked,
            _ => Kind::Tracked,
        };
        // A rename or copy entry is followed by its source path.
        if code.iter().any(|c| matches!(c, b'R' | b'C')) {
            fields.next();
        }
        entries.push((kind, path));
    }
    Ok(entries)
}
/// Refuses modified and untracked files; returns the ignored files.
pub(super) fn clean(
    invocation: &Invocation,
    a: &Allocation,
    excludes: &[String],
) -> Result<Vec<String>> {
    let (mut held, mut ignored) = (Vec::new(), Vec::new());
    for (kind, path) in content(invocation, a, excludes)? {
        if kind == Kind::Ignored {
            ignored.push(path);
        } else {
            held.push(path);
        }
    }
    if !held.is_empty() {
        return Err(format!(
            "checkout has modified or untracked files: {}; commit, stash or delete them, then run the same command again; capacity held",
            listed(&held)
        ));
    }
    Ok(ignored)
}
/// Everything that removal with `--force` deletes and no commit holds: the
/// content, and files of the caller in the private Git folder.
fn discarded(invocation: &Invocation, a: &Allocation, excludes: &[String]) -> Result<Discarded> {
    let entries = content(invocation, a, excludes)?;
    let of = |kind| {
        Listed::new(
            entries
                .iter()
                .filter(|(k, _)| *k == kind)
                .map(|(_, path)| path.clone())
                .collect(),
        )
    };
    let mut private = Vec::new();
    let dir = &identity(a)?.private_git_dir;
    let folder =
        std::fs::read_dir(dir).map_err(|e| format!("private Git folder: {e}; capacity held"))?;
    for entry in folder {
        let name = entry
            .map_err(|e| format!("private Git folder: {e}; capacity held"))?
            .file_name();
        if !accepted_private(name.as_bytes(), || empty_file(&dir.join(&name)))? {
            private.push(printable(name.as_bytes()));
        }
    }
    Ok(Discarded {
        tracked: of(Kind::Tracked),
        untracked: of(Kind::Untracked),
        ignored: of(Kind::Ignored),
        private_git: Listed::new(private),
    })
}
/// What this removal deletes or loses beside the preserved commits.
#[derive(Default)]
struct Observed {
    ignored: Vec<String>,
    /// With `--delete-ignored`: the commits that only the private reflog or
    /// ORIG_HEAD name.
    unpreserved: Vec<String>,
    discarded: Option<Discarded>,
}
/// The content check of this removal: Git's refusal, or the caller's discard.
/// With `delete_ignored`, a file of the private Git folder that removal does
/// not accept refuses too.
fn observe(
    invocation: &Invocation,
    a: &Allocation,
    excludes: &[String],
    discard: bool,
    delete_ignored: bool,
) -> Result<Observed> {
    if discard {
        return Ok(Observed {
            discarded: Some(discarded(invocation, a, excludes)?),
            ..Observed::default()
        });
    }
    let ignored = clean(invocation, a, excludes)?;
    if delete_ignored {
        let private = &identity(a)?.private_git_dir;
        if let Some(name) = private_artifact(private)? {
            return Err(unsupported_private(private, name.as_bytes()));
        }
    }
    Ok(Observed {
        ignored,
        ..Observed::default()
    })
}
/// With `delete_ignored`: the commits that only the private reflog or
/// ORIG_HEAD name, which Git deletes with the private Git folder.
fn unpreserved(
    invocation: &Invocation,
    a: &Allocation,
    roots: &[String],
    delete_ignored: bool,
) -> Result<Vec<String>> {
    if !delete_ignored {
        return Ok(Vec::new());
    }
    let identity = identity(a)?;
    let common = identity
        .common_git_dir
        .to_str()
        .ok_or("unsupported common path")?;
    lost(invocation, &identity.private_git_dir, common, roots)
}
pub(super) fn object_id(text: &str) -> Result<String> {
    if !matches!(text.len(), 40 | 64)
        || !text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid Git object id".into());
    }
    Ok(text.to_owned())
}
/// HEAD plus the commits that per-worktree refs name, which removal deletes with
/// the checkout's private administration. A tag is peeled to its commit; a ref
/// that names no commit refuses. Sorted and unique.
pub(super) fn roots(invocation: &Invocation, a: &Allocation) -> Result<Vec<String>> {
    let cwd = Some(a.destination.as_path());
    let head = success(
        invocation,
        cwd,
        "git rev-parse HEAD",
        &["rev-parse", "--verify", "HEAD"],
    )?;
    let head = String::from_utf8(head).map_err(|_| "invalid HEAD")?;
    let mut roots = vec![object_id(head.strip_suffix('\n').ok_or("invalid HEAD")?)?];
    let refs = success(
        invocation,
        cwd,
        "git for-each-ref",
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/worktree",
            "refs/bisect",
        ],
    )?;
    let refs = String::from_utf8(refs).map_err(|_| "invalid per-worktree refs")?;
    for name in refs.lines() {
        let peeled = format!("{name}^{{commit}}");
        let output = run(
            invocation,
            cwd,
            "git rev-parse",
            &["rev-parse", "-q", "--verify", "--end-of-options", &peeled],
        )?;
        let oid = String::from_utf8(output.stdout).unwrap_or_default();
        match oid.strip_suffix('\n') {
            Some(oid) if output.status.success() => roots.push(object_id(oid)?),
            _ => {
                return Err(format!(
                    "per-worktree ref {name} names no commit, and removal deletes it; delete or move it, then run the same command again; capacity held"
                ));
            }
        }
    }
    roots.sort();
    roots.dedup();
    Ok(roots)
}
/// The stored record is fixed, so a commit that is named now but not preserved
/// must be on a branch before Git deletes the checkout.
fn on_branches(invocation: &Invocation, a: &Allocation, preserved: &[String]) -> Result<()> {
    let mut loose = Vec::new();
    for oid in roots(invocation, a)? {
        if preserved.contains(&oid) {
            continue;
        }
        let holder = success(
            invocation,
            Some(&a.destination),
            "git for-each-ref",
            &[
                "for-each-ref",
                "--count=1",
                "--contains",
                &oid,
                "refs/heads",
            ],
        )?;
        if holder.is_empty() {
            loose.push(oid[..12].to_owned());
        }
    }
    if !loose.is_empty() {
        return Err(format!(
            "commits made since the interrupted removal are on no branch: {}; put them on a branch, then run the same command again; capacity held",
            listed(&loose)
        ));
    }
    Ok(())
}
fn preview(a: &Allocation, roots: &[String], observed: Observed, delete_ignored: bool) -> Report {
    let mut preview = report(a.checkout, a.destination.clone(), roots, false);
    if observed.discarded.is_some() {
        preview.next_action = "removal deletes the local content counted in discarded; stop all agents and editors, then repeat with --confirm-stopped --discard";
    } else if delete_ignored {
        preview.next_action = "removal deletes the ignored files listed in ignored_files and loses the commits in unpreserved_commits; stop all agents and editors, then repeat with --confirm-stopped --delete-ignored";
    } else if !observed.ignored.is_empty() {
        preview.next_action = "removal deletes the ignored files listed; stop all agents and editors, then repeat with --confirm-stopped";
    }
    preview.ignored_files = observed.ignored;
    preview.unpreserved_commits = observed.unpreserved;
    preview.discarded = observed.discarded;
    preview
}
/// The report of a removal; with `--delete-ignored` it names what this run saw
/// Git delete.
fn removed(
    a: &Allocation,
    record: &Record,
    branch: Option<BranchResult>,
    observed: Observed,
) -> Report {
    let mut removed = report(a.checkout, a.destination.clone(), preserved(record), true);
    removed.discarded = record.discarded.clone();
    removed.branch = branch;
    if record.delete_ignored {
        removed.ignored_files = observed.ignored;
        removed.unpreserved_commits = observed.unpreserved;
    }
    removed
}
/// With `--no-preserve`: each commit to keep must be on a remote-tracking ref.
/// The refusal names up to ten that are not.
pub(super) fn on_remotes(invocation: &Invocation, a: &Allocation, roots: &[String]) -> Result<()> {
    let common = identity(a)?
        .common_git_dir
        .to_str()
        .ok_or("unsupported common path")?
        .to_owned();
    let mut args = vec!["--git-dir", common.as_str(), "rev-list", "--max-count=11"];
    args.extend(roots.iter().map(String::as_str));
    args.extend(["--not", "--remotes"]);
    let output = success(invocation, None, "git rev-list", &args)?;
    let missing: Vec<&str> = std::str::from_utf8(&output)
        .map_err(|_| "invalid Git object id")?
        .split_whitespace()
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "--no-preserve refused: commits on no remote-tracking ref: {}{}; push them, or remove without --no-preserve; capacity held",
        missing.iter().take(10).copied().collect::<Vec<_>>().join(", "),
        if missing.len() > 10 { ", ..." } else { "" }
    ))
}
const BRANCH_KEPT: &str =
    "the branch tip is a commit that removal did not preserve and no remote-tracking ref holds; the branch stays";
/// With `--delete-branch`, after Git removed the checkout: delete the branch
/// when removal preserved its tip, or when a preserved commit or a
/// remote-tracking ref holds the tip. `update-ref -d` names that tip, so a
/// branch that moves meanwhile stays. With `delete` false, only report.
pub(super) fn delete_branch(
    invocation: &Invocation,
    a: &Allocation,
    record: &Record,
    delete: bool,
) -> Result<Option<BranchResult>> {
    delete_requested(invocation, a, record, record.delete_branch.clone(), delete)
}
/// `delete_branch` for the branch `requested`, which the record need not name.
fn delete_requested(
    invocation: &Invocation,
    a: &Allocation,
    record: &Record,
    requested: Option<String>,
    delete: bool,
) -> Result<Option<BranchResult>> {
    let Some(name) = requested else {
        return Ok(None);
    };
    let common = identity(a)?
        .common_git_dir
        .to_str()
        .ok_or("unsupported common path")?;
    branch_in(invocation, common, name, preserved(record), delete).map(Some)
}
/// The rule of `delete_branch` for the branch `name` of the repository of the
/// common Git directory `common`, whose tip `preserved` commits can hold.
pub(super) fn branch_in(
    invocation: &Invocation,
    common: &str,
    name: String,
    preserved: &[String],
    delete: bool,
) -> Result<BranchResult> {
    let reference = format!("refs/heads/{name}");
    let found = run(
        invocation,
        None,
        "git show-ref",
        &[
            "--git-dir",
            common,
            "show-ref",
            "--verify",
            "--hash",
            &reference,
        ],
    )?;
    if !found.status.success() {
        return Ok(BranchResult {
            name,
            deleted: true,
            reason: None,
        });
    }
    if !delete {
        return Ok(BranchResult {
            name,
            deleted: false,
            reason: Some(BRANCH_KEPT),
        });
    }
    let tip = object_id(
        std::str::from_utf8(&found.stdout)
            .map_err(|_| "invalid Git object id")?
            .trim_end(),
    )?;
    let mut args = vec![
        "--git-dir",
        common,
        "rev-list",
        "--max-count=1",
        tip.as_str(),
        "--not",
        "--remotes",
    ];
    args.extend(preserved.iter().map(String::as_str));
    if !success(invocation, None, "git rev-list", &args)?.is_empty() {
        return Ok(BranchResult {
            name,
            deleted: false,
            reason: Some(BRANCH_KEPT),
        });
    }
    success(
        invocation,
        None,
        "git update-ref",
        &["--git-dir", common, "update-ref", "-d", &reference, &tip],
    )?;
    Ok(BranchResult {
        name,
        deleted: true,
        reason: None,
    })
}
pub(super) fn present(a: &Allocation) -> Result<bool> {
    match std::fs::symlink_metadata(&a.destination) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("checkout path: {e}")),
    }
}
/// One create-only ref for the checkout's last commit; an existing equal ref is kept.
pub(super) fn preserve_head(
    invocation: &Invocation,
    a: &Allocation,
    roots: &[String],
) -> Result<()> {
    for (reference, root) in references(a.checkout, roots).iter().zip(roots) {
        let cwd = Some(a.destination.as_path());
        let found = run(
            invocation,
            cwd,
            "git show-ref",
            &["show-ref", "--verify", "--hash", reference],
        )?;
        if found.status.success() {
            if found.stdout != format!("{root}\n").as_bytes() {
                return Err("recovery ref collision".into());
            }
            continue;
        }
        success(
            invocation,
            cwd,
            "git update-ref",
            &[
                "-c",
                "core.logAllRefUpdates=false",
                "update-ref",
                "--no-deref",
                reference,
                root,
                &"0".repeat(root.len()),
            ],
        )?;
    }
    Ok(())
}
pub(super) fn registered(invocation: &Invocation, a: &Allocation) -> Result<bool> {
    let common = identity(a)?
        .common_git_dir
        .to_str()
        .ok_or("unsupported common path")?;
    registered_in(invocation, common, &a.destination)
}
/// Whether the repository of the common Git directory lists a worktree at `destination`.
pub(super) fn registered_in(
    invocation: &Invocation,
    common: &str,
    destination: &Path,
) -> Result<bool> {
    let listing = success(
        invocation,
        None,
        "git worktree list",
        &["--git-dir", common, "worktree", "list", "--porcelain", "-z"],
    )?;
    let mut target = b"worktree ".to_vec();
    target.extend(destination.as_os_str().as_bytes());
    Ok(listing.split(|c| *c == 0).any(|field| field == target))
}
fn gone(invocation: &Invocation, a: &Allocation) -> Result<()> {
    if present(a)? {
        return Err("checkout directory still present; capacity held".into());
    }
    if registered(invocation, a)? {
        return Err("checkout still registered in Git; capacity held".into());
    }
    Ok(())
}
pub(super) fn remove(
    invocation: &Invocation,
    a: &Allocation,
    excludes: &[String],
    force: bool,
) -> Result<()> {
    let common = identity(a)?
        .common_git_dir
        .to_str()
        .ok_or("unsupported common path")?;
    let destination = a.destination.to_str().ok_or("unsupported checkout path")?;
    // Git's own check runs `git status` with the repository's untracked-file
    // setting; `no` would let it delete untracked files. One `--force` deletes
    // local content; a locked worktree still refuses.
    let mut args = vec![
        "-c",
        "status.showUntrackedFiles=normal",
        "--git-dir",
        common,
        "worktree",
        "remove",
    ];
    if force {
        args.push("--force");
    }
    args.extend(["--", destination]);
    let output = run(
        invocation,
        None,
        "git worktree remove",
        &with(excludes, &args),
    )?;
    if !output.status.success() {
        let reason = crate::git::failure_reason("git worktree remove refused", &output.stderr);
        return Err(format!(
            "{}; fix the cause, then run the same command again; capacity held",
            reason.strip_suffix([';', ',']).unwrap_or(&reason)
        ));
    }
    Ok(())
}
/// Records the removal of an interrupted one whose folder and registration
/// are gone, as Git would have, and deletes the branch `requested` with the
/// rule of `delete_branch`.
pub(super) fn reconcile(
    invocation: &Invocation,
    store: &mut Store,
    guard: &crate::checkout_guard::CheckoutGuard,
    a: &Allocation,
    h: &journal::History,
    requested: Option<String>,
) -> Result<Option<BranchResult>> {
    let mut b = Budget::with_git(invocation);
    publish(
        store,
        guard,
        a,
        h.operation,
        &h.record,
        "native_succeeded",
        None,
        &mut b,
    )?;
    let branch = delete_requested(invocation, a, &h.record, requested, true)?;
    publish(
        store,
        guard,
        a,
        h.operation,
        &h.record,
        "removed",
        None,
        &mut b,
    )?;
    Ok(branch)
}
pub(crate) fn command(
    invocation: &Invocation,
    config: &Config,
    checkout: Uuid,
    options: Options,
) -> Result<Report> {
    let Options {
        confirmed,
        discard,
        delete_branch,
        no_preserve,
        delete_ignored,
    } = options;
    // On macOS ignored files go without the option, and --discard deletes them.
    let delete_ignored = delete_ignored && !discard && cfg!(not(target_os = "macos"));
    invocation
        .configure(config.git_path.clone())
        .map_err(|_| "Git selector changed")?;
    let mut store = unlocked(Store::open_existing_registered_mut(
        config
            .trusted_registry
            .as_deref()
            .ok_or("missing registry")?,
        config.store_dir.as_deref().ok_or("missing store")?,
        &config.roots,
    ))?;
    let guard = unlocked(crate::checkout_guard::CheckoutGuard::exclusive(
        &store, checkout,
    ))?;
    if let Some(held) = held_start::held(&store, checkout)? {
        return held_start::command(invocation, &mut store, &guard, held, options);
    }
    let allocation = completion(&store, checkout)?;
    let a = &allocation;
    let mut common = unlocked_common(AllocationCommonLock::acquire(
        &store,
        &identity(a)?.common_git_dir,
    ))?;
    let excludes = excludes(invocation)?;
    // The budget's deadline covers only record and publish, never a Git run.
    let (operation, record, observed) = match history(&store, checkout)? {
        None => {
            if present(a)? {
                own_checkout(invocation, a)?;
            }
            let mut observed = observe(invocation, a, &excludes, discard, delete_ignored)?;
            let roots = roots(invocation, a)?;
            observed.unpreserved = unpreserved(invocation, a, &roots, delete_ignored)?;
            if no_preserve {
                on_remotes(invocation, a, &roots)?;
            }
            if !confirmed {
                let shown: &[String] = if no_preserve { &[] } else { &roots };
                return Ok(preview(a, shown, observed, delete_ignored));
            }
            let mut b = Budget::with_git(invocation);
            let mut record = record(&store, a, roots, &mut b)?;
            record.discarded = observed.discarded.take();
            record.delete_branch = delete_branch.then(|| a.request.branch.clone()).flatten();
            record.no_preserve = no_preserve;
            record.delete_ignored = delete_ignored;
            if no_preserve {
                on_remotes(invocation, a, &record.roots)?;
            } else {
                preserve_head(invocation, a, &record.roots)?;
            }
            checked(common.revalidate(&store))?;
            checked(guard.revalidate(&store))?;
            let operation = Uuid::now_v7();
            publish(
                &mut store, &guard, a, operation, &record, "intent", None, &mut b,
            )?;
            (operation, record, observed)
        }
        Some(h) if h.phase == "intent" => match (present(a)?, registered(invocation, a)?) {
            (false, false) => {
                if !confirmed {
                    return Err(
                        "Git removed the checkout; repeat with --confirm-stopped to release the capacity"
                            .into(),
                    );
                }
                checked(common.revalidate(&store))?;
                checked(guard.revalidate(&store))?;
                let requested = h.record.delete_branch.clone();
                let branch = reconcile(invocation, &mut store, &guard, a, &h, requested)?;
                return Ok(removed(a, &h.record, branch, Observed::default()));
            }
            (true, false) => {
                // Git stopped half way: it deleted the registration and left
                // the folder, which work deletes when it is the folder of the
                // record.
                return leftover::half_way(
                    invocation,
                    (&mut store, &guard, &mut common),
                    a,
                    &h,
                    confirmed,
                    || gone(invocation, a),
                );
            }
            (true, true) => {
                for (given, recorded, option) in [
                    (discard, h.record.discarded.is_some(), "--discard"),
                    (
                        delete_branch,
                        h.record.delete_branch.is_some(),
                        "--delete-branch",
                    ),
                    (no_preserve, h.record.no_preserve, "--no-preserve"),
                    (delete_ignored, h.record.delete_ignored, "--delete-ignored"),
                ] {
                    if given != recorded {
                        return Err(format!(
                            "the interrupted removal was recorded {} {option}; repeat it with the same options; capacity held",
                            if given { "without" } else { "with" }
                        ));
                    }
                }
                own_checkout(invocation, a)?;
                let mut observed = observe(invocation, a, &excludes, discard, delete_ignored)?;
                on_branches(invocation, a, &h.record.roots)?;
                observed.unpreserved = unpreserved(invocation, a, &h.record.roots, delete_ignored)?;
                if !confirmed {
                    return Ok(preview(a, preserved(&h.record), observed, delete_ignored));
                }
                let roots = h.record.roots.clone();
                let mut fresh = record(&store, a, roots, &mut Budget::with_git(invocation))?;
                fresh.discarded = h.record.discarded.clone();
                fresh.delete_branch = h.record.delete_branch.clone();
                fresh.no_preserve = h.record.no_preserve;
                fresh.delete_ignored = h.record.delete_ignored;
                // The folders of the record, whose device a reboot can change.
                for (now, recorded) in [
                    (&mut fresh.common, h.record.common),
                    (&mut fresh.parent, h.record.parent),
                    (&mut fresh.private_parent, h.record.private_parent),
                ] {
                    if same_folder(a, &h.record, recorded, *now)? {
                        *now = recorded;
                    }
                }
                if fresh != h.record {
                    return Err("checkout changed since the interrupted removal; capacity held; correct it by hand".into());
                }
                if h.record.no_preserve {
                    on_remotes(invocation, a, &h.record.roots)?;
                } else {
                    preserve_head(invocation, a, &h.record.roots)?;
                }
                (h.operation, h.record, observed)
            }
            _ => {
                return Err("checkout directory and Git registration disagree after an interrupted removal; capacity held; correct it by hand".into());
            }
        },
        Some(h) if h.phase == "removed" && present(a)? => {
            return leftover::retired(invocation, a, &h, confirmed);
        }
        Some(h) => {
            gone(invocation, a)?;
            checked(common.revalidate(&store))?;
            checked(guard.revalidate(&store))?;
            let mut b = Budget::with_git(invocation);
            let finishing = h.phase == "native_succeeded";
            if finishing && !confirmed {
                return Err(
                    "native removal recorded; repeat with --confirm-stopped to reconcile capacity"
                        .into(),
                );
            }
            let branch = self::delete_branch(invocation, a, &h.record, finishing)?;
            if finishing {
                publish(
                    &mut store,
                    &guard,
                    a,
                    h.operation,
                    &h.record,
                    "removed",
                    None,
                    &mut b,
                )?;
            }
            return Ok(removed(a, &h.record, branch, Observed::default()));
        }
    };
    #[cfg(test)]
    super::tests::boundary("after_intent")?;
    checked(common.revalidate(&store))?;
    checked(guard.revalidate(&store))?;
    let made_writable = writable::make_writable(&a.destination)?;
    remove(invocation, a, &excludes, record.discarded.is_some())?;
    #[cfg(test)]
    super::tests::boundary("after_native")?;
    gone(invocation, a)?;
    let mut b = Budget::with_git(invocation);
    publish(
        &mut store,
        &guard,
        a,
        operation,
        &record,
        "native_succeeded",
        None,
        &mut b,
    )?;
    #[cfg(test)]
    super::tests::boundary("after_result")?;
    checked(common.revalidate(&store))?;
    let branch = self::delete_branch(invocation, a, &record, true)?;
    publish(
        &mut store, &guard, a, operation, &record, "removed", None, &mut b,
    )?;
    Ok(Report {
        made_writable,
        ..removed(a, &record, branch, observed)
    })
}
