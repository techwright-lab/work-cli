//! The end of a held checkout. A start that fails after it charged its
//! checkout leaves the allocation held, because Work does not know what Git
//! did. The outcome is known again when the history shows that the checkout
//! never became ready (no caller and no writer had it), and a fresh observation
//! shows that nothing of it is left to keep: its folder and its Git
//! registration are gone, or its folder holds no work (see `unused`), and Git
//! removes it, or its folder is empty and Git does not list it (see `empty`),
//! and Work removes it with `rmdir`. Then the operator's confirmation that
//! writers stopped ends the charge.
//!
//! A checkout that was ready, and that a later start held, can have had a
//! caller or a writer. Its history has readiness and nothing beside it. Its
//! folder is gone, or the preview shows what the release keeps and loses (see
//! `used`): Work keeps HEAD and each per-worktree ref in a preserved ref, and
//! Git, without force, deletes the folder with its ignored files and the
//! private Git folder with its reflog. Work deletes nothing else here, and the
//! allocation record and its events stay.
//!
//! With `--delete-branch`, the branch of the held checkout goes after the
//! release with the rule of `simple::delete_branch`; a branch that another
//! worktree has checked out stays (see `checked_out`).
use super::*;
use crate::allocate::Allocation;

const STAGE: &str = "released";
const REASON: &str = "held start released: never ready, checkout and Git registration gone, operator confirmed that writers stopped";
const REASON_REMOVED: &str = "held start released: never ready, its checkout held no work and Git removed it, operator confirmed that writers stopped";
const REASON_EMPTY: &str = "held start released: never ready, its folder was empty and Git did not list it, Work removed the folder, operator confirmed that writers stopped";
const REASON_READY: &str = "held checkout released: ready once, checkout and Git registration gone, operator confirmed that writers stopped";
const REASON_READY_REMOVED: &str = "held checkout released: ready once, its checkout had no modified or untracked file, Work preserved its HEAD and Git removed it, operator confirmed that writers stopped";
const LEFT: &str = "Work does not know what Git wrote there; inspect it, keep what you need, remove the folder and its Git registration (git worktree remove --force --force PATH), then run the same command again; capacity held";

/// The allocation of the checkout and its charged common Git directory, when
/// the allocation itself is held. Each other checkout takes ordinary removal.
pub(super) fn held(store: &Store, checkout: Uuid) -> Result<Option<(Allocation, String)>> {
    let _phase = store.sql_phase();
    let row = store.conn.query_row(
        "SELECT a.record,c.state,c.ready,c.repository FROM allocations a JOIN checkouts c ON c.id=a.checkout WHERE a.checkout=?1",
        [checkout.to_string()],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, bool>(2)?,
                r.get::<_, String>(3)?,
            ))
        },
    );
    let (record, state, ready, common) = match row {
        Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
        other => checked(other)?,
    };
    let a: Allocation = checked(serde_json::from_str(&record))?;
    if a.checkout != checkout || a.stage != "held" || ready {
        return Ok(None);
    }
    Ok(matches!(state.as_str(), "held" | "retired").then_some((a, common)))
}

#[derive(Clone, Copy, PartialEq)]
enum History {
    /// A start that failed before the checkout became ready.
    FailedStart,
    /// A checkout that became ready, then a later start held it.
    ReadyOnce,
    Released,
}
/// What the release found at the destination of the held checkout.
#[derive(Clone, Copy, PartialEq)]
enum Folder {
    /// The folder and the Git registration are gone.
    Gone,
    /// The checkout of the record (see `own_checkout`).
    Checkout,
    /// An empty folder that Git does not list (see `empty`).
    Empty,
}
/// The tables of a lifecycle beside the start: a row in any of them means a
/// caller, a writer or another operation had the checkout.
const LIFECYCLE: [&str; 10] = [
    "task_finishes",
    "writers",
    "run_groups",
    "adopted_groups",
    "capture_runs",
    "capture_requirements",
    "attribution_gaps",
    "gap_qualifications",
    "gap_eligibility",
    "retirement_intents",
];
/// Only a reservation, the stages of a start, readiness and the heads that
/// starts observed, then the hold. Any other event or lifecycle row is named
/// in the refusal.
fn history(conn: &rusqlite::Connection, checkout: Uuid) -> Result<History> {
    let other = |what: String| {
        format!("the held checkout has lifecycle history beside its start and readiness: {what}; a caller or a writer can have used it; capacity held; inspect it and ask for recovery guidance")
    };
    for table in LIFECYCLE {
        let found: bool = checked(conn.query_row(
            &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE checkout=?1)"),
            [checkout.to_string()],
            |r| r.get(0),
        ))?;
        if found {
            return Err(other(format!("a row in {table}")));
        }
    }
    let mut query = checked(conn.prepare(
        "SELECT json_extract(payload,'$.type'),json_extract(payload,'$.stage') FROM outbox WHERE json_extract(payload,'$.checkout')=?1 ORDER BY sequence",
    ))?;
    let mut rows = checked(query.query([checkout.to_string()]))?;
    let (mut held, mut ready, mut released) = (false, false, false);
    while let Some(row) = checked(rows.next())? {
        let kind: Option<String> = checked(row.get(0))?;
        let stage: Option<String> = checked(row.get(1))?;
        match (kind.as_deref(), stage.as_deref()) {
            _ if released => {
                return Err(other(format!(
                    "the event {} after the release",
                    kind.as_deref().unwrap_or("(none)")
                )))
            }
            (Some("reserved") | Some("head_advanced"), None)
            | (Some("allocation_stage"), Some("reserved" | "creating" | "created")) => {}
            (Some("allocation_stage"), Some("ready")) => ready = true,
            (Some("allocation_stage"), Some("held")) => held = true,
            (Some("allocation_stage"), Some(STAGE)) if held => released = true,
            _ => {
                return Err(other(format!(
                    "the event {} with stage {}",
                    kind.as_deref().unwrap_or("(none)"),
                    stage.as_deref().unwrap_or("(none)")
                )))
            }
        }
    }
    // Each version of Work records the stages of an allocation. A hold with no
    // recorded stage is not evidence of a start that failed.
    match (held, released, ready) {
        (true, false, false) => Ok(History::FailedStart),
        (true, false, true) => Ok(History::ReadyOnce),
        (true, true, _) => Ok(History::Released),
        _ => Err(other("no recorded hold".into())),
    }
}
/// Whether the history of the checkout is that of a held start whose release is
/// recorded. A history that cannot be read proves no release.
pub(crate) fn released_history(conn: &rusqlite::Connection, checkout: Uuid) -> bool {
    matches!(history(conn, checkout), Ok(History::Released))
}
/// Whether the folder that the failed start left, `current` (the checkout of
/// the record, see `own_checkout`), holds no work. Its head is the base commit.
/// Nothing was done in it: no per-worktree ref, no other file in its private
/// Git folder, and no changed, untracked or ignored file. Then
/// `git worktree remove` without force deletes only what the start wrote.
fn unused(
    invocation: &crate::git::GitInvocation,
    a: &Allocation,
    current: &crate::identity::CheckoutIdentity,
) -> Result<()> {
    let left = |what: &str| -> String {
        format!(
            "a start that failed left the folder {} of this held checkout, and {what}: {LEFT}",
            a.destination.display()
        )
    };
    if current.head != a.base_commit || simple::roots(invocation, a)? != [a.base_commit.clone()] {
        return Err(left(
            "its HEAD or a per-worktree ref names a commit other than the base commit",
        ));
    }
    if let Some(name) = private_artifact(&current.private_git_dir)? {
        return Err(left(&format!(
            "its private Git folder holds the file {}, which Work does not know",
            current.private_git_dir.join(name).display()
        )));
    }
    let files: Vec<String> = simple::content(invocation, a, &[])?
        .into_iter()
        .map(|(_, path)| path)
        .collect();
    if !files.is_empty() {
        return Err(left(&format!(
            "it holds changed, untracked or ignored files: {}",
            simple::listed(&files)
        )));
    }
    Ok(())
}
/// Whether the folder at the destination of `a`, which is there, is an empty
/// folder that a failed start left before Git wrote in it: a folder, not a
/// link, whose parent is the folder of the destination of the record (its
/// path, reached through no link), with no entry, which Git of the common Git
/// folder `common` does not list. Work runs no Git command in it, and `rmdir`
/// deletes it only while it is empty.
fn empty(invocation: &crate::git::GitInvocation, a: &Allocation, common: &str) -> Result<bool> {
    let parent = a.destination.parent().ok_or("missing parent")?;
    let metadata =
        std::fs::symlink_metadata(&a.destination).map_err(|e| format!("checkout path: {e}"))?;
    if !metadata.is_dir()
        || std::fs::canonicalize(parent).map_err(|e| format!("checkout parent: {e}"))? != parent
        || std::fs::read_dir(&a.destination)
            .map_err(|e| format!("checkout path: {e}"))?
            .next()
            .is_some()
    {
        return Ok(false);
    }
    Ok(!simple::registered_in(invocation, common, &a.destination)?)
}
/// What the release of a checkout that was ready once keeps and loses.
#[derive(Default)]
struct Used {
    /// HEAD and the commits of per-worktree refs: Work preserves them.
    roots: Vec<String>,
    /// Git deletes these with the folder.
    ignored: Vec<String>,
    /// Commits that only the private reflog or ORIG_HEAD name: lost.
    unpreserved: Vec<String>,
    excludes: Vec<String>,
}
/// The folder of a held checkout that was ready once, `current` (the checkout
/// of the record, see `own_checkout`), when it is on its branch, with no
/// modified or untracked file and no private Git file that removal does not
/// accept: what its release keeps and loses. Removal supports no detached
/// checkout and no branch change.
fn used(
    invocation: &crate::git::GitInvocation,
    a: &Allocation,
    common: &str,
    current: &crate::identity::CheckoutIdentity,
) -> Result<Used> {
    if let Some(name) = private_artifact(&current.private_git_dir)? {
        return Err(unsupported_private(
            &current.private_git_dir,
            name.as_bytes(),
        ));
    }
    let branch = a
        .request
        .branch
        .as_deref()
        .ok_or("the held checkout records no branch; capacity held")?;
    let head = simple::run(
        invocation,
        Some(&a.destination),
        "git symbolic-ref",
        &["symbolic-ref", "-q", "HEAD"],
    )?;
    if !matches!(head.status.code(), Some(0 | 1)) {
        return Err(crate::git::failure_reason(
            "git symbolic-ref failed",
            &head.stderr,
        ));
    }
    if head.stdout != format!("refs/heads/{branch}\n").as_bytes() {
        return Err(format!(
            "the held checkout {} is not on its branch {branch}, and removal supports no detached checkout and no branch change; check out {branch} again (git switch {branch}), then run the same command again; capacity held",
            a.destination.display()
        ));
    }
    let excludes = simple::excludes(invocation)?;
    let ignored = simple::clean(invocation, a, &excludes)?;
    let roots = simple::roots(invocation, a)?;
    let unpreserved = lost(invocation, &current.private_git_dir, common, &roots)?;
    Ok(Used {
        roots,
        ignored,
        unpreserved,
        excludes,
    })
}
#[derive(Clone, Copy)]
enum Shown {
    Released,
    /// The preview of a release, with the history and what is at the destination.
    Preview(History, Folder),
}
fn report(a: &Allocation, shown: Shown, used: Used) -> Report {
    Report {
        checkout: a.checkout,
        path: a.destination.clone(),
        outcome: if matches!(shown, Shown::Released) {
            STAGE
        } else {
            "preview"
        },
        charge_retained: !matches!(shown, Shown::Released),
        preserved_refs: references(a.checkout, &used.roots),
        next_action: match shown {
            Shown::Released => "none; the branch is retained; the task can start again",
            Shown::Preview(_, Folder::Empty) => "a start that failed left this checkout held; it never became ready, and its folder is empty and Git does not list it: Git never wrote in it; stop all agents and editors, then repeat with --confirm-stopped: Work removes the empty folder with rmdir, and its charge ends",
            Shown::Preview(History::ReadyOnce, Folder::Checkout) => "this held checkout was ready once, so a caller or a writer can have used it; its folder has no modified or untracked file; stop all agents and editors, then repeat with --confirm-stopped: Work keeps HEAD and each per-worktree ref in preserved_refs, git worktree remove deletes the folder with the files in ignored_files and its private Git folder with its reflog, which loses the commits in unpreserved_commits, and its charge ends",
            Shown::Preview(History::ReadyOnce, Folder::Gone) => "this held checkout was ready once, so a caller or a writer can have used it; its folder and Git registration are gone, so nothing of it is left to lose; stop all agents and editors, then repeat with --confirm-stopped to end its charge",
            Shown::Preview(_, Folder::Checkout) => "a start that failed left this checkout held; it never became ready, and its folder holds no work: its HEAD is the base commit, with no changed, untracked or ignored file; stop all agents and editors, then repeat with --confirm-stopped: git worktree remove deletes the folder, and its charge ends",
            Shown::Preview(_, Folder::Gone) => "a start that failed left this checkout held; it never became ready, and its folder and Git registration are gone; stop all agents and editors, then repeat with --confirm-stopped to end its charge",
        },
        ignored_files: used.ignored,
        unpreserved_commits: used.unpreserved,
        discarded: None,
        branch: None,
        made_writable: 0,
        leftover: None,
    }
}

/// Preview, or with `confirmed` end the charge of, a held start.
pub(super) fn command(
    invocation: &crate::git::GitInvocation,
    store: &mut Store,
    guard: &crate::checkout_guard::CheckoutGuard,
    (a, common): (Allocation, String),
    options: Options,
) -> Result<Report> {
    if options.discard || options.no_preserve {
        return Err("--discard and --no-preserve do not apply to a held start: Work deletes no work of it; capacity held".into());
    }
    // With --delete-branch: the branch of the held checkout, with the rule of
    // `simple::delete_branch`, unless another worktree has it checked out;
    // with `delete` false, only report.
    let branch = |kept: &[String], delete: bool| -> Result<Option<BranchResult>> {
        match a.request.branch.clone().filter(|_| options.delete_branch) {
            Some(name) if checked_out(invocation, Path::new(&common), &name)? => {
                Ok(Some(kept_checked_out(name)))
            }
            Some(name) => simple::branch_in(invocation, &common, name, kept, delete).map(Some),
            None => Ok(None),
        }
    };
    let recorded = {
        let _phase = store.sql_phase();
        history(&store.conn, a.checkout)?
    };
    if recorded == History::Released {
        return Ok(released(&a, Vec::new(), branch(&[], false)?, 0));
    }
    let mut lock = unlocked_common(AllocationCommonLock::acquire(
        store,
        std::path::Path::new(&common),
    ))?;
    let folder = if !simple::present(&a)? {
        Folder::Gone
    } else if recorded == History::FailedStart && empty(invocation, &a, &common)? {
        Folder::Empty
    } else {
        Folder::Checkout
    };
    let mut kept = Vec::new();
    let mut made_writable = 0;
    if folder == Folder::Empty {
        if !options.confirmed {
            return Ok(report(
                &a,
                Shown::Preview(recorded, Folder::Empty),
                Used::default(),
            ));
        }
        checked(lock.revalidate(store))?;
        checked(guard.revalidate(store))?;
        std::fs::remove_dir(&a.destination).map_err(|e| {
            format!(
                "work cannot remove the empty folder {} of this held start ({e}); when a file is in it now, it is not empty: inspect it, then run the same command again; capacity held",
                a.destination.display()
            )
        })?;
    }
    if folder == Folder::Checkout {
        let current = own_checkout(invocation, &a)?;
        if current.common_git_dir != Path::new(&common) {
            return Err(not_checkout(
                &a,
                "its common Git folder is not the repository that the checkout charges",
            ));
        }
        let found = if recorded == History::ReadyOnce {
            used(invocation, &a, &common, &current)?
        } else {
            unused(invocation, &a, &current)?;
            Used::default()
        };
        if !options.confirmed {
            return Ok(report(
                &a,
                Shown::Preview(recorded, Folder::Checkout),
                found,
            ));
        }
        checked(lock.revalidate(store))?;
        checked(guard.revalidate(store))?;
        simple::preserve_head(invocation, &a, &found.roots)?;
        made_writable = writable::make_writable(&a.destination)?;
        simple::remove(invocation, &a, &found.excludes, false)?;
        lock.after_tree_write();
        kept = found.roots;
    }
    if simple::present(&a)? {
        return Err(format!(
            "a start that failed left the folder {} of this held checkout: {LEFT}",
            a.destination.display()
        ));
    }
    if simple::registered_in(invocation, &common, &a.destination)? {
        return Err("a start that failed left a Git registration of this held checkout: inspect it, remove it (git worktree prune, after git worktree unlock PATH when Git locked it), then run the same command again; capacity held".into());
    }
    if !options.confirmed {
        return Ok(report(
            &a,
            Shown::Preview(recorded, Folder::Gone),
            Used::default(),
        ));
    }
    checked(lock.revalidate(store))?;
    checked(guard.revalidate(store))?;
    // The folder and the registration are gone. The branch goes before the
    // charge ends, so that a repeat after a failure completes both.
    let branch = branch(&kept, true)?;
    let lease = checked(store.authority_lease())?;
    checked(guard.revalidate_under_lease(store, &lease))?;
    let role = store.schema_role();
    let _phase = store.sql_phase();
    let tx = checked(
        store
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate),
    )?;
    checked(role.validate(&tx))?;
    let record: String = checked(tx.query_row(
        "SELECT record FROM allocations WHERE checkout=?1",
        [a.checkout.to_string()],
        |r| r.get(0),
    ))?;
    if checked(serde_json::from_str::<serde_json::Value>(&record))?
        != checked(serde_json::to_value(&a))?
        || history(&tx, a.checkout)? != recorded
    {
        return Err("the held checkout changed; capacity held; run the same command again".into());
    }
    let changed = checked(tx.execute(
        "UPDATE checkouts SET state='retired',ready=0 WHERE id=?1 AND state='held' AND ready=0",
        [a.checkout.to_string()],
    ))?;
    if changed != 1 {
        return Err("charge state changed".into());
    }
    checked(crate::store::emit(
        &tx,
        &crate::events::Event::AllocationStage {
            checkout: a.checkout,
            operation: a.request.operation,
            stage: STAGE.into(),
            reason: Some(
                match (recorded, folder) {
                    (History::ReadyOnce, Folder::Gone) => REASON_READY,
                    (History::ReadyOnce, _) => REASON_READY_REMOVED,
                    (_, Folder::Gone) => REASON,
                    (_, Folder::Checkout) => REASON_REMOVED,
                    (_, Folder::Empty) => REASON_EMPTY,
                }
                .into(),
            ),
        },
    ))?;
    commit(tx)?;
    Ok(released(&a, kept, branch, made_writable))
}
const BRANCH_CHECKED_OUT: &str = "another worktree has the branch checked out; the branch stays";
/// The result for the branch `name`, which stays because of `checked_out`.
pub(super) fn kept_checked_out(name: String) -> BranchResult {
    BranchResult {
        name,
        deleted: false,
        reason: Some(BRANCH_CHECKED_OUT),
    }
}
/// Whether a worktree of the repository of the common Git directory `common`
/// has the branch `name` checked out. When the release asks, the folder and
/// the registration of the held checkout are gone, so this is another
/// worktree: a `--reuse-branch` start of its branch fails at `git worktree add`.
pub(super) fn checked_out(
    invocation: &crate::git::GitInvocation,
    common: &Path,
    name: &str,
) -> Result<bool> {
    let common = common.to_str().ok_or("unsupported common path")?;
    let listing = simple::success(
        invocation,
        None,
        "git worktree list",
        &["--git-dir", common, "worktree", "list", "--porcelain", "-z"],
    )?;
    let target = format!("branch refs/heads/{name}");
    Ok(listing
        .split(|c| *c == 0)
        .any(|field| field == target.as_bytes()))
}
/// The report of a release: `kept` are the preserved commits.
fn released(
    a: &Allocation,
    kept: Vec<String>,
    branch: Option<BranchResult>,
    made_writable: usize,
) -> Report {
    let deleted = branch.as_ref().is_some_and(|b| b.deleted);
    let shown = report(
        a,
        Shown::Released,
        Used {
            roots: kept,
            ..Used::default()
        },
    );
    Report {
        next_action: if deleted {
            "none; the branch is deleted; the task can start again"
        } else {
            shown.next_action
        },
        branch,
        made_writable,
        ..shown
    }
}
