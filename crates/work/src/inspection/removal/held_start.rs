//! The end of a held start. A start that fails after it charged its checkout
//! leaves the allocation held, because Work does not know what Git did. The
//! outcome is known again when the history shows that the checkout never became
//! ready (no caller and no writer had it), and a fresh observation shows that
//! nothing of it is left to keep: its folder and its Git registration are gone,
//! or its folder holds no work (see `unused`), and Git removes it. Then the
//! operator's confirmation that writers stopped ends the charge. Work deletes
//! nothing else here, and the allocation record and its events stay.
use super::*;
use crate::allocate::Allocation;

const STAGE: &str = "released";
const REASON: &str = "held start released: never ready, checkout and Git registration gone, operator confirmed that writers stopped";
const REASON_REMOVED: &str = "held start released: never ready, its checkout held no work and Git removed it, operator confirmed that writers stopped";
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

#[derive(PartialEq)]
enum History {
    FailedStart,
    Released,
}
/// Only a reservation and the stages of a start before readiness, then the
/// hold. Any other event or lifecycle row means a caller, a writer or another
/// operation can have had the checkout.
fn history(conn: &rusqlite::Connection, checkout: Uuid) -> Result<History> {
    let other = "the held checkout was ready once, or has other lifecycle history: a caller or a writer can have used it; capacity held; inspect it and ask for recovery guidance";
    let blocked: bool = checked(conn.query_row(
        "SELECT
        EXISTS(SELECT 1 FROM task_finishes WHERE checkout=?1)
        OR EXISTS(SELECT 1 FROM writers WHERE checkout=?1)
        OR EXISTS(SELECT 1 FROM run_groups WHERE checkout=?1)
        OR EXISTS(SELECT 1 FROM adopted_groups WHERE checkout=?1)
        OR EXISTS(SELECT 1 FROM capture_runs WHERE checkout=?1)
        OR EXISTS(SELECT 1 FROM capture_requirements WHERE checkout=?1)
        OR EXISTS(SELECT 1 FROM attribution_gaps WHERE checkout=?1)
        OR EXISTS(SELECT 1 FROM gap_qualifications WHERE checkout=?1)
        OR EXISTS(SELECT 1 FROM gap_eligibility WHERE checkout=?1)
        OR EXISTS(SELECT 1 FROM retirement_intents WHERE checkout=?1)",
        [checkout.to_string()],
        |r| r.get(0),
    ))?;
    if blocked {
        return Err(other.into());
    }
    let mut query = checked(conn.prepare(
        "SELECT json_extract(payload,'$.type'),json_extract(payload,'$.stage') FROM outbox WHERE json_extract(payload,'$.checkout')=?1 ORDER BY sequence",
    ))?;
    let mut rows = checked(query.query([checkout.to_string()]))?;
    let (mut held, mut released) = (false, false);
    while let Some(row) = checked(rows.next())? {
        let kind: Option<String> = checked(row.get(0))?;
        let stage: Option<String> = checked(row.get(1))?;
        match (kind.as_deref(), stage.as_deref()) {
            _ if released => return Err(other.into()),
            (Some("reserved"), None)
            | (Some("allocation_stage"), Some("reserved" | "creating" | "created")) => {}
            (Some("allocation_stage"), Some("held")) => held = true,
            (Some("allocation_stage"), Some(STAGE)) if held => released = true,
            _ => return Err(other.into()),
        }
    }
    // Each version of Work records the stages of an allocation. A hold with no
    // recorded stage is not evidence of a start that failed.
    match (held, released) {
        (true, false) => Ok(History::FailedStart),
        (true, true) => Ok(History::Released),
        _ => Err(other.into()),
    }
}
/// Whether the folder that the failed start left is the checkout that it made,
/// with no work in it. Git made it: Git lists it at its path, with the recorded
/// Git folders, and its head is the base commit. Nothing was done in it: no
/// per-worktree ref, no other file in its private Git folder, and no changed,
/// untracked or ignored file. Then `git worktree remove` without force deletes
/// only what the start wrote.
fn unused(invocation: &crate::git::GitInvocation, a: &Allocation, common: &str) -> Result<()> {
    let left = |what: &str| -> String {
        format!(
            "a start that failed left the folder {} of this held checkout, and {what}: {LEFT}",
            a.destination.display()
        )
    };
    let made = "it is not the checkout that the start made";
    let Some(recorded) = &a.identity else {
        return Err(left(made));
    };
    if !simple::registered_in(invocation, common, &a.destination)? {
        return Err(left(made));
    }
    let current = crate::identity::CheckoutIdentity::inspect_with_git(invocation, &a.destination)
        .map_err(|_| left(made))?;
    if current.path != recorded.path
        || current.private_git_dir != recorded.private_git_dir
        || current.common_git_dir != recorded.common_git_dir
        || current.common_git_dir != Path::new(common)
    {
        return Err(left(made));
    }
    if current.head != a.base_commit || simple::roots(invocation, a)? != [a.base_commit.clone()] {
        return Err(left(
            "its HEAD or a per-worktree ref names a commit other than the base commit",
        ));
    }
    let folder = std::fs::read_dir(&current.private_git_dir)
        .map_err(|e| format!("private Git folder: {e}; capacity held"))?;
    for entry in folder {
        let name = entry
            .map_err(|e| format!("private Git folder: {e}; capacity held"))?
            .file_name();
        if !PRIVATE_GIT_FILES.contains(&name.as_bytes()) {
            return Err(left("its private Git folder holds other files"));
        }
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
fn report(a: &Allocation, released: bool, unused: bool) -> Report {
    Report {
        checkout: a.checkout,
        path: a.destination.clone(),
        outcome: if released { STAGE } else { "preview" },
        charge_retained: !released,
        preserved_refs: Vec::new(),
        next_action: if released {
            "none; the branch is retained; the task can start again"
        } else if unused {
            "a start that failed left this checkout held; it never became ready, and its folder holds no work: its HEAD is the base commit, with no changed, untracked or ignored file; stop all agents and editors, then repeat with --confirm-stopped: git worktree remove deletes the folder, and its charge ends"
        } else {
            "a start that failed left this checkout held; it never became ready, and its folder and Git registration are gone; stop all agents and editors, then repeat with --confirm-stopped to end its charge"
        },
        ignored_files: Vec::new(),
        discarded: None,
        branch: None,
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
    if options.discard || options.delete_branch || options.no_preserve {
        return Err("--discard, --delete-branch and --no-preserve do not apply to a held start: Work deletes nothing of it; capacity held".into());
    }
    let recorded = {
        let _phase = store.sql_phase();
        history(&store.conn, a.checkout)?
    };
    if recorded == History::Released {
        return Ok(report(&a, true, false));
    }
    let mut lock = unlocked_common(AllocationCommonLock::acquire(
        store,
        std::path::Path::new(&common),
    ))?;
    let removed = simple::present(&a)?;
    if removed {
        unused(invocation, &a, &common)?;
        if !options.confirmed {
            return Ok(report(&a, false, true));
        }
        checked(lock.revalidate(store))?;
        checked(guard.revalidate(store))?;
        simple::remove(invocation, &a, &[], false)?;
        lock.after_tree_write();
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
        return Ok(report(&a, false, false));
    }
    checked(lock.revalidate(store))?;
    checked(guard.revalidate(store))?;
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
        || history(&tx, a.checkout)? != History::FailedStart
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
            reason: Some(if removed { REASON_REMOVED } else { REASON }.into()),
        },
    ))?;
    commit(tx)?;
    Ok(report(&a, true, false))
}
