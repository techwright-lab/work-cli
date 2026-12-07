//! The end of a held start. A start that fails after it charged its checkout
//! leaves the allocation held, because Work does not know what Git did. The
//! outcome is known again when the history shows that the checkout never became
//! ready (no caller and no writer had it), and a fresh observation shows that its
//! folder and its Git registration are gone (nothing of it is left to keep).
//! Then the operator's confirmation that writers stopped ends the charge. Work
//! deletes nothing here, and the allocation record and its events stay.
use super::*;
use crate::allocate::Allocation;

const STAGE: &str = "released";
const REASON: &str = "held start released: never ready, checkout and Git registration gone, operator confirmed that writers stopped";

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
fn report(a: &Allocation, released: bool) -> Report {
    Report {
        checkout: a.checkout,
        path: a.destination.clone(),
        outcome: if released { STAGE } else { "preview" },
        charge_retained: !released,
        preserved_refs: Vec::new(),
        next_action: if released {
            "none; the branch is retained; the task can start again"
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
        return Ok(report(&a, true));
    }
    let mut lock = unlocked_common(AllocationCommonLock::acquire(
        store,
        std::path::Path::new(&common),
    ))?;
    if simple::present(&a)? {
        return Err(format!(
            "a start that failed left the folder {} of this held checkout: Work does not know what Git wrote there; inspect it, keep what you need, remove the folder and its Git registration (git worktree remove --force --force PATH), then run the same command again; capacity held",
            a.destination.display()
        ));
    }
    if simple::registered_in(invocation, &common, &a.destination)? {
        return Err("a start that failed left a Git registration of this held checkout: inspect it, remove it (git worktree prune, after git worktree unlock PATH when Git locked it), then run the same command again; capacity held".into());
    }
    if !options.confirmed {
        return Ok(report(&a, false));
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
            reason: Some(REASON.into()),
        },
    ))?;
    commit(tx)?;
    Ok(report(&a, true))
}
